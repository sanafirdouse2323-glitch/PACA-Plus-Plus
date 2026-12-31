from __future__ import annotations

import hashlib
import os
import secrets
import stat
from pathlib import Path
from typing import Any

from .adapter_base import EffectOutcomeUnknown, EffectRejected, EffectRequest, ExecutionAdapter


class SandboxedFileAdapter(ExecutionAdapter):
    """Linux/POSIX file read and create operations confined below a configured root.

    Resource paths come from trusted resource metadata, never from the request body.
    Each path component is opened relative to a directory descriptor with O_NOFOLLOW.
    Creation uses a fully written temporary file and a no-overwrite hard link.
    """

    def __init__(
        self, root: str, max_file_bytes: int = 1_000_000, *, tenant_scoped: bool = False,
    ) -> None:
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise RuntimeError("sandboxed_file_adapter_requires_posix_nofollow")
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("file_root_must_be_directory")
        self.max_file_bytes = max_file_bytes
        self.tenant_scoped = tenant_scoped

    def supports(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> bool:
        resource = context.get("resource")
        attributes = resource.get("attributes") if isinstance(resource, dict) else None
        return (
            action in {"file.read", "file.create"}
            and isinstance(resource, dict)
            and resource.get("kind") == "file"
            and isinstance(attributes, dict)
            and isinstance(attributes.get("relative_path"), str)
        )

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        relative_path = request.context["resource"]["attributes"]["relative_path"]
        if self.tenant_scoped:
            resource = request.context["resource"]
            if (resource.get("tenant_id") != request.principal.tenant_id
                    or resource.get("id") != request.resource_id):
                raise EffectRejected("file_resource_binding_mismatch")
            # Hash arbitrary verified tenant IDs to one unambiguous directory.
            # The trusted administrator provisions the directory, never the AI.
            tenant_dir = "tenant-" + hashlib.sha256(
                request.principal.tenant_id.encode("utf-8")
            ).hexdigest()
            relative_path = tenant_dir + "/" + relative_path
        parent_fd, leaf = self._open_parent(relative_path)
        try:
            if request.action == "file.read":
                return self._read(parent_fd, leaf, request.resource_id)
            if request.action == "file.create":
                return self._create(parent_fd, leaf, request)
            raise EffectRejected("unsupported_file_operation")
        finally:
            os.close(parent_fd)

    def _open_parent(self, relative_path: str) -> tuple[int, str]:
        if (
            not relative_path
            or relative_path.startswith("/")
            or "\\" in relative_path
            or "\x00" in relative_path
        ):
            raise EffectRejected("unsafe_resource_path")
        parts = relative_path.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise EffectRejected("unsafe_resource_path")
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            raise EffectRejected("resource_path_unavailable") from exc
        try:
            for part in parts[:-1]:
                child_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=fd,
                )
                os.close(fd)
                fd = child_fd
            return fd, parts[-1]
        except OSError as exc:
            os.close(fd)
            raise EffectRejected("resource_path_unavailable") from exc

    def _read(self, parent_fd: int, leaf: str, resource_id: str) -> dict[str, Any]:
        try:
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        except OSError as exc:
            raise EffectRejected("file_not_readable") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise EffectRejected("resource_not_regular_file")
            if info.st_nlink != 1:
                raise EffectRejected("resource_hardlink_forbidden")
            if info.st_size > self.max_file_bytes:
                raise EffectRejected("file_size_limit_exceeded")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, self.max_file_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > self.max_file_bytes:
                    raise EffectRejected("file_size_limit_exceeded")
            content_bytes = b"".join(chunks)
            try:
                text = content_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise EffectRejected("file_not_utf8_text") from exc
            return {
                "resource_id": resource_id,
                "content": text,
                "bytes_read": len(content_bytes),
                "sha256": hashlib.sha256(content_bytes).hexdigest(),
            }
        finally:
            os.close(fd)

    def _create(self, parent_fd: int, leaf: str, request: EffectRequest) -> dict[str, Any]:
        if set(request.arguments) != {"content"} or not isinstance(request.arguments.get("content"), str):
            raise EffectRejected("file_create_requires_only_string_content")
        content = request.arguments["content"].encode("utf-8")
        if len(content) > self.max_file_bytes:
            raise EffectRejected("file_size_limit_exceeded")
        temp_name = ".paca-tmp-" + secrets.token_hex(12)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = -1
        published = False
        try:
            fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
            view = memoryview(content)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.link(
                temp_name,
                leaf,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
                follow_symlinks=False,
            )
            published = True
            os.unlink(temp_name, dir_fd=parent_fd)
            os.fsync(parent_fd)
            return {
                "resource_id": request.resource_id,
                "created": True,
                "bytes_written": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        except FileExistsError as exc:
            raise EffectRejected("file_already_exists") from exc
        except OSError as exc:
            if published:
                raise EffectOutcomeUnknown("file_published_but_finalize_failed") from exc
            raise EffectRejected("file_create_failed") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(temp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            except OSError:
                # The target may already have been linked successfully. Do not hide
                # the principal operation's outcome here.
                pass

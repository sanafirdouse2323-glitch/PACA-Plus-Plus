"""Exercise the actual authenticated OPA image with a dedicated client CA."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error

from production_service.scripts.test_authenticated_opa_container import IMAGE, http_status

from paca_service.opa_tls import client_tls_context


def openssl(*args: str) -> None:
    subprocess.run(
        ["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def issue_ca(root: pathlib.Path, name: str) -> None:
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.crt"),
        "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )


def issue_leaf(root: pathlib.Path, name: str, subject: str, ca: str, purpose: str) -> None:
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.csr"),
        "-subj", f"/CN={subject}",
    )
    extension = root / f"{name}.ext"
    extension.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        f"extendedKeyUsage={purpose}\n"
        + ("subjectAltName=IP:127.0.0.1\n" if purpose == "serverAuth" else ""),
        encoding="ascii",
    )
    openssl(
        "x509", "-req", "-in", str(root / f"{name}.csr"),
        "-CA", str(root / f"{ca}.crt"), "-CAkey", str(root / f"{ca}.key"),
        "-CAcreateserial", "-out", str(root / f"{name}.crt"),
        "-days", "1", "-sha256", "-extfile", str(extension),
    )


def b64file(path: pathlib.Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


def credentials(root: pathlib.Path) -> None:
    for ca in ("server-ca", "client-ca", "untrusted-ca"):
        issue_ca(root, ca)
    issue_leaf(root, "server", "opa", "server-ca", "serverAuth")
    issue_leaf(root, "api", "paca-api", "client-ca", "clientAuth")
    issue_leaf(root, "other", "other-service", "client-ca", "clientAuth")
    issue_leaf(root, "forged", "paca-api", "untrusted-ca", "clientAuth")


def context(root: pathlib.Path, name: str) -> ssl.SSLContext:
    return client_tls_context(
        (root / "server-ca.crt").read_text(encoding="ascii"),
        b64file(root / f"{name}.crt"), b64file(root / f"{name}.key"),
    )


def assert_rejected(url: str, tls: ssl.SSLContext, token: str | None = None) -> None:
    try:
        status, _ = http_status(url, tls, token)
    except (urllib.error.URLError, ssl.SSLError, ConnectionError):
        # Mutual authentication can deny at the TLS handshake, before HTTP.
        return
    if status not in {401, 403}:
        raise AssertionError(f"unauthorized certificate accepted or unexpected status: {status}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="paca-opa-mtls-ci-") as temporary:
        root = pathlib.Path(temporary)
        credentials(root)
        environment = os.environ.copy()
        environment.update({
            "PACA_OPA_AUTH_MODE": "mtls",
            "PACA_OPA_CLIENT_CA_PEM_B64": b64file(root / "client-ca.crt"),
            "PACA_OPA_TLS_CERT_PEM_B64": b64file(root / "server.crt"),
            "PACA_OPA_TLS_KEY_PEM_B64": b64file(root / "server.key"),
        })
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        name = f"paca-opa-mtls-ci-{os.getpid()}"
        subprocess.run(
            [
                "docker", "run", "--detach", "--name", name,
                "--publish", f"127.0.0.1:{port}:8080",
                "--tmpfs", "/run/opa:rw,noexec,nosuid,nodev,size=2m,uid=10001,gid=10001,mode=0700",
                "--env", "PACA_OPA_AUTH_MODE", "--env", "PACA_OPA_CLIENT_CA_PEM_B64",
                "--env", "PACA_OPA_TLS_CERT_PEM_B64", "--env", "PACA_OPA_TLS_KEY_PEM_B64",
                IMAGE,
            ],
            env=environment, check=True, stdout=subprocess.DEVNULL,
        )
        try:
            base = f"https://127.0.0.1:{port}"
            endpoint = base + "/v1/data/paca/authz/decision"
            valid = context(root, "api")
            for _ in range(40):
                try:
                    status, body = http_status(endpoint, valid)
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    time.sleep(0.5)
            else:
                raise AssertionError("authenticated OPA never became reachable")
            assert status == 200, f"authorized decision failed: {status}"
            result = json.loads(body)["result"]
            assert result["allow"] is False
            policy_data = pathlib.Path("production_service/opa/data.json")
            assert result["policy_revision"] == json.loads(policy_data.read_text())["paca"]["meta"]["revision"]
            anonymous = ssl.create_default_context(cafile=str(root / "server-ca.crt"))
            assert_rejected(endpoint, anonymous)
            assert_rejected(endpoint, anonymous, token="CN=paca-api")
            assert_rejected(endpoint, context(root, "forged"))
            # A valid certificate from the trusted CA but wrong identity must
            # reach HTTP and be refused by system.authz, not silently succeed.
            assert http_status(endpoint, context(root, "other"))[0] in {401, 403}
            for method, path in (
                ("GET", "/v1/data"), ("GET", "/v1/policies"),
                ("POST", "/v1/query"), ("POST", "/v1/compile"),
                ("DELETE", "/v1/policies/test"), ("GET", "/health"),
                ("GET", "/v1/data/paca/authz/decision"),
                ("POST", "/v1/data/paca/authz/other"),
            ):
                assert http_status(base + path, valid, method=method)[0] in {401, 403}
            # Repeat positive check after negatives to rule out a crashed server.
            assert http_status(endpoint, valid)[0] == 200
            print("PACA_OPA_MTLS_CONTAINER_PASS")
        finally:
            subprocess.run(
                ["docker", "rm", "-f", name], check=False, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


if __name__ == "__main__":
    main()

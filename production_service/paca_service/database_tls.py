from __future__ import annotations

import os
import tempfile
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def database_url_with_sslrootcert(database_url: str, root_certificate_pem: str) -> str:
    """Write a trusted CA PEM to a private temporary file and add libpq sslrootcert.

    The caller must validate the PEM and keep sslmode=verify-full in the URL.
    The certificate is public trust material, not a private key or DB credential.
    """
    if not root_certificate_pem:
        return database_url

    parts = urlsplit(database_url)
    # This explicitly supplied CA is the deployment's verified trust anchor;
    # replace any stale URL path while leaving sslmode and other parameters intact.
    query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() != "sslrootcert"
    ]

    descriptor, certificate_path = tempfile.mkstemp(
        prefix="paca-postgres-root-", suffix=".crt"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as certificate_file:
            certificate_file.write(root_certificate_pem.rstrip())
            certificate_file.write("\n")
        os.chmod(certificate_path, 0o600)
        query.append(("sslrootcert", certificate_path))
        return urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                urlencode(query),
                parts.fragment,
            )
        )
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            os.unlink(certificate_path)
        except FileNotFoundError:
            pass
        raise

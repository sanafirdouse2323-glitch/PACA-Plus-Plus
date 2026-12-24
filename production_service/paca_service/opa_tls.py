from __future__ import annotations

import base64
import os
import ssl
import tempfile
from pathlib import Path


def client_tls_context(ca_pem: str, cert_b64: str, key_b64: str) -> ssl.SSLContext:
    """Load service identity without leaving private-key files behind."""
    try:
        if "-----BEGIN CERTIFICATE-----" not in ca_pem or "PRIVATE KEY" in ca_pem:
            raise ValueError("invalid CA material")
        certificate = base64.b64decode(cert_b64, validate=True)
        key = base64.b64decode(key_b64, validate=True)
        if (
            not certificate.startswith(b"-----BEGIN CERTIFICATE-----")
            or b"PRIVATE KEY" in certificate
            or not key.startswith(b"-----BEGIN PRIVATE KEY-----")
        ):
            raise ValueError("invalid PEM material")
        # Unlike create_default_context, trust only the configured service CA.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=ca_pem)
        with tempfile.TemporaryDirectory(prefix="paca-opa-mtls-") as directory:
            cert_path = Path(directory) / "client.crt"
            key_path = Path(directory) / "client.key"
            for path, content in ((cert_path, certificate), (key_path, key)):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(content)
            context.load_cert_chain(str(cert_path), str(key_path), password="")
        return context
    except (OSError, ValueError, TypeError):
        raise ValueError("OPA mTLS certificate, key or CA is invalid.") from None

"""Build a PACA++ mTLS rotation plan offline. Requires cryptography >= 42.

Default output is public metadata. --pipe-plan emits PRIVATE keys only into
an anonymous controller pipe. Never log, save, or paste that stream.
Input is a JSON object with api_start, api_pre (one command), opa_start.
Apply each step separately and wait for success before continuing.
"""
import base64
import json
import os
import stat
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

API = "c9270e9b-dbcc-4b2b-9c39-8ec52b783163"
OPA = "dde542ca-28c9-4f00-92aa-dd0dd0424336"
CA = "PACA_OPA_CLIENT_CA_PEM_B64"
SERVER_CA = "PACA_OPA_TLS_CA_PEM"
CLIENT = "PACA_OPA_TLS_CLIENT_"
SERVER = "PACA_OPA_TLS_"


def b64(data):
    return base64.b64encode(data).decode("ascii")


def issue(client, now):
    def name(cn):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])

    def new_key():
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)

    signer, key = new_key(), new_key()
    purpose = "client" if client else "server"
    issuer = name(f"PACA production {purpose} {x509.random_serial_number():x}")
    host = "opa.railway.internal"

    def build(public_key, subject, root):
        cert = (x509.CertificateBuilder()
                .issuer_name(issuer).subject_name(subject).public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=31 if root else 30))
                .add_extension(x509.BasicConstraints(root, 0 if root else None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False,
                                             root, root, None, None), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    signer.public_key()), False))
        if not root:
            eku = x509.ExtendedKeyUsageOID
            cert = cert.add_extension(x509.ExtendedKeyUsage(
                [eku.CLIENT_AUTH if client else eku.SERVER_AUTH]), False)
            if not client:
                cert = cert.add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName(host), x509.DNSName("opa")]), False)
        return cert.sign(signer, hashes.SHA256())

    root = build(signer.public_key(), issuer, True)
    leaf = build(key.public_key(), name("paca-api" if client else host), False)
    leaf.verify_directly_issued_by(root)
    pem = serialization.Encoding.PEM
    prefix = CLIENT if client else SERVER
    return root.public_bytes(pem), {
        prefix + "CERT_PEM_B64": b64(leaf.public_bytes(pem)),
        prefix + "KEY_PEM_B64": b64(key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
    }, {"sha256": leaf.fingerprint(hashes.SHA256()).hex(),
        "expires": leaf.not_valid_after_utc.isoformat()}


def plan(api_start, api_pre, opa_start):
    # Preserve the exact deployment gates. Never operate over a partial rotation.
    if (opa_start != "env -u PACA_OPA_AUTH_CONFIG_JSON python /usr/local/bin/opa-entrypoint.py"
            or not api_start.startswith("sh -c 'mkdir -p /tmp/paca-prometheus && exec env -u ")
            or " uvicorn " not in api_start or "PACA_TWO_WAY_TENANT_ROLLBACK_OK" not in api_pre
            or not api_pre.startswith("env -u ") or "PACA_EXPORT_POLICY" not in api_pre
            or "PACA_NEXT_" in api_start + api_pre):
        raise ValueError("Unexpected deployment configuration")
    now = datetime.now(timezone.utc)
    client_ca, client, cm = issue(True, now)
    server_ca, server, sm = issue(False, now)
    # Only public roots are combined. The bootstrap wrappers are removed in
    # steps 3 and 4. Both use exec so signals reach the original service.
    opa_bridge = (
        "env -u PACA_OPA_AUTH_CONFIG_JSON python -c 'import base64,os,sys;"
        'e=os.environ;k="PACA_OPA_CLIENT_CA_PEM_B64";'
        'e[k]=base64.b64encode(base64.b64decode(e[k],validate=True)+b"\\n"+'
        'base64.b64decode(e["PACA_NEXT_CLIENT_CA"],validate=True)).decode();'
        'os.execv(sys.executable,[sys.executable,"/usr/local/bin/opa-entrypoint.py"])' + "'"
    )
    # The public server root is base64 to avoid multiline shell interpolation.
    bridge = (
        "python -c 'import base64,os,sys;e=os.environ;k=\"PACA_OPA_TLS_CA_PEM\";"
        'e[k]=e[k].strip()+"\\n"+base64.b64decode(e["PACA_NEXT_SERVER_CA"],'
        'validate=True).decode();os.execvp(sys.argv[1],sys.argv[1:])' + "' "
    )
    return {"client": cm, "server": sm, "steps": [
        [OPA, {"PACA_NEXT_CLIENT_CA": b64(client_ca)}, {"startCommand": opa_bridge}],
        [API, {**client, "PACA_NEXT_SERVER_CA": b64(server_ca)},
         {"startCommand": bridge + api_start, "preDeployCommand": [bridge + api_pre]}],
        [OPA, {**server, CA: b64(client_ca)}, {"startCommand": opa_start}],
        [API, {SERVER_CA: server_ca.decode("ascii")},
         {"startCommand": api_start, "preDeployCommand": [api_pre]}],
    ]}


if __name__ == "__main__":
    result = plan(**json.load(sys.stdin))
    if sys.argv[1:] == ["--pipe-plan"]:
        if not stat.S_ISFIFO(os.fstat(1).st_mode):
            raise SystemExit("Private output requires an anonymous pipe")
    elif len(sys.argv) == 1:
        del result["steps"]
    else:
        raise SystemExit("Unknown option")
    print(json.dumps(result))

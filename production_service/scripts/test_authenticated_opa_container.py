from __future__ import annotations

import base64
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

IMAGE = "paca-opa-auth:ci"
ISSUER = "https://identity.example.org/"
AUDIENCE = "https://opa.example.org/"
CLIENT_ID = "paca-opa-client"


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def signed_token(private_key: pathlib.Path, modulus: str, audience: str, **extra_claims: object) -> str:
    now = int(time.time())
    header = b64url(json.dumps(
        {"alg": "RS256", "typ": "at+jwt", "kid": "paca-ci-key"},
        separators=(",", ":"),
    ).encode())
    payload = b64url(json.dumps(
        {
            "iss": ISSUER,
            "aud": audience,
            "client_id": CLIENT_ID,
            "sub": CLIENT_ID + "@clients",
            "scope": "opa.decide",
            "iat": now - 2,
            "jti": "paca-ci-token-" + str(now),
            "exp": now + 300,
            **extra_claims,
        },
        separators=(",", ":"),
    ).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    with tempfile.NamedTemporaryFile() as source, tempfile.NamedTemporaryFile() as signature:
        source.write(signing_input)
        source.flush()
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(private_key),
             "-out", signature.name, source.name],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        signature.seek(0)
        return f"{header}.{payload}.{b64url(signature.read())}"


def http_status(url: str, context: ssl.SSLContext, token: str | None = None, method: str = "POST") -> tuple[int, bytes]:
    body = json.dumps({
        "input": {
            "principal": {"id": "ci", "tenant_id": "ci", "roles": [], "scopes": [], "tools": []},
            "action": "__paca_ci_authentication_probe__",
            "resource": {"id": "ci", "tenant_id": "ci", "owner_id": "", "kind": "ci", "status": "inactive", "attributes": {}},
            "arguments": {},
        }
    }).encode("utf-8") if method == "POST" else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, context=context, timeout=2) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> None:
    for executable in ("docker", "openssl"):
        if shutil.which(executable) is None:
            raise SystemExit(f"required test executable missing: {executable}")
    with tempfile.TemporaryDirectory(prefix="paca-opa-auth-ci-") as temporary:
        root = pathlib.Path(temporary)
        cert = root / "server.crt"
        tls_key = root / "server.key"
        signing_key = root / "jwt-signing.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(tls_key), "-out", str(cert), "-days", "2",
                "-subj", "/CN=opa.railway.internal",
                "-addext", "subjectAltName=DNS:opa.railway.internal,IP:127.0.0.1",
                "-addext", "basicConstraints=critical,CA:TRUE",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(signing_key)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        modulus_line = subprocess.check_output(
            ["openssl", "rsa", "-in", str(signing_key), "-noout", "-modulus"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        modulus = b64url(bytes.fromhex(modulus_line.split("=", 1)[1]))
        exponent = b64url((65537).to_bytes(3, "big"))
        auth_config = {
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "client_id": CLIENT_ID,
            "required_scope": "opa.decide",
            "jwks": {
                "keys": [{
                    "kty": "RSA", "kid": "paca-ci-key", "alg": "RS256",
                    "use": "sig", "n": modulus, "e": exponent,
                }]
            },
        }
        environment = os.environ.copy()
        environment.update({
            "PACA_OPA_AUTH_CONFIG_JSON": json.dumps(auth_config, separators=(",", ":")),
            "PACA_OPA_TLS_CERT_PEM_B64": base64.b64encode(cert.read_bytes()).decode("ascii"),
            "PACA_OPA_TLS_KEY_PEM_B64": base64.b64encode(tls_key.read_bytes()).decode("ascii"),
        })
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        name = f"paca-opa-auth-ci-{os.getpid()}"
        subprocess.check_output(
            [
                "docker", "run", "--detach", "--name", name,
                "--publish", f"127.0.0.1:{port}:8080",
                "--tmpfs", "/run/opa:rw,noexec,nosuid,nodev,size=2m,uid=10001,gid=10001,mode=0700",
                "--env", f"PACA_OPA_AUTH_CONFIG_JSON={environment['PACA_OPA_AUTH_CONFIG_JSON']}",
                "--env", f"PACA_OPA_TLS_CERT_PEM_B64={environment['PACA_OPA_TLS_CERT_PEM_B64']}",
                "--env", f"PACA_OPA_TLS_KEY_PEM_B64={environment['PACA_OPA_TLS_KEY_PEM_B64']}",
                IMAGE,
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        try:
            context = ssl.create_default_context(cafile=str(cert))
            endpoint = f"https://127.0.0.1:{port}/v1/data/paca/authz/decision"
            anonymous_status = None
            for _ in range(40):
                try:
                    anonymous_status, _ = http_status(endpoint, context)
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    time.sleep(0.5)
            if anonymous_status != 401:
                state = subprocess.run(
                    ["docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.Error}}", name],
                    check=False, capture_output=True, text=True,
                ).stdout.strip()
                logs = subprocess.run(
                    ["docker", "logs", name],
                    check=False, capture_output=True, text=True,
                ).stdout[-6000:]
                raise SystemExit(
                    "anonymous OPA request was not rejected with 401 "
                    f"(status={anonymous_status}, container={state}); "
                    f"sanitized startup log follows:\\n{logs}"
                )
            good = signed_token(signing_key, modulus, AUDIENCE)
            diagnostic_input = root / "authz-input.json"
            diagnostic_input.write_text(
                json.dumps({
                    "identity": good,
                    "method": "POST",
                    "path": ["v1", "data", "paca", "authz", "decision"],
                }),
                encoding="utf-8",
            )
            subprocess.run(
                ["docker", "cp", str(diagnostic_input), f"{name}:/tmp/authz-input.json"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            decoded_token = subprocess.run(
                [
                    "docker", "exec", name, "/usr/local/bin/opa", "eval",
                    "--format=json",
                    "--input", "/tmp/authz-input.json",
                    "io.jwt.decode(input.identity)",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            signature_valid = subprocess.run(
                [
                    "docker", "exec", name, "/usr/local/bin/opa", "eval",
                    "--format=json",
                    "--data", "/run/opa/data.json",
                    "--input", "/tmp/authz-input.json",
                    'io.jwt.verify_rs256(input.identity, json.marshal(data.paca_opa_auth.jwks))',
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            verification_stages = subprocess.run(
                [
                    "docker", "exec", name, "/usr/local/bin/opa", "eval",
                    "--format=json",
                    "--data", "/run/opa/data.json",
                    "--input", "/tmp/authz-input.json",
                    (
                        '{'
                        '"base": io.jwt.decode_verify(input.identity, '
                        '{"cert": json.marshal(data.paca_opa_auth.jwks), "alg": "RS256"}),'
                        '"issuer": io.jwt.decode_verify(input.identity, '
                        '{"cert": json.marshal(data.paca_opa_auth.jwks), "alg": "RS256", '
                        '"iss": data.paca_opa_auth.issuer}),'
                        '"time": io.jwt.decode_verify(input.identity, '
                        '{"cert": json.marshal(data.paca_opa_auth.jwks), "alg": "RS256", '
                        '"time": time.now_ns()}),'
                        '"issuer_time": io.jwt.decode_verify(input.identity, '
                        '{"cert": json.marshal(data.paca_opa_auth.jwks), "alg": "RS256", '
                        '"iss": data.paca_opa_auth.issuer, "time": time.now_ns()}),'
                        '"expected_issuer": data.paca_opa_auth.issuer,'
                        '"expected_jwks_kids": [key.kid | key := data.paca_opa_auth.jwks.keys[_]]'
                        '}'
                    ),
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            verified_claims = subprocess.run(
                [
                    "docker", "exec", name, "/usr/local/bin/opa", "eval",
                    "--format=json",
                    "--data", "/bundle/system.authz.rego",
                    "--data", "/run/opa/data.json",
                    "--input", "/tmp/authz-input.json",
                    "data.system.authz.verified_claims",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            authz_decision = subprocess.run(
                [
                    "docker", "exec", name, "/usr/local/bin/opa", "eval",
                    "--format=json",
                    "--data", "/bundle/system.authz.rego",
                    "--data", "/run/opa/data.json",
                    "--input", "/tmp/authz-input.json",
                    "data.system.authz.allow",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            bad_audience = signed_token(signing_key, modulus, "https://wrong.example.org/")
            if http_status(endpoint, context, bad_audience)[0] != 401:
                raise SystemExit("OPA accepted a JWT with the wrong audience")
            for confirmation in ({"jkt": "test-thumbprint"}, {"x5t#S256": "test-cert-thumbprint"}, None):
                bound = signed_token(signing_key, modulus, AUDIENCE, cnf=confirmation)
                if http_status(endpoint, context, bound)[0] != 401:
                    raise SystemExit("OPA accepted a sender-constrained JWT as a bearer token")
            valid_status, response = http_status(endpoint, context, good)
            if valid_status != 200:
                raise SystemExit(
                    "OPA rejected a valid RFC 9068 test JWT "
                    f"(status={valid_status}); decoded_token={decoded_token}; "
                    f"signature_valid={signature_valid}; verification_stages={verification_stages}; "
                    f"verified_claims={verified_claims}; "
                    f"allow_decision={authz_decision}; body={response[:2048]!r}"
                )
            payload = json.loads(response)
            result = payload.get("result")
            if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
                raise SystemExit("authenticated OPA response did not contain a boolean decision")
            if result.get("policy_revision") != json.loads(
                pathlib.Path("production_service/opa/data.json").read_text(encoding="utf-8")
            )["paca"]["meta"]["revision"]:
                raise SystemExit("authenticated OPA response policy revision mismatch")
            if http_status(f"https://127.0.0.1:{port}/v1/status", context, good, "GET")[0] != 401:
                raise SystemExit("OPA accepted an authenticated request to a forbidden API path")
            print("authenticated OPA runtime: anonymous, wrong-audience and forbidden-path requests denied; valid JWT accepted")
        finally:
            subprocess.run(["docker", "rm", "--force", name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()

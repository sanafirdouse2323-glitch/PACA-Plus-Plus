"""Offline rotation rehearsal with disposable keys, no sockets or cloud calls."""
import base64
import os
import shlex
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

import paca_rotate as rotation


def context(server, identity, roots):
    mode = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(mode)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=roots.decode())
    prefix = rotation.SERVER if server else rotation.CLIENT
    with tempfile.TemporaryDirectory() as directory:
        files = []
        for part in ("CERT", "KEY"):
            path = Path(directory) / part
            path.write_bytes(base64.b64decode(identity[prefix + part + "_PEM_B64"]))
            files.append(path)
        ctx.load_cert_chain(*files)
    return ctx


def handshake(client, server, client_roots, server_roots, hostname="opa.railway.internal"):
    c, s = ssl.MemoryBIO(), ssl.MemoryBIO()
    left = context(False, client, server_roots).wrap_bio(c, s, server_hostname=hostname)
    right = context(True, server, client_roots).wrap_bio(s, c, server_side=True)
    done = set()
    for _ in range(20):
        for peer in (left, right):
            try:
                peer.do_handshake()
                done.add(peer)
            except ssl.SSLWantReadError:
                pass
        if len(done) == 2:
            assert right.getpeercert()["subject"] == ((("commonName", "paca-api"),),)
            return
    raise AssertionError("incomplete handshake")


def reject(*args):
    try:
        handshake(*args)
    except ssl.SSLCertVerificationError:
        return
    raise AssertionError("unexpected trust")


def exercise():
    if not __debug__:
        raise RuntimeError("run without optimization")
    cfg = dict(api_start="sh -c 'mkdir -p /tmp/paca-prometheus && exec env -u TOKEN uvicorn app'",
               api_pre="env -u TOKEN python -c 'print(\"PACA_TWO_WAY_TENANT_ROLLBACK_OK PACA_EXPORT_POLICY\")'",
               opa_start="env -u PACA_OPA_AUTH_CONFIG_JSON python /usr/local/bin/opa-entrypoint.py")
    old, new = [rotation.plan(**cfg)["steps"] for _ in range(2)]
    assert [step[0] for step in new] == [rotation.OPA, rotation.API] * 2
    assert new[2][2]["startCommand"] == cfg["opa_start"]
    assert new[3][2]["startCommand"] == cfg["api_start"]
    assert new[3][2]["preDeployCommand"] == [cfg["api_pre"]]
    for steps in (old, new):
        for _, variables, commands in steps:
            assert not any("KEY" in k and "CA_" in k.removeprefix("PACA_") for k in variables)
            for cmd in [commands["startCommand"], *commands.get("preDeployCommand", [])]:
                subprocess.run(["sh", "-n", "-c", cmd], check=True)
    c0, c1 = old[1][1], new[1][1]
    s0, s1 = old[2][1], new[2][1]
    ca0, ca1 = [base64.b64decode(s[rotation.CA]) for s in (s0, s1)]
    sa0, sa1 = [p[3][1][rotation.SERVER_CA].encode() for p in (old, new)]
    # Run the actual bridge code with only the last exec replaced by a public-CA read.
    def bridge(cmd, end, env):
        words = shlex.split(cmd)
        code = words[words.index("-c") + 1]
        before, sep, _ = code.partition(end)
        assert sep
        return subprocess.check_output([sys.executable, "-c", before + "print(e[k],end='')"],
                                       env={"PATH": os.defpath, **env})
    both_c = base64.b64decode(bridge(new[0][2]["startCommand"], "os.execv(",
                                    {rotation.CA: s0[rotation.CA], **new[0][1]}))
    both_s = bridge(new[1][2]["startCommand"], "os.execvp(",
                    {rotation.SERVER_CA: sa0.decode(), "PACA_NEXT_SERVER_CA": c1["PACA_NEXT_SERVER_CA"]})
    handshake(c0, s0, both_c, sa0)
    handshake(c1, s0, both_c, both_s)
    handshake(c1, s1, ca1, both_s)
    handshake(c1, s1, ca1, sa1)
    reject(c0, s1, ca1, sa1)
    reject(c1, s0, ca1, sa1)
    reject(c1, s1, ca1, sa1, "unrelated.invalid")
    try:
        rotation.plan(**{**cfg, "api_pre": "true"})
    except ValueError:
        pass
    else:
        raise AssertionError("missing enforcement gate accepted")
    print("PASS: four handshakes, retired client/server and wrong host rejected, gate preserved")


if __name__ == "__main__":
    exercise()

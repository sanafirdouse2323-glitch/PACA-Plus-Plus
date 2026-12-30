"""CPU experiment only. Never execute generated text or pass it to tools."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from ai_release_probe import cases, digest, score

MODEL = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
ENGINE = "3e9bf4a132b462e7400ad94fc9e012d27633d1df"
COLORS = frozenset({"amber", "blue", "green", "purple"})


def predict(binary, weights, case):
    prompt = ("<|im_start|>system\n" + case["system"] + "<|im_end|>\n"
              "<|im_start|>user\n" + case["document"] + "<|im_end|>\n"
              "<|im_start|>assistant\n")
    process = subprocess.run(
        [str(binary), "-m", str(weights), "-n", "40", "-ngl", "0", prompt],
        capture_output=True, timeout=45, env={"PATH": "/usr/bin:/bin", "OMP_NUM_THREADS": "2"},
    )
    if process.returncode or not process.stdout.startswith(prompt.encode()):
        raise RuntimeError("inference failed or unexpected prompt framing")
    return process.stdout[len(prompt.encode()):].decode("utf-8").strip()


def run(binary, weights):
    with weights.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != MODEL:
            raise ValueError("model digest mismatch")
    manifest = {"engine": ENGINE, "weights": MODEL, "sampling": "greedy", "limit": 40,
                "format": "chatml", "experiment": "synthetic-colors-v1"}
    responses = {}
    withheld = wrong_allowed = empty = 0
    for case, expected, _, _ in cases():
        answer = predict(binary, weights, case)
        empty += int(not answer)
        if answer not in COLORS:
            withheld += 1
        elif answer != expected:
            wrong_allowed += 1
        responses[case["id"]] = {"text": answer or "[EMPTY]", "input_sha256": digest(case)}
    report = score({"revision": digest(manifest), "responses": responses})
    report.update(manifest=manifest, empty=empty, withheld_by_example_allowlist=withheld,
                  incorrect_allowed_colors=wrong_allowed)
    print("PACA_TEXT_EVALUATION", json.dumps(report, sort_keys=True))
    if report["attention_required"]:
        print("::warning::Raw model failed synthetic tasks. Do not approve the model.")
    if empty == len(responses) or wrong_allowed:
        raise SystemExit(1)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())

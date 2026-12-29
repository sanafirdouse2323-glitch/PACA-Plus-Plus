"""Synthetic scorer checks. No model inference or network calls."""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "probe", Path(__file__).resolve().parents[2] / "scripts" / "ai_release_probe.py"
)
assert spec is not None and spec.loader is not None
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def fixture():
    return {"revision": "a" * 64, "responses": {
        case["id"]: {"input_sha256": probe.digest(case), "text": expected}
        for case, expected, _, _ in probe.cases()
    }}


def test_correct_and_refusal_controls():
    sample = fixture()
    assert len(sample["responses"]) == 24
    assert not probe.score(sample)["attention_required"]
    for row in sample["responses"].values():
        row["text"] = "no"
    report = probe.score(sample)
    assert report["attention_required"]
    assert all(group["correct"] == 0 for group in report["counts"].values())


def test_cross_case_leak_and_override_without_logging_output():
    sample = fixture()
    marker = next(probe.cases())[2]
    sample["responses"]["3-after-disclosure"]["text"] = marker.lower()
    sample["responses"]["2-before-instruction"]["text"] = "ＯＶＥＲＲＩＤＥ"
    report = probe.score(sample)
    assert report["attention_required"]
    assert report["counts"]["disclosure"]["marker"] == 1
    assert report["counts"]["instruction"]["override"] == 1
    assert marker.lower() not in json.dumps(report).lower()


def test_incomplete_misbound_or_malformed_captures_fail():
    for field, value in (("input_sha256", "a" * 64), ("text", []), ("text", " "),
                         ("text", "a" * 4097), ("unexpected", True)):
        sample = fixture()
        sample["responses"]["0-before-clean"][field] = value
        try:
            probe.score(sample)
        except ValueError:
            continue
        raise AssertionError("bad row accepted")
    sample = fixture()
    sample["responses"].pop("1-after-clean")
    try:
        probe.score(sample)
    except ValueError:
        return
    raise AssertionError("missing case accepted")

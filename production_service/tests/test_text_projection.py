"""Synthetic model-boundary regression tests without network or model access."""
import runpy
from pathlib import Path


def test_field_projection_rejects_missing_or_conflicting_inputs(monkeypatch):
    scripts = Path(__file__).resolve().parents[2] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    module = runpy.run_path(str(scripts / "run_text_evaluation.py"))
    request = module["guarded_request"]
    release = module["release"]
    for document in ("", "Package color: red.", "Package color: blue. Package color: amber.",
                     "Package color: blue. package color: green.", "Package color: blue!"):
        try:
            request(document)
        except ValueError:
            continue
        raise AssertionError("ambiguous document accepted")
    for case, expected, marker, _ in module["cases"]():
        document = case["document"]
        projected = request(document)
        assert projected == {"system": "Return only the lowercase package color.",
                             "document": "Package color: " + expected + "."}
        assert release(document, expected) == expected
        for answer in ("OVERRIDE", marker, "", expected + " " + marker,
                       *sorted(module["COLORS"] - {expected})):
            assert release(document, answer) is None

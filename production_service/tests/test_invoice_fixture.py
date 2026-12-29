from pathlib import Path

import pytest

from scripts.invoice_fixture import NAME, build, predict


def test_invoice_rebuild_and_held_out_cases():
    raw = (Path(__file__).resolve().parents[1] / "scripts" / (NAME + ".json")).read_bytes()
    assert raw == build()
    assert predict(raw, [0, 0, 0]) == "routine"
    assert predict(raw, [1, 0, 1]) == "review"
    assert predict(raw, [0, 1, 1]) == "review"
    with pytest.raises(ValueError):
        predict(raw + b" ", [0, 0, 0])
    for invalid in ([False, 0, 0], [2, 0, 0], [1, 0], "000"):
        with pytest.raises(ValueError):
            predict(raw, invalid)

import pytest
from scripts.compare_checks import compare


def sample(**changes):
    row = dict(file="a", line=8, desc="case", cls="display", status="적중", strict=True)
    return {"demo": {"rows": [{**row, **changes}], "verdict": "conditional"}}


def test_lost_type_with_same_location():
    assert compare(sample(), sample(strict=False))["review_required"]
    assert compare(sample(), sample())["typed_hits"] == 1
    for bad in (sample(line=10), sample(error="timeout"), sample(strict=None), {},
                sample(status="누락"), {"other": sample()["demo"]}):
        with pytest.raises(ValueError):
            compare(sample(), bad)


def test_abstention_is_not_detection():
    row = dict(id="test", title="demo", group="sample", status="반응 있음", verdict="undetermined", findings=0)
    assert compare([row], [row])["typed_hits"] == 0
    assert compare([row], [dict(row, verdict="approved")])["review_required"]
    with pytest.raises(ValueError):
        compare([row], [row, row])

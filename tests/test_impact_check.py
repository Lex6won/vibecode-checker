"""The comparison must reject regressions even if aggregate scores match."""

import importlib.util
from copy import deepcopy
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("impact", Path(__file__).parents[1] / "scripts/check_impact.py")
impact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(impact)


def baseline():
    clean = dict(
        source="a",
        profile="p",
        rules="r",
        kind="safe",
        rows=[],
        complete=True,
        scanned=2,
        skipped=[],
        deployment_hold=False,
        verdict="approved",
    )
    risk = dict(
        clean,
        kind="risk",
        deployment_hold=True,
        verdict="conditional",
        rows=[dict(file="a", line=1, rule="R", confidence="likely", decision="warn")],
    )
    return dict(
        environment="env",
        corpus="fixed",
        trees={"a": clean, "b": risk},
        performance=dict(files=2, seconds=2, peak_python_bytes=200),
    )


@pytest.mark.parametrize(
    "case,change",
    [
        ("b", {"rows": []}),
        ("b", {"verdict": "undetermined"}),
        ("b", {"deployment_hold": False}),
        ("a", {"scanned": 1}),
        ("a", {"verdict": "conditional", "deployment_hold": True}),
        ("a", {"source": "different"}),
        ("a", {"complete": False}),
        ("a", {"rows": [{}]}),
    ],
)
def test_reject_each_regression(case, change):
    before = baseline()
    after = deepcopy(before)
    assert not impact.compare(before, after)
    after["trees"][case].update(change)
    assert impact.compare(before, after)


def test_missing_and_cost():
    before = baseline()
    for k in ("seconds", "peak_python_bytes"):
        after = deepcopy(before)
        after["performance"][k] *= 1.11
        assert impact.compare(before, after)
    del after["trees"]["a"]
    assert impact.compare(before, after) == ["case inventory changed"]

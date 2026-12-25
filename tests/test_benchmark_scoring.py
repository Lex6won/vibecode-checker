"""경계 사례의 정답과 과거 엔진 동작을 구분한다."""
import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "benchmark", Path(__file__).resolve().parents[1] / "scripts" / "run_benchmark.py"
)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)


def test_out_of_scope_examples_are_still_scanned():
    golden = json.loads((bench.REPO / "tests/fixtures/golden_repro_v1.json").read_text(encoding="utf8"))
    samples = bench.boundary_samples()
    assert sorted(samples) == sorted(golden["line_samples"]) == ["h_hard_variants/UserController.java"]
    for name, code in samples.items():
        report = bench.scan_code(code, filename=name)
        rows = [[Path(f.location.file).name, f.location.line, f.rule_id, f.decision.value,
                 f.severity.value, f.engine, bool(f.suppressed)] for f in report.findings]
        assert rows == golden["line_samples"][name]
        assert len([line for line in code.splitlines() if line]) == 2
        assert not (bench.PROJECTS / name).exists()


def test_unlabelled_or_shadowing_boundary_sample_rejected(monkeypatch, tmp_path):
    manifest = bench.load_manifest()
    monkeypatch.setattr(bench, "load_manifest", lambda: manifest)
    monkeypatch.setattr(bench, "PROJECTS", tmp_path)
    name, rows = next(iter(manifest["boundary_samples"].items()))
    rows[1] = "extra"
    with pytest.raises(ValueError):
        bench.boundary_samples()
    rows.pop(1)
    (tmp_path / name).mkdir(parents=True)
    with pytest.raises(ValueError):
        bench.boundary_samples()


def boundaries():
    return {c["id"]: c for c in bench.load_manifest()["cases"] if c["kind"] == "hard_variant"}


def finding(case, rule):
    return dict(file=case["file"], line=case["line"], rule_id=rule)


def test_boundary_truth_is_independent_of_historical_expectations():
    cases = boundaries()
    hits = [finding(cases["B-92"], "unrelated"), finding(cases["D-08"], cases["D-08"]["expected_rule_ids"][0])]
    hits.append(dict(finding(cases["H-07"], "primary"), also_matched=cases["H-07"]["expected_rule_ids"]))
    rows = bench.score_boundaries([cases[k] for k in ("B-92", "D-08", "H-07", "H-09")], hits)
    assert [r["result"] for r in rows] == ["TN", "FP", "TP", "FN"]
    assert rows[2]["matched_rule"] in cases["H-07"]["expected_rule_ids"]
    assert bench.boundary_counts(rows)["in_scope"] == {"TP": 1, "TN": 1, "FP": 1, "FN": 0}
    assert bench.boundary_counts(rows)["outside"]["FN"] == 1


@pytest.mark.parametrize("extension", ["py", "mjs", "cjs", "js", "jsx", "ts", "tsx", "mts", "cts"])
def test_scope(extension):
    case = dict(boundaries()["H-07"], file="module." + extension)
    assert bench.score_boundaries([case], [])[0]["in_scope"]


def test_invalid_or_ambiguous_labels_rejected():
    case = boundaries()["B-92"]
    for bad in (dict(truth=None), dict(truth="other"), dict(expected_rule_ids=[]),
                dict(expected_rule_ids="rule"), dict(kind="typo")):
        assert bench.self_validate([{**case, **bad}])
    assert bench.self_validate([case, case])
    assert not bench.self_validate(bench.load_manifest()["cases"])


def test_unrelated_nearby_hit_never_becomes_tp():
    cases = bench.load_manifest()["cases"]
    for case in cases:
        assert bench.match(case, finding_list := [finding(case, "unrelated")]) is None
        if case["kind"] == "known_gap":
            finding_list[0]["category"] = case["category"]
            assert bench.match(case, finding_list) is not None

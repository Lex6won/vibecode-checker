import hashlib
import json
from pathlib import Path

import pytest

from gvskb.gate import attach_gate
from gvskb.recheck import compare_reports, verify_pair
from gvskb.report import render_markdown
from gvskb.sbom import to_cyclonedx
from gvskb.scanner import scan_path


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_bind_report_to_external_digest_and_correct_sbom(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "view.py").write_text("print(1)")
    current = attach_gate(scan_path(root))
    previous = attach_gate(scan_path(root))
    report, bom = tmp_path/"doc.json", tmp_path/"bom.json"
    report.write_text(current.model_dump_json(), "utf8")
    bom.write_text(json.dumps(to_cyclonedx(None, inspection_id=current.inspection_id)), "utf8")
    expected = digest(report)
    assert verify_pair(report, expected, bom, digest(bom)) == current.inspection_id
    with pytest.raises(ValueError):
        verify_pair(report, expected, bom)
    bom.write_text(json.dumps(to_cyclonedx(None, inspection_id=previous.inspection_id)), "utf8")
    with pytest.raises(ValueError):
        verify_pair(report, expected, bom, digest(bom))
    report.write_bytes(report.read_bytes()+b" ")
    with pytest.raises(ValueError):
        verify_pair(report, expected)


def test_new_retained_and_unverified_are_distinct(tmp_path):
    target = tmp_path / "view.py"
    target.write_text("x = eval(value)")
    old = attach_gate(scan_path(tmp_path))
    cp = attach_gate(scan_path(tmp_path))
    assert old.findings and old.findings[0].match_fingerprint
    summary = compare_reports(old, cp)
    assert summary["comparable"] and summary["retained"] and not summary["new"]
    target.write_text("print(42)")
    new = attach_gate(scan_path(tmp_path))
    assert compare_reports(old, new)["not_observed"]
    assert compare_reports(new, old)["new"]
    (tmp_path / "go.mod").write_text("module example.invalid")
    limited = attach_gate(scan_path(tmp_path))
    limited.comparison = compare_reports(old, limited)
    assert limited.comparison["unverified"] and not limited.comparison["not_observed"]
    assert "재확인" in render_markdown(limited)
    limited.target = "another project"
    with pytest.raises(ValueError):
        compare_reports(old, limited)


def test_golden_update_preserves_independent_line_samples(tmp_path):
    from gvskb.repro import write_golden, load_golden
    path = tmp_path/"golden.json"
    write_golden({"line_samples": {"sample": [1]}}, path)
    write_golden({"projects": {}}, path)
    assert load_golden(path)["line_samples"] == {"sample": [1]}

import hashlib
import json

from gvskb.gate import gate_status
from gvskb.report import render_html, render_sarif, render_markdown
from gvskb.scanner import scan_path

def test_pilot_capability_is_advertised(capsys):
    from argparse import Namespace
    from gvskb.cli import _cmd_status

    assert _cmd_status(Namespace(json=True)) == 0
    assert json.loads(capsys.readouterr().out)["pilot_evidence_version"] == 1


def test_pattern_privacy_across_outputs(tmp_path, monkeypatch):
    monkeypatch.setenv("GVSKB_PILOT_COVERAGE", "strict")
    audit = tmp_path / "audit"
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(audit))
    src = tmp_path / "src"
    src.mkdir()
    patterns = tmp_path / "rules.yaml"
    patterns.write_text(r"patterns: [{name: Staff, regex: 'STAFF-\d{7}'}]", encoding="utf8")
    token = "STAFF-9321468"
    for ext in "py pyw jsx js ts tsx cjs mjs cts mts".split():
        (src / ("sample." + ext)).write_text(f'print("{token} {token}")\n', encoding="utf8")
    (src / "data.csv").write_text((token+"\n")*51, encoding="utf8")
    report = scan_path(src, pii_patterns=patterns)
    logs = list(audit.glob("*.jsonl"))
    assert logs and all(token not in f.read_text(encoding="utf8") for f in logs)
    assert report.source_snapshot.file_count == 11
    assert report.pii_patterns["hits"] == 60
    assert report.pii_patterns["digest"] == hashlib.sha256(patterns.read_bytes()).hexdigest()
    assert report.pii_patterns["truncated_files"] == 1
    assert not report.coverage.complete
    assert gate_status(report)["verdict"] not in {"pass", "allow"}
    for output in (report.model_dump_json(), render_markdown(report), render_html(report),
                   json.dumps(render_sarif(report))):
        assert token not in output
    assert sum("2건 (원문 제외)" in f.evidence for f in report.findings) == 10

def test_bad_syntax_prevents_pilot_clearance(tmp_path, monkeypatch):
    monkeypatch.setenv("GVSKB_PILOT_COVERAGE", "strict")
    (tmp_path / "broken.py").write_text("def broken(")
    (tmp_path / "broken.ts").write_text("const x = ;")
    report = scan_path(tmp_path)
    assert not report.coverage.complete
    files = {f for item in report.engines.analysis_skips if item.engine == "pilot-parser" for f in item.files}
    assert files == {"broken.py", "broken.ts"}


def test_policy_seals_and_empty_patterns(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("print(1)\n")
    patterns = tmp_path / "patterns.yaml"
    patterns.write_text("patterns: []")
    profiles = ["admin-network", "internal-db-query", "public-default-strict",
                "web-civil-service", "civil-complaint-chatbot"]
    reports = [scan_path(src, profile=x, pii_patterns=patterns) for x in profiles]
    assert [r.profile for r in reports] == profiles
    assert len({r.profile_digest for r in reports}) == 5
    assert all(not r.coverage.complete for r in reports)

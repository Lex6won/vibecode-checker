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


def test_policy_snapshot_is_per_scan_not_per_file(tmp_path, monkeypatch):
    from gvskb import scanner

    calls = []
    original = scanner.load_profile

    def tracked(profile):
        calls.append(profile)
        return original(profile)

    monkeypatch.setattr(scanner, "load_profile", tracked)
    for ext in ("py", "js", "ts", "csv"):
        (tmp_path / ("source." + ext)).write_text("n = 1\n", encoding="utf8")
    one = scan_path(tmp_path, profile="internal-db-query")
    two = scan_path(tmp_path, profile="public-default-strict")
    assert one.profile_digest != two.profile_digest
    assert calls == ["internal-db-query", "public-default-strict"]


def test_invalid_yaml_types_cannot_create_numeric_pattern_hits(tmp_path):
    src = tmp_path / "source.py"
    src.write_text("n = 123\n", encoding="utf8")
    rules = tmp_path / "patterns.yaml"
    rules.write_text("patterns: [{name: Example, regex: 123}]", encoding="utf8")
    report = scan_path(src, pii_patterns=rules)
    assert report.pii_patterns["invalid"] and not report.coverage.complete
    assert report.pii_patterns["hits"] == 0


def test_separate_patterns_on_same_line_and_near_misses(tmp_path):
    src = tmp_path / "source"
    src.mkdir()
    rules = tmp_path / "patterns.yaml"
    rules.write_text("patterns: [{name: Staff, regex: 'STAFF-[0-9]{7}'}, "
                     "{name: Team, regex: 'TEAM-[A-Z]{4}'}]", encoding="utf8")
    for ext in ("py", "js", "ts"):
        (src / ("pair." + ext)).write_text('v = "STAFF-2345678 TEAM-DEMO"\n', encoding="utf8")
        (src / ("control." + ext)).write_text('v = "STAFF-23456 TEAM-6789"\n', encoding="utf8")
    report = scan_path(src, pii_patterns=rules)
    found = [x for x in report.findings if x.rule_id == "GOV-PII-ORGPATTERN-001"]
    assert len(found) == 6
    for ext in ("py", "js", "ts"):
        rows = [x for x in found if x.location.file == "pair." + ext]
        assert len(rows) == 2
        assert all(any(label in row.why_it_matters for row in rows) for label in ("Staff", "Team"))
    assert "STAFF-2345678" not in report.model_dump_json()
    assert "TEAM-DEMO" not in report.model_dump_json()


def test_same_line_pattern_identity_survives_reorder_and_partial_fix(tmp_path):
    src = tmp_path / "source.ts"
    spec = tmp_path / "privacy.yaml"
    staff = "{name: Staff, regex: 'STAFF-[0-9]{7}'}"
    team = "{name: Team, regex: 'TEAM-[A-Z]{4}'}"

    def keys(order, value):
        spec.write_text("patterns: [" + ", ".join(order) + "]", encoding="utf8")
        src.write_text('const ref = "' + value + '";\n', encoding="utf8")
        result = scan_path(src, pii_patterns=spec)
        return {f.why_it_matters.split("**기관 패턴:** ")[-1]: (f.id, f.match_fingerprint)
                for f in result.findings if f.rule_id == "GOV-PII-ORGPATTERN-001"}

    both = "STAFF-2345678 TEAM-DEMO"
    original = keys([staff, team], both)
    assert len(original) == 2
    assert original["Staff"][0] != original["Team"][0]
    assert original["Staff"][1] != original["Team"][1]
    assert keys([team, staff], both) == original
    assert keys([staff, team], "TEAM-DEMO") == {"Team": original["Team"]}

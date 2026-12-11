"""발견 지문(match_fingerprint, gvskb.fingerprint) — 줄이 밀려도 같고, 그 자리 코드가 바뀌면 다르다(설계 20 §3 WP3·WP5).

라벨·재검토가 줄 번호에 묶이면 소스가 한 줄만 바뀌어도 전부 어긋난다. 지문은 룰·경로·앞뒤 2줄 코드 모양으로 발견을 가리킨다.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from gvskb import field_labels, fingerprint
from gvskb.scanner import scan_code, scan_path

REPO = Path(__file__).resolve().parent.parent

FLASK_DEBUG = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"       # GOV-FLASK-DEBUG-001
BARE = "def f():\n    try:\n        pass\n    except:\n        pass\n"                      # KISA-PY-ERR-03


def _fps(code: str, name: str = "app.py") -> dict[str, str]:
    return {f.rule_id: f.match_fingerprint for f in scan_code(code, filename=name).findings}


def _ids(code: str, name: str = "app.py") -> dict[str, str]:
    return {f.rule_id: f.id for f in scan_code(code, filename=name).findings}


def _gate():
    spec = importlib.util.spec_from_file_location("precision_gate", REPO / "scripts" / "precision_gate.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_every_finding_carries_a_versioned_fingerprint() -> None:
    fps = _fps(FLASK_DEBUG)
    assert "GOV-FLASK-DEBUG-001" in fps
    for v in fps.values():
        assert v and v.startswith("v1:") and len(v.split("#")[0]) == len("v1:") + 16


def test_line_shift_keeps_fingerprint_but_changes_id() -> None:
    """위에 주석·빈 줄이 끼어도 지문은 같다. 옛 id 는 줄 번호가 들어가 바뀐다 — 그게 지문이 필요한 이유다."""
    shifted = "# 머리말 주석\n\n" + FLASK_DEBUG
    assert _fps(FLASK_DEBUG) == _fps(shifted)
    assert _ids(FLASK_DEBUG)["GOV-FLASK-DEBUG-001"] != _ids(shifted)["GOV-FLASK-DEBUG-001"]


def test_string_and_number_changes_inside_window_do_not_change_fingerprint() -> None:
    """문자열·숫자 리터럴만 바뀐 것은 같은 자리다(포트 번호·메시지 수정)."""
    a = FLASK_DEBUG.replace("app.run(debug=True)", "app.run(debug=True, port=5000)  # 개발")
    b = FLASK_DEBUG.replace("app.run(debug=True)", "app.run(debug=True, port=8080)  # 운영 전환 예정")
    assert _fps(a)["GOV-FLASK-DEBUG-001"] == _fps(b)["GOV-FLASK-DEBUG-001"]


def test_code_change_in_window_changes_fingerprint() -> None:
    """창 안의 코드가 바뀌면(이웃 줄의 식별자) 새 지문이다 — 그 자리는 다시 봐야 한다."""
    changed = FLASK_DEBUG.replace("app = Flask(__name__)", "application = Flask(__name__)")
    assert _fps(FLASK_DEBUG)["GOV-FLASK-DEBUG-001"] != _fps(changed)["GOV-FLASK-DEBUG-001"]


def test_different_paths_and_rules_give_different_fingerprints() -> None:
    assert _fps(FLASK_DEBUG, "a/app.py")["GOV-FLASK-DEBUG-001"] != _fps(FLASK_DEBUG, "b/app.py")["GOV-FLASK-DEBUG-001"]
    assert fingerprint.compute("R1", "x.py", ("a",)) != fingerprint.compute("R2", "x.py", ("a",))
    assert fingerprint.compute("R1", "x.py", ("a",)) == fingerprint.compute("R1", ".\\x.py", ("a",))     # 구분자·./ 무시


def test_repeated_identical_windows_get_ordinals() -> None:
    """복붙된 같은 코드가 두 번이면 두 번째는 `#2` — 둘이 한 발견으로 합쳐지지 않는다."""
    code = BARE + "\n\n" + BARE.replace("def f", "def f")      # 완전히 같은 블록 두 번
    fs = [f for f in scan_code(code, filename="svc.py").findings if f.rule_id == "KISA-PY-ERR-03"]
    assert len(fs) == 2
    first, second = sorted(fs, key=lambda f: f.location.line)
    assert "#" not in first.match_fingerprint
    assert second.match_fingerprint == first.match_fingerprint + "#2"


def test_fingerprint_from_source_matches_scan_result(tmp_path: Path) -> None:
    """소스만으로 만든 지문 == 검사가 붙인 지문. 발견이 없는 자리(오탐 라벨)도 같은 규칙으로 키를 만들 수 있다."""
    (tmp_path / "app.py").write_text("\n\n" + FLASK_DEBUG, encoding="utf-8")
    report = scan_path(str(tmp_path))
    hit = next(f for f in report.findings if f.rule_id == "GOV-FLASK-DEBUG-001")
    assert hit.match_fingerprint == fingerprint.fingerprint_from_source(
        (tmp_path / "app.py").read_text(encoding="utf-8"), hit.rule_id, hit.location.file, hit.location.line)
    assert all(f.match_fingerprint for f in report.findings)     # 폴더 검사의 모든 발견에 지문이 있다


def test_tree_findings_outside_scan_code_get_fingerprints(tmp_path: Path) -> None:
    """비밀 파일 발견(secret-file 엔진, scan_code 밖)에도 파일을 다시 읽어 지문을 붙인다."""
    (tmp_path / "id_rsa").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "A" * 60 + "\n-----END RSA PRIVATE KEY-----\n",
                                     encoding="utf-8")
    (tmp_path / "app.py").write_text(FLASK_DEBUG, encoding="utf-8")
    report = scan_path(str(tmp_path))
    engines = {f.engine for f in report.findings}
    assert report.findings and all(f.match_fingerprint for f in report.findings), engines


def test_attach_without_text_still_separates_lines() -> None:
    from gvskb.schema import CodeLocation, Decision, Finding, Severity
    mk = lambda line: Finding(id=f"R1:{line}", rule_id="R1", title="t", plain_title="t", severity=Severity.low,  # noqa: E731
                              decision=Decision.warn, category="c", location=CodeLocation(file="x.py", line=line),
                              why_it_matters="w")
    a, b = mk(3), mk(9)
    fingerprint.attach([a, b], None)
    assert a.match_fingerprint and a.match_fingerprint != b.match_fingerprint


# ── 정밀도 게이트: 지문 키 ──────────────────────────────────────────────────────────────────────────────


def _row(file: str, line: int, rule: str, fp: str = "", decision: str = "warn") -> dict:
    return {"file": file, "line": line, "rule": rule, "decision": decision, "severity": "high",
            "confidence": "likely", "fingerprint": fp}


def _snap(rows: list[dict], root: str = "/x/proj") -> dict:
    return {"engine_version": "0.0", "trees": {"proj": {"root": root, "rows": rows, "skipped": [], "seconds": 1.0,
                                                        "scanned": 1}}}


def test_gate_matches_label_by_fingerprint_before_location() -> None:
    pg = _gate()
    snap = _snap([_row("a.py", 12, "R1", "v1:aaaa")])          # 라벨은 1번 줄에 적었지만 지금은 12번 줄
    labels = [{"tree": "proj", "file": "a.py", "line": 1, "rule": "R1", "verdict": "fp", "fingerprint": "v1:aaaa"},
              {"tree": "proj", "file": "a.py", "line": 1, "rule": "R1", "verdict": "tp", "fingerprint": "v1:aaaa"}]
    v = pg.evaluate_labels(snap, labels)
    assert len(v) == 1 and v[0]["verdict"] == "fp" and v[0]["matched_by"] == "fingerprint" and v[0]["hit_line"] == 12
    p = pg.precision_by_rule(snap, labels)["R1"]
    assert p["tp"] == 1 and p["fp_reported"] == 1
    # 지문이 안 맞으면 위치로 돌아간다(옛 라벨·바뀐 코드).
    loc_only = [{"tree": "proj", "file": "a.py", "line": 12, "rule": "R1", "verdict": "fp", "fingerprint": "v1:zzzz"}]
    v2 = pg.evaluate_labels(snap, loc_only)
    assert len(v2) == 1 and v2[0]["matched_by"] == "location"


def test_gate_diff_pairs_by_fingerprint_when_both_sides_have_it() -> None:
    pg = _gate()
    before = _snap([_row("a.py", 1, "R1", "v1:aaaa", "block"), _row("a.py", 5, "R2", "v1:bbbb")])
    after = _snap([_row("a.py", 3, "R1", "v1:aaaa", "warn"), _row("a.py", 7, "R2", "v1:cccc")])
    d = pg.diff_snapshots(before, after)["proj"]
    assert [c["after"]["line"] for c in d["changed"]] == [3]          # 줄이 밀렸지만 같은 발견 — 판정 변화만 보고
    assert [r["fingerprint"] for r in d["removed"]] == ["v1:bbbb"] and [r["fingerprint"] for r in d["added"]] == ["v1:cccc"]
    # 옛 스냅샷(지문 없음)과 비교하면 위치 키로 돌아간다.
    old = _snap([_row("a.py", 1, "R1"), _row("a.py", 5, "R2")])
    d2 = pg.diff_snapshots(old, after)["proj"]
    assert len(d2["added"]) == 2 and len(d2["removed"]) == 2


def test_migrate_labels_fills_fingerprint_from_rows_and_source(tmp_path: Path) -> None:
    """옛 라벨(file·line·rule)에 지문을 채운다 — 발견 행이 있으면 행에서, 없는 자리(fp)는 소스 트리를 읽어서."""
    pg = _gate()
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text(FLASK_DEBUG, encoding="utf-8")
    (root / "svc.py").write_text("x = 1\n" + BARE, encoding="utf-8")       # 발견 없는 자리로 쓸 파일
    snap = pg.take_snapshot([str(root)])
    tree = snap["trees"]["proj"]
    assert all(r["fingerprint"] for r in tree["rows"])
    labels = [
        {"tree": "proj", "file": "app.py", "line": 3, "rule": "GOV-FLASK-DEBUG-001", "verdict": "tp"},
        {"tree": "proj", "file": "svc.py", "line": 2, "rule": "GOV-SQL-INJECTION-001", "verdict": "fp"},   # 지금 발견 없음
        {"tree": "proj", "file": "none.py", "line": 1, "rule": "R9", "verdict": "fp"},                     # 파일 없음
        {"tree": "proj", "file": "app.py", "line": 3, "rule": "GOV-FLASK-DEBUG-001", "verdict": "tp", "fingerprint": "v1:keep"},
    ]
    res = pg.migrate_labels(snap, labels)
    assert (res["filled_from_rows"], res["filled_from_source"], res["already"], len(res["unmatched"])) == (1, 1, 1, 1)
    row_fp = next(r["fingerprint"] for r in tree["rows"] if r["rule"] == "GOV-FLASK-DEBUG-001")
    assert labels[0]["fingerprint"] == row_fp
    assert labels[1]["fingerprint"] == fingerprint.fingerprint_from_source(
        (root / "svc.py").read_text(encoding="utf-8"), "GOV-SQL-INJECTION-001", "svc.py", 2)
    assert "fingerprint" not in labels[2] and labels[3]["fingerprint"] == "v1:keep"
    # 채운 라벨은 지문으로 대조되고 위반이 없다.
    assert pg.evaluate_labels(snap, labels[:2]) == []
    # CLI 경로 — 못 채운 라벨이 있으면 1.
    (tmp_path / "snap.json").write_text(json.dumps(snap), encoding="utf-8")
    (tmp_path / "labels.json").write_text(json.dumps(labels[:2]), encoding="utf-8")
    out = tmp_path / "out.json"
    assert pg.main(["migrate-labels", str(tmp_path / "snap.json"), "--labels", str(tmp_path / "labels.json"),
                    "--out", str(out)]) == 0
    assert all(lab["fingerprint"] for lab in json.loads(out.read_text(encoding="utf-8")))


# ── 현장 라벨: fp: 선택자와 기록 ───────────────────────────────────────────────────────────────────────


@pytest.fixture
def labels_file(tmp_path: Path, monkeypatch):
    p = tmp_path / "labels.jsonl"
    monkeypatch.setenv(field_labels.ENV_PATH, str(p))
    field_labels.reset_cache()
    yield p
    field_labels.reset_cache()


def test_field_label_selector_fp_and_record_carry_fingerprint(tmp_path: Path, labels_file: Path) -> None:
    rep = scan_code(FLASK_DEBUG, filename="app.py")
    out = tmp_path / "r.json"
    out.write_text(rep.model_dump_json(), encoding="utf-8")
    fp = next(f.match_fingerprint for f in rep.findings if f.rule_id == "GOV-FLASK-DEBUG-001")
    gate = tmp_path / "gate.json"
    rec = field_labels.add_label(out, f"fp:{fp}", "fp", "개발용 설정 파일", gate_labels=gate)
    assert rec["rule"] == "GOV-FLASK-DEBUG-001" and rec["fingerprint"] == fp
    rows = json.loads(gate.read_text(encoding="utf-8"))
    assert rows[0]["fingerprint"] == fp and rows[0]["verdict"] == "fp"
    # 같은 지문을 다시 적으면 바꿔 넣는다(중복 행 없음).
    field_labels.add_label(out, fp, "tp", gate_labels=gate)      # 'v1:' 접두만으로도 선택
    rows = json.loads(gate.read_text(encoding="utf-8"))
    assert len(rows) == 1 and rows[0]["verdict"] == "tp"
    # 미탐(fn) 기록은 지문이 없다(발견이 없으니).
    fn = field_labels.add_label(out, "GOV-PII-STORE-001@app.py:9", "fn")
    assert fn["fingerprint"] is None

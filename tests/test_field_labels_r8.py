"""현장 되먹임 라벨(field_labels) — 2026-12-04(8회차 구조 개선 WP4).

Tricorder 기준: 라벨 10건 이상 · 오탐률 10% 이상이면 보호관찰(차단→검토), 25% 이상이면 참고. 발견은 지우지 않는다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb import cli, field_labels
from gvskb.scanner import scan_code

BARE = "def f():\n    try:\n        pass\n    except:\n        pass\n"          # KISA-PY-ERR-03(경고·medium)
FLASK_DEBUG = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"   # GOV-FLASK-DEBUG-001(차단)


@pytest.fixture
def labels(tmp_path: Path, monkeypatch):
    p = tmp_path / "labels.jsonl"
    monkeypatch.setenv(field_labels.ENV_PATH, str(p))
    field_labels.reset_cache()
    yield p
    field_labels.reset_cache()


def _report(tmp_path: Path, code: str, name: str) -> Path:
    r = scan_code(code, filename=name)
    out = tmp_path / f"{name}.json"
    out.write_text(r.model_dump_json(), encoding="utf-8")
    return out


def test_label_records_anonymised_row_and_stats(tmp_path: Path, labels: Path) -> None:
    rep = _report(tmp_path, BARE, "svc.py")
    rec = field_labels.add_label(rep, "1", "fp", "모니터링 루프 — 의도된 광범위 예외")
    assert rec["rule"] == "KISA-PY-ERR-03" and rec["verdict"] == "fp" and rec["file_name"] == "svc.py"
    assert "svc.py" not in rec["file"] and len(rec["project"]) == 12          # 경로는 해시만
    row = json.loads(labels.read_text(encoding="utf-8").splitlines()[0])
    assert "code" not in row and row["note"].startswith("모니터링")
    s = field_labels.stats()["KISA-PY-ERR-03"]
    assert (s["tp"], s["fp"], s["labels"], s["level"]) == (0, 1, 1, "insufficient")


def test_selector_forms_rule_at_file_line_and_id_prefix(tmp_path: Path, labels: Path) -> None:
    rep = _report(tmp_path, BARE, "svc.py")
    data = json.loads(rep.read_text(encoding="utf-8"))
    fid = data["findings"][0]["id"]
    assert field_labels.add_label(rep, "KISA-PY-ERR-03@svc.py:4", "tp")["line"] == 4
    assert field_labels.add_label(rep, fid[:18], "tp")["rule"] == "KISA-PY-ERR-03"
    fn = field_labels.add_label(rep, "GOV-PII-STORE-001@svc.py:9", "fn", "주민번호 CSV 저장을 못 잡음")
    assert fn["verdict"] == "fn" and fn["rule"] == "GOV-PII-STORE-001"
    with pytest.raises(LookupError):
        field_labels.add_label(rep, "99", "fp")


def test_probation_turns_block_into_review_and_disable_into_low(tmp_path: Path, labels: Path) -> None:
    rep = _report(tmp_path, FLASK_DEBUG, "app.py")
    before = [f for f in scan_code(FLASK_DEBUG, filename="app.py").findings if f.rule_id == "GOV-FLASK-DEBUG-001"]
    assert before and before[0].decision.value == "block"
    # 9건까지는 반영하지 않는다
    for _ in range(9):
        field_labels.add_label(rep, "GOV-FLASK-DEBUG-001@app.py:3", "fp")
    assert all(f.decision.value == "block" for f in scan_code(FLASK_DEBUG, filename="app.py").findings if f.rule_id == "GOV-FLASK-DEBUG-001")
    # 10건째(오탐률 100%) → 참고(낮음·검토), 이유와 수치가 남는다
    field_labels.add_label(rep, "GOV-FLASK-DEBUG-001@app.py:3", "fp")
    after = [f for f in scan_code(FLASK_DEBUG, filename="app.py").findings if f.rule_id == "GOV-FLASK-DEBUG-001"]
    assert after and after[0].decision.value == "warn" and after[0].severity.value == "low"
    assert "현장 오탐률 100%" in (after[0].severity_adjusted or "") and after[0].adjustments[-1]["step"] == "field_labels"
    # 정탐이 쌓이면 풀린다: 오탐 10 · 정탐 90 → 10% → 보호관찰(차단→검토, 등급 유지)
    for _ in range(90):
        field_labels.add_label(rep, "GOV-FLASK-DEBUG-001@app.py:3", "tp")
    mid = [f for f in scan_code(FLASK_DEBUG, filename="app.py").findings if f.rule_id == "GOV-FLASK-DEBUG-001"]
    assert mid[0].decision.value == "warn" and mid[0].severity.value == before[0].severity.value
    for _ in range(20):
        field_labels.add_label(rep, "GOV-FLASK-DEBUG-001@app.py:3", "tp")
    ok = [f for f in scan_code(FLASK_DEBUG, filename="app.py").findings if f.rule_id == "GOV-FLASK-DEBUG-001"]
    assert ok[0].decision.value == "block" and not ok[0].adjustments


def test_off_switch_neither_reads_nor_writes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv(field_labels.ENV_PATH, "off")
    field_labels.reset_cache()
    assert field_labels.labels_path() is None and field_labels.stats() == {}
    rep = _report(tmp_path, BARE, "svc.py")
    with pytest.raises(RuntimeError):
        field_labels.add_label(rep, "1", "fp")


def test_cli_label_and_stats(tmp_path: Path, labels: Path, capsys) -> None:
    rep = _report(tmp_path, BARE, "svc.py")
    assert cli.main(["label", str(rep), "1", "--verdict", "fp", "--note", "의도된 예외"]) == 0
    out = capsys.readouterr().out
    assert "기록: KISA-PY-ERR-03 svc.py:4 → 오탐" in out
    assert cli.main(["label", "--stats"]) == 0
    assert "KISA-PY-ERR-03" in capsys.readouterr().out
    assert cli.main(["label", str(rep)]) == 0                 # 발견 없이 부르면 통계
    assert cli.main(["label", str(rep), "1"]) != 0            # 판정 없음 → 사용법

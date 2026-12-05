"""0.8-4 — 감사로그 기본 켬 · 변조 감지 사슬 · 보존(prune) · doctor/status · `gvskb audit`.

왜. 0.7 까지 감사로그는 환경변수(GVSKB_AUDIT_DIR)가 있어야만 썼다. 운영 PC 에서 변수를 빠뜨리면 점검 이력이 통째로 비었고,
그 사실을 아무도 몰랐다(증빙 없는 점검). 이 시험은 (1) 미설정이면 기본 위치에 쓰고, 끄는 것은 명시(off)로만 되며 doctor 가
그것을 WARN 으로 보이고, (2) 각 줄이 앞 줄과 해시로 이어져 고치거나 지우면 verify 가 잡고, (3) 보존 기간 삭제는 --yes 가 있어야
실제로 지움을 고정한다. 자체 말뭉치 점검(repro·holdout·benchmark·precision_gate)은 기관 감사 기록이 아니므로 기록하지 않는다.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from gvskb import audit
from gvskb.scanner import scan_path


def _rows(d: Path) -> list[dict]:
    out: list[dict] = []
    for p in sorted(d.glob("audit-*.jsonl")):
        out += [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return out


# ---------------------------------------------------------------------------
# 1. 기본 켬 · 끄기는 명시
# ---------------------------------------------------------------------------

def test_default_dir_when_env_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("GVSKB_AUDIT_DIR", raising=False)
    monkeypatch.setattr(audit, "DEFAULT_AUDIT_DIR", tmp_path / "home-audit")
    assert audit.audit_dir() == tmp_path / "home-audit"
    assert audit.summary()["default_dir"] is True and audit.summary()["enabled"] is True


@pytest.mark.parametrize("value", ["off", "OFF", "0", "false", "none", "disabled"])
def test_explicit_off_values(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("GVSKB_AUDIT_DIR", value)
    assert audit.audit_dir() is None
    assert audit.audit_disabled_explicitly() is True
    s = audit.summary()
    assert s["enabled"] is False and s["explicit_off"] is True


def test_scan_records_by_default_in_isolated_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "audit"
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(d))
    src = tmp_path / "p"
    src.mkdir()
    (src / "a.py").write_text('import os\nos.system("ls " + input())\n', encoding="utf-8")
    scan_path(src)
    rows = _rows(d)
    assert rows and rows[0]["event_type"] == "scan"
    assert all(r["chain"] and r["prev_chain"] for r in rows)
    assert rows[0]["prev_chain"] == "genesis"
    for a, b in zip(rows, rows[1:]):
        assert b["prev_chain"] == a["chain"]


def test_corpus_self_checks_do_not_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb import repro

    d = tmp_path / "audit"
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(d))
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text('import os\nos.system("ls " + input())\n', encoding="utf-8")
    repro.scan_project(proj)
    assert not d.exists() or not list(d.glob("audit-*.jsonl")), "자체 말뭉치 점검은 감사 기록이 아니다"
    assert audit.audit_dir() == d, "환경변수는 원래대로 돌려놓는다"


# ---------------------------------------------------------------------------
# 2. 변조 감지 사슬
# ---------------------------------------------------------------------------

def _write_three(d: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(d))
    for i in range(3):
        audit.record_update_intel([f"src-{i}"])
    files = list(d.glob("audit-*.jsonl"))
    assert len(files) == 1
    return files[0]


def test_verify_chain_ok_then_detects_edit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = _write_three(tmp_path / "audit", monkeypatch)
    assert audit.verify_chain(f) == {"ok": True, "rows": 3, "broken_at": None, "reason": ""}
    lines = f.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["redacted_evidence"] = "src-tampered"          # 내용을 고치면
    lines[1] = json.dumps(row, ensure_ascii=False)
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = audit.verify_chain(f)
    assert v["ok"] is False and v["broken_at"] == 2 and v["reason"] == "chain"


def test_verify_chain_detects_deleted_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = _write_three(tmp_path / "audit", monkeypatch)
    lines = f.read_text(encoding="utf-8").splitlines()
    del lines[1]                                        # 한 줄을 지우면 다음 줄의 prev 가 어긋난다
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = audit.verify_chain(f)
    assert v["ok"] is False and v["broken_at"] == 2


def test_verify_chain_detects_truncation_only_at_tail_is_invisible_but_append_continues(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 꼬리 잘림은 사슬만으로는 안 보인다(정직하게 적어 둔다) — 대신 이어 쓰기는 잘린 꼬리의 chain 에서 다시 잇는다.
    f = _write_three(tmp_path / "audit", monkeypatch)
    lines = f.read_text(encoding="utf-8").splitlines()
    f.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    assert audit.verify_chain(f)["ok"] is True
    audit.record_update_intel(["src-9"])
    rows = _rows(tmp_path / "audit")
    assert rows[-1]["prev_chain"] == rows[-2]["chain"] and audit.verify_chain(f)["ok"] is True


def test_legacy_rows_without_chain_are_tolerated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "audit"
    d.mkdir()
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(d))
    f = audit.month_file(d)
    legacy = {"event_type": "scan", "timestamp": "2026-11-01T00:00:00+00:00", "tool": "scan_path"}
    f.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    audit.record_update_intel(["src-1"])
    rows = _rows(d)
    assert "chain" not in rows[0] and rows[1]["prev_chain"] != "genesis"
    assert audit.verify_chain(f)["ok"] is True


def test_corrupt_json_line_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = _write_three(tmp_path / "audit", monkeypatch)
    f.write_text(f.read_text(encoding="utf-8") + "{not json\n", encoding="utf-8")
    v = audit.verify_chain(f)
    assert v["ok"] is False and v["reason"] == "json" and v["broken_at"] == 4
    assert audit.tail(1)[0].get("_corrupt")


# ---------------------------------------------------------------------------
# 3. 보존(prune) — 기본은 지우지 않는다
# ---------------------------------------------------------------------------

def _touch_months(d: Path, months: list[str]) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for ym in months:
        (d / f"audit-{ym}.jsonl").write_text("{}\n", encoding="utf-8")


def test_prune_keeps_recent_months_and_dry_run(tmp_path: Path) -> None:
    d = tmp_path / "audit"
    _touch_months(d, ["202501", "202506", "202511", "202512"])
    now = datetime(2026, 1, 15, tzinfo=timezone.utc)
    planned = audit.prune(d, 3, now=now, dry_run=True)       # 2025-11·12·2026-01 보존
    assert [p.name for p in planned] == ["audit-202501.jsonl", "audit-202506.jsonl"]
    assert len(list(d.glob("*.jsonl"))) == 4, "dry_run 은 지우지 않는다"
    gone = audit.prune(d, 3, now=now)
    assert [p.name for p in gone] == ["audit-202501.jsonl", "audit-202506.jsonl"]
    assert sorted(p.name for p in d.glob("*.jsonl")) == ["audit-202511.jsonl", "audit-202512.jsonl"]
    assert audit.prune(d, 0, now=now) == [], "0 이하는 아무것도 하지 않는다"
    (d / "notes.jsonl").write_text("", encoding="utf-8")
    assert audit.prune(d, 1, now=now) and (d / "notes.jsonl").exists(), "이름 규칙 밖 파일은 건드리지 않는다"


def test_retain_months_env_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(audit.ENV_RETAIN_MONTHS, raising=False)
    assert audit.retain_months() is None
    for bad in ("0", "-3", "abc", ""):
        monkeypatch.setenv(audit.ENV_RETAIN_MONTHS, bad)
        assert audit.retain_months() is None, bad
    monkeypatch.setenv(audit.ENV_RETAIN_MONTHS, "24")
    assert audit.retain_months() == 24


def test_auto_prune_only_when_env_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "audit"
    _touch_months(d, ["202001"])
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(d))
    monkeypatch.delenv(audit.ENV_RETAIN_MONTHS, raising=False)
    audit.record_update_intel(["s"])
    assert (d / "audit-202001.jsonl").exists(), "보존 기간 미설정 = 지우지 않는다"
    monkeypatch.setenv(audit.ENV_RETAIN_MONTHS, "12")
    audit.record_update_intel(["s"])
    assert not (d / "audit-202001.jsonl").exists()


# ---------------------------------------------------------------------------
# 4. doctor · status · CLI
# ---------------------------------------------------------------------------

def test_doctor_warns_when_off_and_ok_when_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb import diagnostics

    monkeypatch.setenv("GVSKB_AUDIT_DIR", "off")
    [c] = diagnostics.check_audit_log()
    assert c["status"] == "warn" and c["value"] == "off"
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(tmp_path / "a"))
    [c] = diagnostics.check_audit_log()
    assert c["status"] == "ok" and c["value"] == str(tmp_path / "a") and "자동 삭제 없음" in c["note"]
    names = [c["name"] for c in diagnostics.run_diagnostics(network=False)["checks"]]
    assert "Audit log" in names


def test_status_json_carries_audit_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(tmp_path / "a"))
    assert cli.main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["audit"]["enabled"] is True and payload["audit"]["dir"] == str(tmp_path / "a")


def test_cli_audit_status_tail_verify_prune(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    d = tmp_path / "audit"
    _write_three(d, monkeypatch)
    _touch_months(d, ["202001"])

    assert cli.main(["audit", "status", "--json"]) == 0
    s = json.loads(capsys.readouterr().out)
    assert s["files"] == 2 and s["enabled"] is True

    assert cli.main(["audit", "tail", "-n", "2", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 2 and rows[-1]["event_type"] == "update_intel"

    assert cli.main(["audit", "verify"]) == 0
    assert "이상 없음" in capsys.readouterr().out

    # prune: --yes 없으면 예정 목록만
    assert cli.main(["audit", "prune", "--months", "12"]) == 0
    out = capsys.readouterr().out
    assert "삭제 예정 audit-202001.jsonl" in out and (d / "audit-202001.jsonl").exists()
    assert cli.main(["audit", "prune", "--months", "12", "--yes"]) == 0
    assert not (d / "audit-202001.jsonl").exists()
    assert cli.main(["audit", "prune"]) == 64, "--months 없으면 usage"

    # 손상 → verify 종료코드 2
    f = next(p for p in d.glob("audit-*.jsonl"))
    lines = f.read_text(encoding="utf-8").splitlines()
    del lines[0]
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert cli.main(["audit", "verify"]) == 2
    assert "손상" in capsys.readouterr().out


def test_cli_audit_when_off(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    monkeypatch.setenv("GVSKB_AUDIT_DIR", "off")
    assert cli.main(["audit", "status"]) == 0
    assert "꺼짐" in capsys.readouterr().out
    assert cli.main(["audit", "verify"]) == 66

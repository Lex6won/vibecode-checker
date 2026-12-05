"""0.8-5 — 위협정보 투명성 로그(`gvskb.intel.translog`): 반입·갱신·거부가 시간순으로, 해시 사슬로 남는가.

왜. 폐쇄망 서버의 판정은 그날 캐시의 위협정보에 달려 있는데 **이력**이 없었다 — 어제 서명 없는 번들이 들어왔다가 오늘 서명본으로
덮였으면 어제 판정의 근거를 아무도 답할 수 없다. 이 시험은 (1) 각 사건이 서명 여부·출처·결과와 함께 적히고, (2) 고치거나 지우면
verify 가 잡고, (3) status --json·doctor 의 intel 요약이 그것을 싣고, (4) CLI 가 보여 줌을 고정한다. 서명이 아니라 해시 사슬임을
문서가 정직하게 말한다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb.intel import translog


@pytest.fixture
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "cache"
    d.mkdir()
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(d))
    return d


def test_record_and_read_roundtrip(cache: Path) -> None:
    row = translog.record("bundle_import", sources=[{"id": "cisa-kev", "item_count": 1300, "as_of": "2026-12-01"}, "osv-malicious"],
                          signed=True, key_id="gg-2026", bundle_sha256="ab" * 32, tool="intel-bundle")
    assert row and row["prev_chain"] == "genesis" and row["chain"]
    rows = translog.read(cache_dir=cache)
    assert len(rows) == 1 and rows[0]["sources"] == [{"id": "cisa-kev", "item_count": 1300, "as_of": "2026-12-01"}, {"id": "osv-malicious"}]
    assert rows[0]["signed"] is True and rows[0]["key_id"] == "gg-2026" and rows[0]["engine_version"]
    assert translog.log_path(cache) == cache / "intel-log.jsonl"


def test_unknown_action_rejected(cache: Path) -> None:
    with pytest.raises(ValueError):
        translog.record("made_up")


def test_chain_links_and_verify_detects_tamper(cache: Path) -> None:
    for i in range(3):
        translog.record("update", sources=[f"s{i}"])
    assert translog.verify(cache) == {"ok": True, "rows": 3, "broken_at": None, "reason": ""}
    rows = translog.read(cache_dir=cache)
    assert rows[1]["prev_chain"] == rows[0]["chain"] and rows[2]["prev_chain"] == rows[1]["chain"]

    p = translog.log_path(cache)
    lines = p.read_text(encoding="utf-8").splitlines()
    edited = json.loads(lines[0])
    edited["signed"] = True                              # 서명 없던 반입을 서명 있던 것으로 고치면
    lines[0] = json.dumps(edited, ensure_ascii=False)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = translog.verify(cache)
    assert v["ok"] is False and v["broken_at"] == 1 and v["reason"] == "chain"

    p.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")   # 첫 줄을 지우면 둘째 줄의 prev 가 어긋난다
    assert translog.verify(cache)["broken_at"] == 1

    # 온전한 파일 끝에 깨진 줄 — verify 는 첫 손상 지점에서 멈추므로 사슬이 온전한 파일로 따로 본다.
    p.unlink()
    translog.record("update", sources=["s"])
    p.write_text(p.read_text(encoding="utf-8") + "garbage\n", encoding="utf-8")
    v = translog.verify(cache)
    assert v["reason"] == "json" and v["broken_at"] == 2
    assert translog.read(cache_dir=cache)[-1].get("_corrupt") == "garbage"


def test_summary_reports_last_import_and_rejects(cache: Path) -> None:
    assert translog.summary(cache)["entries"] == 0 and translog.summary(cache)["chain_ok"] is True
    translog.record("bundle_reject", sources=[], ok=False, signed=False, error="서명 없는 번들")
    translog.record("bundle_import", sources=["cisa-kev"], signed=False, unsigned_import=True)
    translog.record("intel_sync", sources=["cisa-kev", "osv-malicious"], signed=True, key_id="k1")
    s = translog.summary(cache)
    assert s["entries"] == 3 and s["chain_ok"] is True
    assert s["last_action"] == "intel_sync" and s["last_signed"] is True and s["last_unsigned_import"] is False
    assert s["last_sources"] == ["cisa-kev", "osv-malicious"] and s["last_import_at"]
    assert s["reject_count"] == 1 and s["last_reject_at"]
    txt = translog.format_rows(translog.read(cache_dir=cache))
    assert "거부 bundle_reject" in txt and "서명 없음(예외 반입)" in txt and "서명 확인" in txt


def test_write_failure_does_not_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    blocker = tmp_path / "file-not-dir"
    blocker.write_text("x", encoding="utf-8")
    assert translog.record("update", sources=["s"], cache_dir=blocker / "cache") is None
    assert "intel log write failed" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 연결 — CLI 가 사건을 남기고, status/doctor 가 요약을 싣는다
# ---------------------------------------------------------------------------

def test_intel_summary_carries_log(cache: Path) -> None:
    from gvskb import diagnostics

    translog.record("update", sources=["cisa-kev"])
    s = diagnostics.intel_summary()
    assert s["log"]["entries"] == 1 and s["log"]["chain_ok"] is True and s["log"]["last_action"] == "update"


def test_bundle_import_cli_records_event(cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb import cli

    monkeypatch.setenv("GVSKB_INTEL_ALLOW_UNSIGNED", "1")
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    rc = cli.main(["intel-bundle", "import", str(bad), "--allow-unsigned"])
    assert rc != 0
    rows = translog.read(cache_dir=cache)
    assert rows and rows[-1]["action"] == "bundle_reject" and rows[-1]["ok"] is False and rows[-1]["error"]


def test_cli_intel_log_outputs_and_verifies(cache: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    translog.record("update", sources=["cisa-kev"])
    assert cli.main(["intel-log"]) == 0
    out = capsys.readouterr().out
    assert "update" in out and "cisa-kev" in out and "사슬" in out
    assert cli.main(["intel-log", "--json", "-n", "1"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["entries"] == 1 and len(data["rows"]) == 1 and data["verify"]["ok"] is True
    p = translog.log_path(cache)
    p.write_text(p.read_text(encoding="utf-8").replace('"ok": true', '"ok": false'), encoding="utf-8")
    assert cli.main(["intel-log", "--verify"]) == 2
    assert "손상" in capsys.readouterr().out

"""0.8-1 — 결과 계약 정본(`gvskb.contract`) · 게이트·보고서·진단·CLI 가 같은 표를 쓰는가.

왜. 0.7.0 에서 판정 문구를 바꿀 때 체커 한 곳, 포털 세 곳, 포털 시험 한 곳을 손으로 맞췄다. 조건부 사유 `intel_stale` 은
게이트가 내보내면서 설명 표에는 없었다. 이 시험은 (1) 게이트 코드가 내는 사유 키가 모두 열거형 안에 있고, (2) 보고서·진단·CLI 가
`contract` 모듈의 값을 **그대로** 쓰며, (3) 열거형·필드가 골든 스냅샷과 같아 모르는 사이에 바뀌지 않음을 고정한다.
스냅샷이 깨지면 의도한 변경인지 확인하고 `gvskb contract --out tests/fixtures/contract_v1.json` 으로 갱신한다(CHANGELOG 함께).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from gvskb import contract, diagnostics
from gvskb.gate import BLOCK_CRITERIA, CONDITIONAL_CRITERIA, gate_status
from gvskb.schema import SCAN_REPORT_SCHEMA_VERSION, ScanReport

REPO = Path(__file__).resolve().parent.parent
GATE_SRC = (REPO / "src" / "gvskb" / "gate.py").read_text(encoding="utf-8")
GOLDEN = REPO / "tests" / "fixtures" / "contract_v1.json"


def _report(**extra) -> ScanReport:
    base = {
        "target": ".", "scanned_files": [], "skipped_files": [], "findings": [],
        "summary": {"finding_count": 0, "blocked": False, "by_severity": {}, "by_decision": {}},
    }
    base.update(extra)
    return ScanReport.model_validate(base)


# ---------------------------------------------------------------------------
# 1. 열거형이 게이트 코드와 어긋나지 않는다
# ---------------------------------------------------------------------------

def test_every_conditional_key_emitted_by_gate_is_in_enum() -> None:
    emitted = set(re.findall(r'conditional_criteria\.append\("([a-z_]+)"\)', GATE_SRC))
    assert emitted, "게이트 소스에서 conditional_criteria.append 를 하나도 못 찾았다(시험 정규식 점검)"
    assert emitted <= set(contract.CONDITIONAL_CRITERIA), sorted(emitted - set(contract.CONDITIONAL_CRITERIA))
    # 0.7 까지 빠져 있던 키 — 이 시험이 잡는 바로 그 결함.
    assert "intel_stale" in emitted and "intel_stale" in contract.CONDITIONAL_CRITERIA


def test_every_block_key_emitted_by_gate_is_in_enum() -> None:
    emitted = set(re.findall(r'hits\.append\("([a-z_]+)"\)', GATE_SRC))
    emitted |= set(re.findall(r'"criteria":\s*\["([a-z_]+)"\]', GATE_SRC))
    assert emitted, "게이트 소스에서 차단 사유 키를 못 찾았다(시험 정규식 점검)"
    assert emitted <= set(contract.BLOCK_CRITERIA), sorted(emitted - set(contract.BLOCK_CRITERIA))
    assert "external_egress" in emitted


def test_gate_tables_are_the_contract_objects() -> None:
    # 복사본이 아니라 같은 객체 — 한쪽만 고쳐지는 길을 막는다.
    assert BLOCK_CRITERIA is contract.BLOCK_CRITERIA
    assert CONDITIONAL_CRITERIA is contract.CONDITIONAL_CRITERIA
    assert not (set(contract.BLOCK_CRITERIA) & set(contract.CONDITIONAL_CRITERIA)), "차단과 조건부 키가 겹친다"


def test_verdicts_complete_and_consistent() -> None:
    assert set(contract.VERDICTS) == set(contract.VERDICT_ORDER) == {"approved", "conditional", "blocked", "undetermined"}
    tones = [contract.VERDICTS[v]["tone"] for v in contract.VERDICT_ORDER]
    assert sorted(tones) == ["block", "none", "ok", "warn"], "색조는 네 판정이 서로 달라야 한다"
    for v in contract.VERDICT_ORDER:
        d = contract.VERDICTS[v]
        assert d["exit_code"] == contract.EXIT_CODES_BY_FAIL_ON["warn"][v]
        assert "승인" not in d["badge"], f"{v}: 도구는 승인하지 않는다(0.7.0 결정) — 배지에 '승인'을 쓰지 않는다"
        assert d["label"].startswith(d["badge"]), f"{v}: 배지는 문구의 머리여야 화면과 보고서가 같은 말로 읽힌다"
    for policy, table in contract.EXIT_CODES_BY_FAIL_ON.items():
        assert set(table) == set(contract.VERDICT_ORDER), policy
        assert table["blocked"] == (0 if policy == "never" else 2), policy


# ---------------------------------------------------------------------------
# 2. 게이트·보고서·진단·스캐너가 계약 값을 그대로 쓴다
# ---------------------------------------------------------------------------

def test_gate_emits_label_badge_and_criteria_labels() -> None:
    g = gate_status(_report())
    assert g["contract_version"] == contract.CONTRACT_VERSION
    assert g["verdict_label"] == contract.VERDICTS[g["verdict"]]["label"]
    assert g["verdict_badge"] == contract.VERDICTS[g["verdict"]]["badge"]
    assert g["criteria_labels"] == {k: contract.CONDITIONAL_CRITERIA[k] for k in g["conditional_criteria"]}
    for f in contract.GATE_DECISION_FIELDS:
        assert f in g, f"계약이 약속한 gate 필드 {f!r} 가 실제 gate dict 에 없다"


def test_gate_criteria_labels_cover_conditional_report() -> None:
    # 미고정 패키지 하나 → conditional(unpinned …). 라벨은 사유 키마다 하나씩, 문구는 표와 같다.
    rep = _report(scanned_files=["requirements.txt"], dependency_audit={
        "audits": [{"manifest": "requirements.txt", "ecosystem": "pypi", "checks": [{
            "name": "requests", "version": None, "resolved_version": "2.32.0", "version_resolution": "latest-assumed",
            "vulnerabilities": [], "status": "ok",
        }]}],
    })
    g = gate_status(rep)
    assert g["verdict"] == "conditional", g["reason"]
    assert g["conditional_criteria"]
    assert set(g["criteria_labels"]) == set(g["conditional_criteria"])
    for k, label in g["criteria_labels"].items():
        assert label == contract.CONDITIONAL_CRITERIA[k]
    assert g["verdict_label"] == "검토 필요 (보안담당자 확인)" and g["verdict_badge"] == "검토 필요"


def test_report_renderers_use_contract_labels() -> None:
    from gvskb import report as report_mod

    assert report_mod._VERDICT_LABEL == {contract.VERDICTS[v]["tone"]: contract.VERDICTS[v]["label"] for v in contract.VERDICT_ORDER}
    rep = _report()
    g = gate_status(rep)
    assert report_mod._deploy_status(rep) == contract.VERDICTS[g["verdict"]]["tone"]
    md = report_mod.render_markdown(rep)
    assert g["verdict_label"] in md, "마크다운 결론 상자 머리가 gate.verdict_label 과 다르다"


def test_diagnostics_contract_is_contract_export_plus_legacy_keys() -> None:
    gc = diagnostics.gate_contract()
    ex = contract.export()
    assert gc["contract_version"] == contract.CONTRACT_VERSION
    assert gc["verdicts_detail"] == ex["verdicts"]
    assert gc["block_criteria"] == ex["block_criteria"] and gc["conditional_criteria"] == ex["conditional_criteria"]
    assert gc["decision_fields"] == list(contract.GATE_DECISION_FIELDS)
    assert gc["consumer_mapping"] == contract.consumer_mapping()
    assert gc["exit_codes"] == contract.EXIT_CODES_BY_FAIL_ON["warn"]
    # 47차 소비자 키는 그대로 남아 있다(포털·하네스가 읽는다).
    for k in ("verdicts", "exit_codes_by_fail_on", "non_verdict_exit_codes", "intel_gap_values", "rules", "deprecated_flags"):
        assert k in gc, k
    assert diagnostics.GATE_VERDICTS == contract.VERDICT_ORDER
    assert diagnostics.GATE_CONSUMER_MAPPING == contract.consumer_mapping()


def test_scan_report_carries_contract_version(tmp_path: Path) -> None:
    from gvskb.scanner import scan_path

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    rep = scan_path(tmp_path)
    assert rep.contract_version == contract.CONTRACT_VERSION
    assert rep.schema_version == SCAN_REPORT_SCHEMA_VERSION
    # 구버전 JSON(필드 없음)도 읽힌다 — None 은 '모름'.
    old = json.loads(rep.model_dump_json())
    old.pop("contract_version")
    assert ScanReport.model_validate(old).contract_version is None


# ---------------------------------------------------------------------------
# 3. 골든 스냅샷·CLI
# ---------------------------------------------------------------------------

def test_contract_matches_golden_snapshot() -> None:
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    current = json.loads(contract.to_json())
    assert current == golden, (
        "결과 계약이 스냅샷과 다르다. 의도한 변경이면 `gvskb contract --out tests/fixtures/contract_v1.json` 으로 갱신하고 "
        "CONTRACT_VERSION(추가=minor·제거/의미변경=major+schema_version)과 CHANGELOG 를 함께 올린다."
    )
    major = int(contract.CONTRACT_VERSION.split(".")[0])
    assert major == SCAN_REPORT_SCHEMA_VERSION, "계약 major 는 scan_report_schema_version 과 같아야 한다"


def test_contract_json_is_sorted_and_utf8_stable() -> None:
    text = contract.to_json()
    assert text == json.dumps(json.loads(text), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    assert "\\u" not in text, "한글을 이스케이프하지 않는다(사람이 diff 를 읽는다)"


def test_markdown_lists_every_key() -> None:
    md = contract.to_markdown()
    for k in list(contract.BLOCK_CRITERIA) + list(contract.CONDITIONAL_CRITERIA) + list(contract.VERDICT_ORDER):
        assert f"`{k}`" in md, k
    for f in contract.REPORT_FIELDS:
        assert f"`{f}`" in md, f
    assert f"v{contract.CONTRACT_VERSION}" in md


def test_cli_contract_json_and_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    assert cli.main(["contract"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == contract.export()

    target = tmp_path / "doc" / "contract.md"
    assert cli.main(["contract", "--markdown", "--out", str(target)]) == 0
    assert target.read_text(encoding="utf-8") == contract.to_markdown()
    assert capsys.readouterr().out == ""


def test_criteria_labels_keeps_unknown_key_visible() -> None:
    # 소비자가 모르는 키를 '모름'으로 알 수 있게 — 비우거나 '검토 필요'로 뭉개지 않는다.
    assert contract.criteria_labels(["vulnerable", "future_key"]) == {
        "vulnerable": contract.CONDITIONAL_CRITERIA["vulnerable"], "future_key": "future_key",
    }
    assert contract.verdict_label("made_up") == "판정 불가" and contract.verdict_tone("made_up") == "none"

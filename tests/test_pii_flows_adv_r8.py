"""개인정보 흐름(pii_flows) — **독립 적대적 검증 1회차**(2026-12-04) 말뭉치 187건 회귀.

별도 에이전트가 설계 원칙만 읽고 공공기관 업무 앱 모양으로 만든 사례(Python 94 · JS/TS 93: 취약 100 · 안전 54 · 미끼 33).
첫 실행 결과 미탐 18 · 오탐 32 → 원인을 고친 뒤 미탐 1(설계상 침묵) · 오탐 1(경계 사례). 고친 경계는 다음 회차의 겨냥 대상이다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb.scanner import scan_code

CORPUS = json.loads((Path(__file__).parent / "corpus" / "pii_flow_adv_r8_independent.json").read_text(encoding="utf-8"))
PII_RULES = {"GOV-PII-STORE-001", "GOV-PII-LOG-001"}

#: 설계상 침묵 — 분석기가 보지 않기로 한 모양. 바뀌면(잡히기 시작하면) 이 표를 줄인다.
SILENT_BY_DESIGN: dict[str, str] = {
    "P-V34": "openpyxl `ws.append([...])` → `wb.save()` — 워크시트 append 는 목록 append 와 구분되지 않아 싱크로 두지 않았다(다음 회차 후보)",
}
#: 경계 사례 — 이름이 개인정보 묶음일 수도, 검색 결과 목록일 수도 있어 보고를 남겨 둔 것.
BORDERLINE_REPORTS: dict[str, str] = {
    "J-D07": "`addressList = await juso.search(q)` — 도로명주소 검색 결과(공공 데이터)일 수도, 주소록일 수도 있다",
}
_TIER_SEV = {"high": "high", "medium": "medium"}


def _pii(case: dict):
    return [f for f in scan_code(case["code"], filename=case["file"]).findings if f.rule_id in PII_RULES]


@pytest.mark.parametrize("case", CORPUS, ids=[c["id"] for c in CORPUS])
def test_independent_case(case: dict) -> None:
    found = _pii(case)
    if case["kind"] == "vuln":
        if case["id"] in SILENT_BY_DESIGN:
            assert found == [], ("설계상 침묵이 풀렸다 — SILENT_BY_DESIGN 에서 빼고 설계를 갱신하세요", case["id"])
            return
        assert case["rule"] in {f.rule_id for f in found}, (case["id"], case["why"])
        if case.get("sev") and not case["file"].startswith("tests/"):
            assert case["sev"] in {f.severity.value for f in found}, (case["id"], "등급", [(f.rule_id, f.severity.value) for f in found])
    else:
        if case["id"] in BORDERLINE_REPORTS:
            return
        assert found == [], (case["id"], case["why"], [(f.rule_id, f.location.line, f.evidence[:60]) for f in found])


def test_corpus_bookkeeping() -> None:
    ids = {c["id"] for c in CORPUS}
    assert len(CORPUS) >= 180 and set(SILENT_BY_DESIGN) | set(BORDERLINE_REPORTS) <= ids
    assert sum(1 for c in CORPUS if c["kind"] != "vuln") >= 80

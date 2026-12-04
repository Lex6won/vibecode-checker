"""9회차 — 개인정보 흐름: **이미 가려진 리터럴**은 날것이 아니다(벤치 음성 대조군 오탐, 2026-12-05).

`{"rrn": "900101-1******", "phone": "010-****-5678"}` 를 CSV 로 내보내는 안전 파이프라인이 GOV-PII-STORE-001 로
올라왔다 — 값이 리터럴이면 정화 호출이 없으니 `_sanitized` 가 False 였다. 마스킹 글자가 둘 이상 이어진 리터럴은 가려진
값이다. 가리지 않은 리터럴(`"900101-1234567"`)과 변수 값은 그대로 발견이어야 한다(취약 짝).
"""
from __future__ import annotations

import importlib.util

import pytest

from gvskb.scanner import scan_code

PII_RULES = {"GOV-PII-STORE-001", "GOV-PII-LOG-001"}
_HAS_TS = all(importlib.util.find_spec(m) for m in ("tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript"))
_TS_SKIP = "tree-sitter 미설치(선택 설치 [ts]) — JS 개인정보 흐름은 설치된 환경에서만 검증"


def _pii(code: str, filename: str):
    return [f for f in scan_code(code, filename=filename).findings if f.rule_id in PII_RULES]


def test_masked_literal_values_are_silent_python() -> None:
    code = (
        "import pandas as pd\n"
        "def export_citizens() -> None:\n"
        '    df = pd.DataFrame([{"name": "홍길동", "rrn": "900101-1******", "phone": "010-****-5678"}])\n'
        '    df.to_csv("citizens_export.csv", index=False)\n'
    )
    assert _pii(code, "pipeline_safe.py") == []


def test_unmasked_literal_and_variable_values_are_still_reported_python() -> None:
    code = (
        "import pandas as pd\n"
        "def export_citizens(rrn: str) -> None:\n"
        '    pd.DataFrame([{"rrn": "900101-1234567"}]).to_csv("a.csv", index=False)\n'
        '    pd.DataFrame([{"rrn": rrn}]).to_csv("b.csv", index=False)\n'
    )
    assert sorted(f.location.line for f in _pii(code, "pipeline.py")) == [3, 4]


@pytest.mark.skipif(not _HAS_TS, reason=_TS_SKIP)
def test_masked_literal_values_are_silent_js() -> None:
    code = (
        "const fs = require('node:fs');\n"
        "function exportCitizens() {\n"
        "  const row = { name: '홍길동', rrn: '900101-1******', phone: '010-****-5678' };\n"
        "  fs.writeFileSync('citizens.json', JSON.stringify(row));\n"
        "  console.log('exported', { rrn: '******-*******' });\n"
        "}\n"
    )
    assert _pii(code, "pipeline_safe.js") == []


@pytest.mark.skipif(not _HAS_TS, reason=_TS_SKIP)
def test_unmasked_literal_value_is_still_reported_js() -> None:
    code = (
        "const fs = require('node:fs');\n"
        "function exportCitizens(rrn) {\n"
        "  fs.writeFileSync('a.json', JSON.stringify({ rrn: '900101-1234567' }));\n"
        "  fs.writeFileSync('b.json', JSON.stringify({ rrn }));\n"
        "}\n"
    )
    assert sorted(f.location.line for f in _pii(code, "pipeline.js")) == [3, 4]

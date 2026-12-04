"""개인정보 평문 저장·로그 흐름(pii_flows) — 2026-12-04(8회차 구조 개선 WP2).

공개 진입 `scan_code` 로 돌린다. 원칙: 이름표가 붙은 값이 정화 없이 저장·로그 싱크에 닿을 때만 보고하고,
해시·암호화·마스킹·자르기·길이는 침묵한다. 말뭉치 `tests/corpus/pii_flow_adv_r8.json` 의 안전 사례는 전부 침묵해야 한다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb.scanner import scan_code
from gvskb.scanners.pii_flows import pii_tier

CORPUS = json.loads((Path(__file__).parent / "corpus" / "pii_flow_adv_r8.json").read_text(encoding="utf-8"))
PII_RULES = {"GOV-PII-STORE-001", "GOV-PII-LOG-001"}


def _pii(code: str, filename: str):
    return [f for f in scan_code(code, filename=filename).findings if f.rule_id in PII_RULES]


@pytest.mark.parametrize("name,tier", [
    ("rrn", 1), ("jumin_no", 1), ("residentNumber", 1), ("cardNo", 1), ("account_number", 1), ("password", 1), ("passportNo", 1),
    ("driverLicenseNo", 1), ("주민등록번호", 1), ("pinCode", 1),
    ("phone", 2), ("userPhone", 2), ("email", 2), ("home_address", 2), ("birth_date", 2), ("zipcode", 2), ("연락처", 2),
    ("email_template", 0), ("rrn_masked", 0), ("password_hash", 0), ("ip_addr", 0), ("mail_server", 0), ("address_type", 0),
    ("phone_regex", 0), ("file_path", 0), ("data", 0), ("pin", 0), ("card", 0), ("account", 0), ("zip", 0), ("email_sent", 0),
    ("주소형식", 0), ("fingerprint", 0), ("deviceFingerprint", 0), ("fingerprint_image", 1), ("biometric_fingerprint", 1),
])
def test_name_tiers(name: str, tier: int) -> None:
    assert pii_tier(name) == tier


def test_python_store_and_log_report_with_tier_severity() -> None:
    code = (
        "import csv, logging\n"
        "logger = logging.getLogger(__name__)\n"
        "def save(rrn, phone):\n"
        "    with open('c.csv', 'a', encoding='utf-8') as f:\n"
        "        csv.writer(f).writerow([rrn, phone])\n"           # 1급 → high
        "    logger.info('가입 %s', phone)\n"                      # 2급 → medium(감쇄)
    )
    found = {(f.rule_id, f.location.line): f for f in _pii(code, "save.py")}
    assert set(found) == {("GOV-PII-STORE-001", 5), ("GOV-PII-LOG-001", 6)}
    assert found[("GOV-PII-STORE-001", 5)].severity.value == "high"
    assert found[("GOV-PII-LOG-001", 6)].severity.value == "medium" and "2급" in (found[("GOV-PII-LOG-001", 6)].severity_adjusted or "")
    assert all(f.decision.value == "warn" and f.engine == "python-flow" and f.confidence == "likely" for f in found.values())


def test_python_sanitized_masked_sliced_and_length_are_silent() -> None:
    code = (
        "import csv, hashlib, logging, re\n"
        "logger = logging.getLogger(__name__)\n"
        "def save(rrn, phone, name):\n"
        "    with open('c.csv', 'a') as f:\n"
        "        csv.writer(f).writerow([rrn[:6] + '-*******', phone[-4:], name])\n"
        "    logger.info('h=%s', hashlib.sha256(rrn.encode()).hexdigest())\n"
        "    logger.info('n=%d', len(phone))\n"
        "    masked = mask_rrn(rrn)\n"
        "    logger.info('m=%s', masked)\n"
        "    logger.info('p=%s', re.sub(r'\\d', '*', phone))\n"
        "    logger.info('fmt=%s', phone_format)\n"
        "    rrn = encrypt(rrn)\n"
        "    f.write(rrn)\n"
    )
    assert _pii(code, "save.py") == []


def test_python_dict_with_pii_key_and_json_dump() -> None:
    code = (
        "import json\n"
        "def dump(user, path):\n"
        "    rec = {'name': user.name, 'rrn': user.rrn}\n"
        "    with open(path, 'w') as f:\n"
        "        json.dump(rec, f)\n"
    )
    assert [(f.rule_id, f.location.line) for f in _pii(code, "dump.py")] == [("GOV-PII-STORE-001", 5)]


def test_python_unknown_receiver_write_is_silent() -> None:
    """수신자가 파일 핸들이 아닌 `.write()`(소켓·응답)는 보지 않는다 — 모르면 침묵."""
    code = "def send(sock, rrn):\n    sock.write(rrn)\n    resp.write(rrn)\n"
    assert _pii(code, "send.py") == []


import importlib.util as _ilu  # noqa: E402 — 선택 설치 [ts] 유무로 JS 사례를 건너뛴다(릴리스 CI 는 ts 없이 돌 수 있다)

_HAS_TS = all(_ilu.find_spec(m) for m in ("tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript"))
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_TS_SKIP = "tree-sitter 미설치(선택 설치 [ts]) — JS 개인정보 흐름은 설치된 환경에서만 검증"


@pytest.mark.skipif(not _HAS_TS, reason=_TS_SKIP)
def test_js_store_log_localstorage_and_masking() -> None:
    code = (
        "const fs = require('fs');\n"
        "function save(user, req) {\n"
        "  fs.appendFileSync('m.txt', `${user.rrn},${user.phone}\\n`);\n"      # 1급
        "  console.log('join', req.body.email);\n"                           # 2급
        "  localStorage.setItem('profile', JSON.stringify({ phone: user.phone }));\n"   # 2급
        "  console.log('masked', user.rrn.slice(0, 6) + '-*******');\n"      # 침묵
        "  logger.info('h', hash(user.rrn));\n"                              # 침묵
        "  console.log('len', user.phone.length);\n"                         # 침묵
        "}\n"
    )
    found = sorted((f.rule_id, f.location.line, f.severity.value) for f in _pii(code, "save.js"))
    assert found == [("GOV-PII-LOG-001", 4, "medium"), ("GOV-PII-STORE-001", 3, "high"), ("GOV-PII-STORE-001", 5, "medium")]


def test_js_without_hints_does_not_parse_and_stays_silent() -> None:
    assert _pii("function add(a, b) { return a + b; }\n", "math.js") == []


def test_test_path_lowers_but_keeps() -> None:
    """테스트 경로의 값은 진짜가 아닐 가능성이 높다 — 등급만 낮추고 발견은 남긴다(값 기반 범주 공통 규칙)."""
    code = "def t(rrn):\n    with open('x','w') as f:\n        f.write(rrn)\n"
    found = _pii(code, "tests/test_save.py")
    assert found and all("테스트 코드 경로" in (f.severity_adjusted or "") for f in found)


# ── 말뭉치 ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("case", CORPUS, ids=[c["id"] for c in CORPUS])
def test_corpus_case(case: dict) -> None:
    if case["file"].endswith(_JS_SUFFIXES) and not _HAS_TS:
        pytest.skip(_TS_SKIP)
    found = _pii(case["code"], case["file"])
    if case["kind"] == "safe":
        assert found == [], (case["id"], case["why"], [(f.rule_id, f.location.line) for f in found])
    else:
        rules = {f.rule_id for f in found}
        assert case["rule"] in rules, (case["id"], case["why"], [(f.rule_id, f.location.line) for f in found])


def test_corpus_shape() -> None:
    kinds = {c["kind"] for c in CORPUS}
    assert kinds == {"safe", "vuln"} and len(CORPUS) >= 40
    assert sum(1 for c in CORPUS if c["kind"] == "safe") >= 20

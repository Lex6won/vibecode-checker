"""고유식별정보 4종 + 계좌번호 — 설계 20 후속 3단계(2026-12-12).

안전성 확보조치 기준 제7조제2항(고시 제2026-9호)이 저장 시 암호화를 의무로 둔 7가지 가운데 주민등록번호·카드번호만 룰이
있었다. 외국인등록번호(검증식)·여권번호·운전면허번호(낱말 동반)·계좌번호(낱말+리터럴)를 더한다.
모든 항목을 정탐/오탐 짝으로 둔다 — 형태만으로는 주문번호·전표번호와 구분되지 않는 번호들이라 한쪽만 손보면 반대쪽이 무너진다.
Microsoft Presidio 의 한국 인식기 4종(KR_RRN·KR_FRN·KR_DRIVER_LICENSE·KR_PASSPORT, 2026-12-12 대조)과 같은 형태를 잡되,
Presidio 가 점수 0.05~0.1 로 둔 약한 형태(여권·면허)는 낱말 동반 조건으로만 본다.
"""
from __future__ import annotations

import pytest

from gvskb.scanner import scan_code
from gvskb.scanners.regex_scanner import _VALIDATORS

FRN, PASS, DL, ACC, RRN = ("GOV-PII-FRN-001", "GOV-PII-PASSPORT-001", "GOV-PII-DRIVER-LICENSE-001",
                           "GOV-PII-ACCOUNT-001", "GOV-PII-RRN-001")


def _ids(code: str, filename: str = "a.py") -> set[str]:
    return {f.rule_id for f in scan_code(code, filename=filename).findings}


# ── 외국인등록번호: 검증식 (13 - 합%11) % 10 ───────────────────────────────────────────────────────────

def test_frn_checksum_differs_from_rrn_by_constant() -> None:
    ok = _VALIDATORS["frn_checksum"]
    rrn_ok = _VALIDATORS["rrn_checksum"]
    assert ok("9001015234561") and not ok("9001015234567")
    # 같은 앞 12자리에서 주민등록번호 검증 자리(9)와 외국인등록번호 검증 자리(1)는 2 차이
    assert rrn_ok("9001015234569") and not rrn_ok("9001015234561")
    assert ok("900101-5234567"), "하이픈 형태는 검증기를 적용하지 않는다(RRN 과 같은 이유)"
    assert not ok("12345")


@pytest.mark.parametrize("code", [
    'frn = "900101-5234567"',
    'user = {"alien_no": "051231-8567890"}',
    'q = "WHERE no = 9001015234561"',            # 하이픈 없음 + 검증식 통과
    'const frn = "900101-7234567";',
])
def test_frn_detected(code: str) -> None:
    hits = _ids(code, "a.js" if code.startswith("const") else "a.py")
    assert FRN in hits and RRN not in hits


@pytest.mark.parametrize("code, why", [
    ('rrn = "900101-1234567"', "주민등록번호 범위는 형제 룰"),
    ('{"when": 1784654517497}', "밀리초 타임스탬프"),
    ('order_no = 9001015234567', "검증식 불일치"),
    ('seq = 1784722095319', "날짜 아님"),
    ('{"ratio": 12.9001015234561}', "소수부"),
    ('# 예: 900101-5******', "예시 줄"),
])
def test_frn_not_detected(code: str, why: str) -> None:
    assert FRN not in _ids(code), why


# ── 여권번호: 낱말 동반 ────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("code", [
    'passport_no = "M12345679"',
    'row = {"여권번호": "M123A4568"}',
    'logger.info("passport=%s", "S98765432")',
    'const passport = "R12398765";',
])
def test_passport_detected(code: str) -> None:
    assert PASS in _ids(code, "a.js" if code.startswith("const") else "a.py")


@pytest.mark.parametrize("code, why", [
    ('order_id = "M12345679"', "낱말 없음"),
    ('sku = "D123A4568"', "낱말 없음"),
    ('passport_no = request.form.get("passport_no")', "리터럴 아님"),
    ('passport = "M12345678"  # 예시', "대표 더미·예시"),
    ('# 여권번호 예: M123A4567', "예시 줄"),
    ('PASSPORT_RE = re.compile(r"^[MSROD]\\d{8}$")  # passport', "입력 검증 정규식"),
    ('passport_country = "KOR"; version = "v1.2.3"', "번호 형태 없음"),
])
def test_passport_not_detected(code: str, why: str) -> None:
    assert PASS not in _ids(code), why


# ── 운전면허번호: 낱말 동반 + 지역코드 ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("code", [
    'driver_license = "11-19-234567-01"',
    'row = {"운전면허번호": "28-21-345678-12"}',
    'license_no = "131923456701"  # driver',
    "const driversLicense = '21-20-765432-11';",
])
def test_driver_license_detected(code: str) -> None:
    assert DL in _ids(code, "a.js" if code.startswith("const") else "a.py")


@pytest.mark.parametrize("code, why", [
    ('tracking = "11-19-234567-01"', "낱말 없음"),
    ('driver_license = "99-19-234567-01"', "지역코드 범위 밖"),
    ('driver_license = "11-19-234567 01"', "구분자 불일치"),
    ('driver_license = request.form.get("driver_license")', "리터럴 아님"),
    ('driver_license = "11-19-123456-01"', "대표 더미"),
    ('# 운전면허번호 예: 11-19-234567-01', "예시 줄"),
    ('license_key = "11-19-234567-01"', "소프트웨어 라이선스 키"),
    ('LICENSE = "MIT"; license_no = 12', "번호 형태 없음"),
])
def test_driver_license_not_detected(code: str, why: str) -> None:
    assert DL not in _ids(code), why


# ── 계좌번호: 낱말 + 따옴표 리터럴 ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("code", [
    'account_no = "110-234-567890"',
    'row = {"계좌번호": "3333-02-1234561", "bank": "카카오뱅크"}',
    'bank_account = "35698765432109"',
    "const acctNo = '1002-345-678901';",
])
def test_account_detected(code: str) -> None:
    assert ACC in _ids(code, "a.js" if code.startswith("const") else "a.py")


@pytest.mark.parametrize("code, why", [
    ('slip_no = "110-234-567890"', "낱말 없음"),
    ('account_no = request.form.get("account_no")', "리터럴 아님"),
    ('account_no = "1234-5678-9012"', "더미"),
    ('account_no = "110-***-567890"', "마스킹"),
    ('# 계좌번호 예: 110-234-567890', "예시 줄"),
    ('aws_account_id = "123456789012"', "계정 식별자"),
    ('account_no = 110234567890', "따옴표 없는 숫자(계산값일 수 있음)"),
])
def test_account_not_detected(code: str, why: str) -> None:
    assert ACC not in _ids(code), why


# ── 등급: 새 룰은 전부 '검토'(warn) 이하, 근거 수준 likely 이하 ────────────────────────────────────────

def test_new_identifier_rules_are_warn_and_at_most_likely() -> None:
    from pathlib import Path

    from gvskb.loader import load_all_rules
    rules = {r.id: r for r in load_all_rules(Path(__file__).resolve().parent.parent / "rules")}
    for rid in (FRN, PASS, DL, ACC):
        r = rules[rid]
        assert r.decision_default.value == "warn", rid
        conf = r.detection.confidence
        assert str(getattr(conf, "value", conf)) in ("likely", "pattern-only"), rid
        assert not r.languages, rid  # 노출 위험은 언어를 가리지 않는다

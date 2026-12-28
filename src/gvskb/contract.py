"""결과 계약 정본(0.8, 2026-12-05) — 판정·사유·라벨·스키마 정책을 **한 곳**에서 선언한다.

왜 한 곳인가. 판정 문구를 0.7.0 에서 바꿀 때 체커 `report.py`, 포털 `server.js`·`admin.html`·`security-scan.html`, 포털 계약 시험의
다섯 군데를 손으로 맞췄다. 조건부 사유 키도 `gate.py` 안에서 `append("intel_stale")` 하면서 설명 표(`CONDITIONAL_CRITERIA`)에는
빠져 있었다. 소비자(포털·하네스·MCP)가 같은 표를 보지 않으면 같은 결과를 다른 말로 적는다(2026-11-03 실측: KEV 차단이 화면에서
'재점검 필요'). 그래서 열거형·라벨·정책을 이 모듈이 들고, 보고서 JSON 과 `gvskb contract` 가 그것을 **값으로** 내보낸다.
소비자는 문구를 자기 코드에 적지 않고 `gate.verdict_label`·`gate.criteria_labels` 를 읽는다(구버전 결과만 자기 표로 폴백).

버전 규칙(``CONTRACT_VERSION``, semver):
- **major** = ``SCAN_REPORT_SCHEMA_VERSION`` 을 올리는 변경(필드 제거·의미 변경·열거형 값 제거). 소비자는 모르는 major 를 '판정 불가'로 다룬다.
- **minor** = 필드·열거형 값 **추가**(역호환). 소비자는 모르는 키·값을 무시하되 판정(verdict)은 모르는 값이면 판정 불가다.
- **patch** = 사람이 읽는 문구만. 기계 키는 그대로.
열거형을 고치면 ``tests/fixtures/contract_v1.json`` 스냅샷 시험이 깨진다 — 의도한 변경이면 스냅샷과 CHANGELOG 를 함께 갱신한다.
"""
from __future__ import annotations

import json

from .schema import SCAN_REPORT_SCHEMA_VERSION

CONTRACT_VERSION = "1.5.1"

#: 판정 네 가지 — 기계 키 → 사람 문구(결론 상자 머리)·짧은 배지·색조·소비자 표기·종료코드(--fail-on warn 기준)·뜻.
VERDICTS: dict[str, dict] = {
    "approved": {
        "label": "이상 없음 (도구 범위)", "badge": "이상 없음", "tone": "ok", "exit_code": 0,
        "portal": "allow", "harness": "review_required",
        "meaning": "도구가 검사한 범위 안에서 조치할 항목이 없다. 승인이 아니다 — 승인·조건부 사용은 보안담당자의 결정이다.",
    },
    "conditional": {
        "label": "검토 필요 (보안담당자 확인)", "badge": "검토 필요", "tone": "warn", "exit_code": 1,
        "portal": "needs_review", "harness": "review_required",
        "meaning": "보안담당자 검토 또는 재점검까지 배포를 보류한다.",
    },
    "blocked": {
        "label": "차단 (반입 불가)", "badge": "차단", "tone": "block", "exit_code": 2,
        "portal": "blocked", "harness": "blocked",
        "meaning": "차단 기준(block_reasons)에 걸렸다. 사유 기록으로 넘길 수 없다 — 해소한 뒤 다시 검사한다.",
    },
    "undetermined": {
        "label": "판정 불가", "badge": "판정 불가", "tone": "none", "exit_code": 3,
        "portal": "incomplete", "harness": "undetermined",
        "meaning": "검사하지 못했다(파일 0개·필수 엔진 미가동·위협정보 없음). '안전'이 아니다.",
    },
}
VERDICT_ORDER: tuple[str, ...] = ("approved", "conditional", "blocked", "undetermined")

#: 배포를 막는 기준 — 키 → 사람 문구. 게이트 `block_reasons[].criteria` 의 값 집합.
BLOCK_CRITERIA: dict[str, str] = {
    "unsupported_platform": "기본 패키지 밖의 구성을 쓰는 Electron·확장",
    "malicious": "악성 패키지",
    "registry_rejected": "기관 레지스트리 거부",
    "not_found": "레지스트리에 없는 이름(가짜 이름 의심)",
    "kev": "CISA KEV 등재 — 실제로 악용되고 있음",
    "critical": "CVSS CRITICAL 취약점",
    # 0.7.0 — 실증 진입 프로파일(pilot-zone): network_policy.external_destinations=deny 면 실행 중 외부 목적지 1개도 반입 불가.
    "external_egress": "실증 구역 외부 통신 목적지 — 실증 진입 불가",
    # 0.9 — 행정망(내부망) 프로파일(ai_policy.external_ai=deny): 실행 중 외부 생성형 AI 목적지(주소 리터럴). 보안성검토 결과
    # 「AI활용 프로그램 개발시 필수 준수사항 — 외부 AI 연계 제한」. 자체 구축 AI(사설 대역·사내 이름·allowed_hosts)는 제외.
    "external_ai": "외부 생성형 AI 연계 — 행정망(내부망) 프로파일에서 금지",
}

#: 사람이 확인해야 하지만 배포를 막지는 않는 사유 — 키 → 사람 문구. 게이트 `conditional_criteria` 의 값 집합.
CONDITIONAL_CRITERIA: dict[str, str] = {
    "exceptions_review": "예외 근거 심의 필요",
    "vulnerable": "CVSS HIGH 이하 취약점",
    "cooldown": "발행 직후 버전 — 아직 신뢰할 수 없음",
    "unchecked": "판정 불가 — '안전'이라는 뜻이 아님",
    "suspicious_name": "인기 패키지와 이름이 거의 같음(타이포스쿼팅 의심)",
    "version_not_found": "요청한 버전이 저장소에 없음(오타·자리차지 패키지 의심)",
    "malicious_possible": "특정 버전이 악성으로 보고된 패키지 — 버전을 고정하거나 정상 패키지인지 확인해야 판정됨",
    "dependency_truncated": "패키지 수 상한으로 검사하지 못한 의존성이 있음",
    "intel_stale": "위협정보가 오래됨 — 그 사이 알려진 취약점이 반영되지 않음",
    "intel_old_format": "악성 권고에 영향 버전이 없는 구형식 위협정보 — 다시 받아야 함",
    # 0.7.0 — 서명 없는 번들(명시 예외 --allow-unsigned)에서 받은 위협정보. 출처 미증명 목록으로 '깨끗하다'를 말할 수 없다.
    "intel_unsigned": "서명 없는 번들에서 받은 위협정보 — 출처가 증명되지 않아 서명된 공식 번들로 다시 반입해야 함",
    # 0.7.0 — 실증 진입 프로파일: 설치 안내·설치 스크립트의 외부 다운로드 주소. 실행 중 통신은 아니지만 폐쇄망 빌드 가능 여부를 봐야 한다.
    "external_egress_build": "빌드·설치 시점 외부 목적지(다운로드 주소) — 폐쇄망에서 빌드·설치가 되는지 확인해야 함",
    # 0.7.1 — devDependencies·dev 그룹·requirements-dev.txt 의 KEV·CRITICAL. 운영에 깔리지 않으니 차단은 아니지만 빌드 PC 위험이다.
    "dev_dependency_risk": "개발 전용 의존성의 KEV·CRITICAL — 운영 배포는 막지 않으나 빌드·테스트 PC 위험(검토)",
    # 0.9 — 행정망 프로파일에서 주소 없이 SDK 호출 모양만 보이거나 AI SDK 의존성만 있음. OpenAI 호환 자체 구축 AI 일 수 있어 단정하지 않는다.
    "external_ai_unverified": "외부 AI SDK 호출·의존성 — 자체 구축 AI(내부 base_url)인지 확인해야 함",
    # 0.9 P3 — 보안지원이 끝난 운영 의존성(endoflife.date 지원 주기 대조). 보안성검토 결과 「EOS·EOL 소프트웨어 사용 금지」.
    "eol_component": "보안지원이 끝난 프레임워크·라이브러리 — 지원 중인 주기로 올려야 함",
    "source": "소스 코드 발견",
    "license": "라이선스 검토 필요(GPL·AGPL 등 — 배포·네트워크 제공 형태에 따라 의무 발생)",
    # 35차(2026-10-15). 34차가 미고정 패키지를 "최신판 기준"으로 조회해 역대 취약점 차단 오탐을 없앴는데, 그 자리에
    # **안전 오판**이 생겼다 — 최신판이 깨끗하면 게이트는 '승인', 보고서는 '이상 없음'이었다. 최신판 조회는 설치본이 안전하다는 근거가 아니다.
    "unpinned": "버전 미고정 — 최신판 기준으로 조회했을 뿐, 설치본이 안전하다는 뜻이 아님",
    # 41차. 이전 판과 비교해 관리자·크기·의존성·설치 스크립트·저장소가 달라졌거나 신생 AI 어휘 이름.
    "trust": "패키지 신뢰 신호 — 이전 판과 달라진 점이 있어 변경 내역을 사람이 확인해야 함",
    "unsupported_scope": "별도 확인 대상 · 파일별 사유는 coverage_gap 참고",
    "language_policy": "허용 언어 외 실행 코드 · 배포 제한",
    "source_missing": "실행 소스 확인 필요",
    "coverage": "필수 검사 미완료 — 실행 소스 누락, 구문 분석 실패 또는 필수 엔진 미가동",
}

#: `gvskb scan` 종료코드 — `--fail-on` 정책별. 소비자는 종료코드가 아니라 gate.verdict 로 판정을 읽고 종료코드는 교차 확인에만 쓴다.
EXIT_CODES_BY_FAIL_ON: dict[str, dict[str, int]] = {
    "warn": {"approved": 0, "conditional": 1, "blocked": 2, "undetermined": 3},
    "block": {"approved": 0, "conditional": 0, "blocked": 2, "undetermined": 3},
    "dependency": {"approved": 0, "conditional": 0, "blocked": 2, "undetermined": 0},
    "never": {"approved": 0, "conditional": 0, "blocked": 0, "undetermined": 0},
}

#: 소비자가 판정에 읽어야 하는 gate 필드 — 시험이 실제 gate dict 와의 일치를 강제한다.
GATE_DECISION_FIELDS: tuple[str, ...] = (
    "verdict", "verdict_label", "verdict_badge", "contract_version", "blocked", "conditional", "requires_action", "complete",
    "deployment_hold", "deployment_reason", "scope", "confirmed_review_count", "block_reasons", "conditional_criteria", "criteria_labels", "coverage_gap", "blocked_dependency",
    "intel_gap", "dependency_check_mode", "reason",
)

#: 보고서(ScanReport) 최상위 필드 중 소비자 계약에 든 것 — 이름 → (생긴 버전, 뜻). 없는 필드는 '모름'으로 다룬다.
REPORT_FIELDS: dict[str, tuple[str, str]] = {
    "schema_version": ("0.4", "계약 버전(정수). 필드 제거·의미 변경 때만 올린다."),
    "contract_version": ("0.8", "이 모듈의 버전(semver). minor 는 추가, major 는 schema_version 과 함께 올린다."),
    "gate": ("0.4", "판정 — verdict·verdict_label·block_reasons·conditional_criteria·criteria_labels·reason 등(GATE_DECISION_FIELDS)."),
    "summary": ("0.1", "소스 발견 집계(finding_count·by_severity·by_decision·blocked). blocked 는 소스 기준 사실 보고일 뿐 판정이 아니다."),
    "findings": ("0.1", "소스 발견 목록. suppressed=true 는 승인 예외로 억제된 것(집계 제외)."),
    "comparison": ("0.11", "같은 경로의 이전 소스 지적과 비교. 판정에는 미반영."),
    "inspection_id": ("0.11", "같은 점검의 결과와 SBOM을 연결하는 식별자. 서명이나 진위 증명은 아님."),
    "coverage": ("0.5", "필수 검사 누락은 coverage, 점검을 마친 소스에 별도 확인 대상이 섞이면 unsupported_scope이다. 두 경우 모두 complete=false이며 배포를 보류한다."),
    "engines": ("0.5", "엔진 가동 — used·failed·unavailable·required. required 가 돌지 않은 결과는 통과로 읽지 않는다."),
    "dependency_audit": ("0.3", "패키지 감사(audits[].checks[]) — check.scope=dev 는 개발 전용."),
    "dependency_check": ("0.6", "패키지 검사 실행 기록 — mode(local|online|off)·intel(state·as_of·unsigned)."),
    "external_surface": ("0.5", "외부 연결 인벤토리(판정 아님) — 실증 진입 프로파일에서는 runtime 목적지가 차단 근거."),
    "pii_data_files": ("0.7", "데이터 파일(csv·xlsx…) 개인정보 검사 기록 — 없으면 null."),
    "pii_patterns": ("0.7", "기관 개인정보 패턴 적용 기록 — 없으면 null."),
    "form_v12": ("0.6", "보안성검토 서식 v1.2 「AI 체커 점검 항목」 8개 결과표(적합·부적합·확인 필요·판정 불가). 게이트와 별개."),
    "nis_items": ("0.9", "보안성검토 결과 「AI활용 프로그램 개발시 필수 준수사항」 8개 결과표(+ 사람 점검) + 자동 점검 밖 체크리스트."),
    "network_approvals": ("0.9", "사업별 승인 외부 목적지(.gvskb-network.yaml) — 승인 여부 기록만, 차단은 풀지 못함. 파일 없으면 null."),
    "profile": ("0.3", "적용된 프로파일 id. profile_fallback 이 있으면 요청과 다른 것이 적용된 것."),
    "ruleset_version": ("0.4", "룰셋 잠금 버전 — 판정 재현의 일부."),
    "engine_version": ("0.1", "체커 패키지 버전."),
    "reproduce_command": ("0.4", "같은 판정을 다시 내는 명령."),
}

SCHEMA_POLICY: tuple[str, ...] = (
    "검토 필요와 complete=false가 함께 오면 배포를 보류한다. 이 경우 --fail-on block도 종료 코드 1이다.",
    "필드 추가·열거형 값 추가는 scan_report_schema_version 을 올리지 않는다(CONTRACT_VERSION minor). 소비자는 모르는 키를 무시한다.",
    "필드 제거·의미 변경·열거형 값 제거는 scan_report_schema_version 과 CONTRACT_VERSION major 를 함께 올린다.",
    "소비자는 자기가 아는 schema_version 보다 높은 결과를 읽지 않는다(판정 불가) — 조용히 틀린 판정이 가장 나쁘다.",
    "모르는 verdict 값은 통과가 아니라 판정 불가다. 모르는 conditional_criteria 키는 '검토 필요' 그대로 두고 라벨은 criteria_labels 를 쓴다.",
    "blocked 는 소비자 쪽 어떤 미완 사유보다 우선한다 — blocked 를 incomplete 로 낮추지 않는다.",
    "undetermined 는 '검사하지 못함'이다 — 차단도 승인도 아니다. 종료코드 3 을 차단으로 적지 않는다.",
    "판정 문구는 체커가 gate.verdict_label·verdict_badge 로 준다. 소비자는 그 값을 쓰고, 구버전 결과(필드 없음)만 자기 표로 폴백한다.",
)


def verdict_label(verdict: str) -> str:
    return VERDICTS.get(verdict, VERDICTS["undetermined"])["label"]


def verdict_badge(verdict: str) -> str:
    return VERDICTS.get(verdict, VERDICTS["undetermined"])["badge"]


def verdict_tone(verdict: str) -> str:
    return VERDICTS.get(verdict, VERDICTS["undetermined"])["tone"]


def criteria_labels(keys: list[str]) -> dict[str, str]:
    """조건부 사유 키 → 문구. 모르는 키는 키 그대로(소비자가 '모름'을 알 수 있게)."""
    return {k: CONDITIONAL_CRITERIA.get(k, k) for k in keys}


def consumer_mapping() -> dict[str, dict[str, str]]:
    return {
        "harness": {v: VERDICTS[v]["harness"] for v in VERDICT_ORDER},
        "portal": {v: VERDICTS[v]["portal"] for v in VERDICT_ORDER},
    }


def export() -> dict:
    """기계가 읽는 계약 전체 — `gvskb contract`·`status --json`·`doctor` 가 내보낸다."""
    return {
        "contract_version": CONTRACT_VERSION,
        "scan_report_schema_version": SCAN_REPORT_SCHEMA_VERSION,
        "verdicts": {v: dict(VERDICTS[v]) for v in VERDICT_ORDER},
        "block_criteria": dict(BLOCK_CRITERIA),
        "conditional_criteria": dict(CONDITIONAL_CRITERIA),
        "exit_codes_by_fail_on": {k: dict(v) for k, v in EXIT_CODES_BY_FAIL_ON.items()},
        "gate_decision_fields": list(GATE_DECISION_FIELDS),
        "report_fields": {k: {"since": s, "meaning": m} for k, (s, m) in REPORT_FIELDS.items()},
        "consumer_mapping": consumer_mapping(),
        "schema_policy": list(SCHEMA_POLICY),
    }


def to_json() -> str:
    return json.dumps(export(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def to_markdown() -> str:
    """사람이 읽는 계약 문서 — 코드에서 만든다(문서와 코드가 어긋나지 않게)."""
    c = export()
    out = [f"# 체커 결과 계약 v{c['contract_version']} (scan_report_schema_version {c['scan_report_schema_version']})", ""]
    out += ["## 판정(gate.verdict)", "", "| 키 | 문구 | 배지 | 색조 | 종료코드(warn) | 포털 | 하네스 | 뜻 |", "|---|---|---|---|---|---|---|---|"]
    for v in VERDICT_ORDER:
        d = c["verdicts"][v]
        out.append(f"| `{v}` | {d['label']} | {d['badge']} | {d['tone']} | {d['exit_code']} | {d['portal']} | {d['harness']} | {d['meaning']} |")
    out += ["", "## 차단 기준(gate.block_reasons[].criteria)", "", "| 키 | 문구 |", "|---|---|"]
    out += [f"| `{k}` | {v} |" for k, v in c["block_criteria"].items()]
    out += ["", "## 조건부 사유(gate.conditional_criteria)", "", "| 키 | 문구 |", "|---|---|"]
    out += [f"| `{k}` | {v} |" for k, v in c["conditional_criteria"].items()]
    out += ["", "## 종료코드(--fail-on 별)", "", "| 정책 | approved | conditional | blocked | undetermined |", "|---|---|---|---|---|"]
    out += [f"| `{k}` | {v['approved']} | {v['conditional']} | {v['blocked']} | {v['undetermined']} |" for k, v in c["exit_codes_by_fail_on"].items()]
    out += ["", "## 소비자가 읽는 gate 필드", "", ", ".join(f"`{f}`" for f in c["gate_decision_fields"]), ""]
    out += ["## 보고서 최상위 필드", "", "| 필드 | 생긴 버전 | 뜻 |", "|---|---|---|"]
    out += [f"| `{k}` | {v['since']} | {v['meaning']} |" for k, v in c["report_fields"].items()]
    out += ["", "## 스키마 정책", ""] + [f"{i}. {rule}" for i, rule in enumerate(c["schema_policy"], 1)] + [""]
    return "\n".join(out)

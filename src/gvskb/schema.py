"""Data models for the public-sector vibe-coding security MCP."""
from __future__ import annotations

from datetime import date
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Status(str, Enum):
    approved = "approved"
    proposed = "proposed"
    stale = "stale"
    deprecated = "deprecated"


class SourceLayer(str, Enum):
    baseline = "baseline"
    realtime = "realtime"


class Decision(str, Enum):
    block = "block"
    warn = "warn"
    allow = "allow"


class RuleSource(BaseModel):
    publisher: str
    document: str
    version: str | None = None
    url: HttpUrl | None = None
    item: str | None = None


class RuleDetection(BaseModel):
    """Pattern-based detection metadata.

    The scanner reads this section so adding or tuning a rule does not require
    code changes. Each MD rule with a non-empty patterns list is treated as a
    scanner-runnable rule.
    """

    patterns: list[str] = Field(
        default_factory=list,
        description=(
            "Regex patterns (Python re syntax). Empty list means the rule is emitted by a "
            "dedicated engine (AST 등) or is reference-only."
        ),
    )
    exclude_patterns: list[str] = Field(
        default_factory=list,
        description=(
            "같은 줄에 이 패턴이 있으면 발견을 취소한다(맥락 오탐 제거). "
            "예: 안내 문구의 예시 IP('e.g. 192.168.1.100'). patterns 와 같은 flags 를 쓴다."
        ),
    )
    validators: list[str] = Field(
        default_factory=list,
        description=(
            "매치 뒤에 돌리는 값 검증기 이름. 정규식만으로는 '형태가 같은 남'을 "
            "걸러낼 수 없는 자리에 쓴다 — 예: rrn_checksum 은 주민등록번호 검증식"
            "(mod 11)을 실제로 계산해, 13자리 숫자이기만 한 값(Unix ms 타임스탬프 등)을 "
            "탈락시킨다. 등록된 이름만 허용하며 모든 검증기를 통과해야 발견이 남는다."
        ),
    )
    dedup_group: str | None = Field(
        default=None,
        description=(
            "같은 코드를 다른 각도로 보는 룰들의 묶음 이름. 같은 그룹의 룰이 "
            "같은 파일·같은 줄에 걸리면 하나만 남긴다(심각도 높은 쪽 우선). "
            "지정하지 않으면 중복 제거를 하지 않는다 — 서로 다른 주제의 룰이 "
            "우연히 같은 줄에 걸린 것을 임의로 지우지 않기 위해서다."
        ),
    )
    string_arguments: bool = Field(
        default=False,
        description=(
            "패턴이 **문자열 인자**(옵션 키·값)를 포함하는 설정형 룰. Python 문자열 감쇄(문자열 안의 코드 모양 → 낮음)는 "
            "문자열 내용을 지운 줄에서 패턴이 다시 맞는지로 판정하므로, `options={\"verify_signature\": False}` 처럼 "
            "문자열 키가 패턴의 일부면 진짜 코드도 '낮음'으로 떨어졌다(실측 2026-11-21). 이 값이 참이면 매치가 "
            "문자열 밖(코드)에서 시작할 때 감쇄하지 않는다 — 매치 전체가 문자열 안이면 그대로 감쇄한다."
        ),
    )
    flags: list[Literal["IGNORECASE", "MULTILINE", "DOTALL"]] = Field(default_factory=list)
    confidence: Literal["confirmed", "likely", "pattern-only"] | None = Field(
        default=None,
        description=(
            "이 룰이 발행하는 발견의 근거 강도. 미지정이면 엔진이 추정한다"
            "(regex=pattern-only). 패턴 자체가 확증인 룰(예: PEM 개인키 헤더)은 "
            "'confirmed' 로 선언해 과소 표기를 막는다."
        ),
    )
    category: str | None = Field(
        default=None,
        description="Scanner category for filtering (e.g. privacy-public-sector, secret-scanning).",
    )
    why_it_matters: str | None = None
    public_sector_impact: list[str] = Field(default_factory=list)
    safe_fix: str | None = None
    references: list[str] = Field(default_factory=list)
    can_auto_fix: bool = False


CURRENT_RULE_SCHEMA_VERSION = 1


#: **노출 위험** 카테고리 — 값이 거기 적혀 있다는 사실 자체가 위험인 룰들.
#:
#: 이 프로젝트는 위험을 두 갈래로 나눈다.
#:
#: - **실행 위험**(주입·XSS·코드 실행) — 그 코드가 *돌아야* 위험하다.
#:   그래서 주석·데이터 파일처럼 실행되지 않는 자리에서는 의미가 없다.
#: - **노출 위험**(비밀값·개인정보·내부망 주소) — *적혀 있는 것만으로* 위험하다.
#:   주석이든 설정 파일이든 커밋되면 Git 이력에 영구히 남는다.
#:
#: 이 구분은 세 곳에서 쓰인다 — 주석 줄 건너뛰기 예외, 테스트 경로 감쇄 대상,
#: 데이터·설정 파일에서 계속 볼 룰. **한 곳에서 정의한다.**
#: 예전에는 같은 집합이 두 모듈에 따로 적혀 있었고, 둘 다 똑같이
#: ``public-sector-internal`` 이 빠져 있었다(실측 2026-08-09) — 내부망 IP 가
#: 테스트 픽스처에서 48건이 **차단**으로 올라왔다. 같은 목록을 두 곳에 적으면
#: 언젠가 어긋나고, 어긋난 쪽이 조용히 잘못된 판정을 낸다.
EXPOSURE_CATEGORIES: frozenset[str] = frozenset({
    "secret-scanning",
    "privacy-public-sector",
    "public-sector-internal",
})

#: 카테고리는 다르지만 **값 기반**(적혀 있는 것만으로 위험)인 룰. 테스트 경로
#: 감쇄가 카테고리로만 걸려 있어 이 룰은 tests/ 에서도 치명·차단이었다(실측
#: 2026-08-29: 픽스처 5건이 게이트를 막음). 카테고리를 바꾸면 프로파일·리포트
#: 분류가 따라 흔들리므로 룰 단위로 opt-in 한다. 목록은 여기 한 곳에만 둔다.
VALUE_BASED_RULE_IDS: frozenset[str] = frozenset({
    "GOV-LLM-PII-PROMPT-001",
})


class RuleExamples(BaseModel):
    """Code samples that pin per-rule precision / recall.

    Authors attach these next to the rule itself so the rule and its proof
    move together. A meta-test runs each sample through the scanner:
    - every ``positive`` snippet MUST be detected by this rule
    - every ``negative`` snippet MUST NOT trigger this rule (false positive guard)

    Public-sector reviewers can read the snippets directly to judge whether
    the rule's intent matches the implementation.
    """

    positive: list[str] = Field(
        default_factory=list,
        description="Snippets the rule MUST detect. One snippet per list item.",
    )
    negative: list[str] = Field(
        default_factory=list,
        description="Snippets the rule MUST NOT match (precision guard).",
    )
    language: str | None = Field(
        default=None,
        description="Optional scanner language hint. Falls back to rule.languages[0].",
    )


class Rule(BaseModel):
    id: str = Field(..., description="Example: NIS-AI-M01, OWASP-LLM-2025-01")
    schema_version: int = Field(
        default=CURRENT_RULE_SCHEMA_VERSION,
        description="Rule frontmatter schema version. Bump when adding required fields.",
    )
    title_ko: str
    title_en: str | None = None
    status: Status = Status.approved
    source_layer: SourceLayer = SourceLayer.baseline
    sources: list[RuleSource]
    cwe: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    scenarios: list[str] = Field(
        default_factory=list,
        description="Examples: data-pipeline, llm-integration, web-app, agent, package-install",
    )
    severity: Severity
    decision_default: Decision | None = None
    domains: list[str] = Field(default_factory=list)
    related_baseline: list[str] = Field(default_factory=list)
    verified_at: date
    review_due: date | None = None
    detection: RuleDetection | None = None
    examples: RuleExamples | None = None
    # 설계 21(2026-12-12) — 발행 엔진·시험 선언. 룰셋 지문에는 들어가지 않는다(판정을 바꾸지 않음).
    engines: list[str] = Field(
        default_factory=list,
        description="이 룰을 발행하는 엔진 이름(gvskb.engines 등록부). 패턴만 있는 룰은 비워 두면 regex 로 본다. "
                    "패턴이 없는 룰은 반드시 적어야 하며, validate-rules 가 등록부와 대조한다.",
    )
    tests: list[str] = Field(
        default_factory=list,
        description="이 룰을 검증하는 시험 파일(저장소 상대 경로). 예시만으로 검증되는 룰은 비워 둔다(test_rule_examples 가 자동).",
    )
    body: str = ""

    def summary(self) -> dict:
        return {
            "id": self.id,
            "title_ko": self.title_ko,
            "severity": self.severity.value,
            "status": self.status.value,
            "source_layer": self.source_layer.value,
            "sources": [s.publisher for s in self.sources],
            "scenarios": self.scenarios,
            "languages": self.languages,
            "domains": self.domains,
            "decision_default": self.decision_default.value if self.decision_default else None,
            "preview": self.body[:240].strip(),
        }


class CodeLocation(BaseModel):
    file: str
    line: int
    column: int | None = None
    end_line: int | None = None


class Finding(BaseModel):
    id: str
    rule_id: str
    title: str
    plain_title: str
    severity: Severity
    decision: Decision
    category: str
    location: CodeLocation
    evidence: str = Field(default="", description="Short snippet, never a whole file")
    why_it_matters: str
    public_sector_impact: list[str] = Field(default_factory=list)
    safe_fix: str | None = None
    references: list[str] = Field(default_factory=list)
    # 43차(C-19) — 룰의 CWE 를 발견에 싣는다. MOIS 항목별 결과표·SARIF 분류의 원천.
    cwe: list[str] = Field(default_factory=list, description="룰 frontmatter 의 CWE 목록(예: CWE-89)")
    can_auto_fix: bool = False
    requires_approval_to_bypass: bool = False
    confidence: Literal["confirmed", "likely", "pattern-only"] = Field(
        default="pattern-only",
        description=(
            "판정 근거의 강도 — 같은 심각도라도 근거가 다르면 대응이 달라야 한다. "
            "confirmed=데이터 흐름(테인트)이나 구조 분석으로 확인 · "
            "likely=구조 분석 기반이나 문맥 확인 권장 · "
            "pattern-only=문자열 패턴만 일치(값의 출처는 미확인 — 사람 확인 필요)"
        ),
    )
    engine: str = Field(
        default="regex",
        description="Detection engine: regex | python-ast | js-taint | semgrep | ...",
    )
    # 승인된 예외(.gvskb-exceptions.yaml) — 발견을 숨기지 않고 게이트만 통과.
    suppressed: bool = Field(
        default=False,
        description="승인된 예외로 억제됨 — 요약 건수·차단 판정에서 제외되지만 리포트에는 남는다",
    )
    suppress_reason: str | None = Field(
        default=None,
        description="억제 사유(원 사유 + 승인자 + 만료일). suppressed=True일 때만 존재",
    )
    # 심각도 감쇄 — 발견을 지우지 않고 등급만 낮춘다. 지우면 "왜 안 나왔지"를
    # 추적할 수 없고, 그대로 두면 가짜 값 때문에 배포가 막힌다.
    also_matched: list[str] = Field(
        default_factory=list,
        description=(
            "같은 파일·같은 줄을 같은 취약 유형으로 본 **다른 룰**의 id. 같은 dedup_group "
            "의 룰이 겹치면 가장 확실한 엔진·근거의 발견 하나만 남기고 나머지 rule_id 를 "
            "여기 적는다 — '1개 문제, 근거 룰 2개'이지 '2개 문제'가 아니다(개선요청 #34 C). "
            "references 는 합집합이 된다. 비어 있으면 겹친 룰이 없었다는 뜻이다."
        ),
    )
    severity_adjusted: str | None = Field(
        default=None,
        description=(
            "원래 등급에서 낮춘 사유(예: '테스트 코드 경로 — 값이 실제 자격증명이 "
            "아닐 가능성이 높음'). 값이 있으면 리포트가 감쇄 사실을 함께 표시한다. "
            "여러 단계를 거치면 ' | ' 로 이어 붙는다(요약) — 구조화된 이력은 adjustments"
        ),
    )
    #: 판정 변경 **이력** — [{step, from_severity, to_severity, from_decision, to_decision, reason}].
    #: 예전에는 severity_adjusted 문자열을 감쇄마다 덮어써 어떤 감쇄를 몇 단계 거쳤는지 추적할 수
    #: 없었다(전면 점검 2026-10-13 §4-3, 감사 가능성 결손). 빈 목록 = 엔진이 낸 판정 그대로.
    adjustments: list[dict] = Field(
        default_factory=list,
        description="판정 변경 이력(단계·전후 등급·전후 결정·사유). 비어 있으면 변경 없음",
    )
    #: 줄 번호에 묶이지 않은 발견 지문(0.10, gvskb.fingerprint). `id` 는 줄·증거 해시라 위에 한 줄만 끼어도 바뀌지만,
    #: 이 값은 룰·루트 기준 경로·앞뒤 2줄 정규화 창(문자열→S·숫자→0·주석 제거)으로 만들어 줄이 밀려도 같고 그 자리
    #: 코드가 바뀌면 달라진다. 정밀도 게이트 라벨 키·현장 라벨 선택자(`fp:`)·재검토 대응 키.
    match_fingerprint: str | None = Field(
        default=None,
        description=(
            "발견 지문 `v1:<16자>`(같은 파일에 같은 창이 앞에 더 있으면 `#n`). 룰·경로·앞뒤 2줄의 코드 모양으로 만들어 "
            "줄 번호가 밀려도 같고, 그 자리 코드가 바뀌면 달라진다. 같은 발견을 검사 사이에서 잇는 키"
        ),
    )


class ExternalConnection(BaseModel):
    """외부로 데이터를 보낼 수 있는 지점(외부 API 호출 · 설치된 외부 플러그인).

    이것은 *위반(Finding)이 아니라 검토용 인벤토리*입니다 — 사용 자체는 금지가
    아니며, 전송 데이터에 개인정보·행정정보가 포함되는지 보안팀이 확인하도록
    목록화합니다. ``review_level`` 은 우선순위 표시용(warn=⚠ 우선 검토)이며 위험
    건수(finding_count)·CI 게이팅에는 영향을 주지 않습니다.
    """

    kind: Literal["api", "package", "resource"]
    target: str = Field(..., description="외부 호스트(api/resource) 또는 패키지명(플러그인)")
    category: str = Field(
        default="other",
        description="ai | analytics | error | payment | messaging | library | cdn | other",
    )
    airgap_impact: Literal["breaks", "egress"] | None = Field(
        default=None,
        description=(
            "폐쇄망(망분리) 배포 시 영향 — breaks: 외부 리소스(CDN 등) 로딩 실패로 "
            "화면·기능 파손 / egress: 외부로 데이터 전송 시도(차단되거나 정책 위반 소지) / "
            "None: 로컬 동작(영향 없음/미상)"
        ),
    )
    model: str | None = Field(default=None, description="AI 호출의 모델명(리터럴). 변수면 None")
    version: str | None = Field(default=None, description="패키지 버전 또는 API path 버전")
    location: str = Field(default="", description="file:line(api) 또는 매니페스트 파일(package)")
    data_summary: str = Field(default="", description="이용 정보 요약(카탈로그 + 인접 신호)")
    region: str | None = Field(default=None, description="국외 | 국내 | None(미상)")
    operator: str | None = Field(
        default=None,
        description="운영주체·국가(예: 'OpenAI(미국)') — 국외이전 검토는 '누구에게, 어느 나라로'가 특정돼야 함. None=미상(직접 확인)",
    )
    call_count: int = Field(default=1, description="같은 파일 내 호출 지점 수(api 전용). location은 첫 지점")
    pii_adjacent: bool = Field(default=False, description="같은 줄/근접에 개인정보 신호")
    context: Literal["runtime", "doc-or-installer", "test", "comment", "data-table"] = Field(
        default="runtime",
        description=(
            "이 연결이 나온 맥락. runtime=코드가 실제로 호출 · "
            "doc-or-installer=설치 안내 문서·설치 스크립트의 다운로드 링크 · "
            "test=테스트 코드의 리터럴 · comment=주석·독스트링 안의 주소 · "
            "data-table=호스트 목록·카탈로그 같은 데이터 표(호출 아님). "
            "runtime 외의 값은 운영 중 전송이 아니므로 국외이전·개인정보 집계에서 제외한다. "
            "후자는 **운영 중 데이터 전송이 아니므로 국외이전 검토 대상이 아니다**."
        ),
    )
    review_level: Literal["info", "warn"] = "info"
    # 0.9 — 목적지를 **어떻게** 알았나. 판정(외부 AI 연계 차단)은 주소 리터럴만 근거로 삼는다:
    # SDK 호출 모양(`client.chat.completions.create`)만 보고 api.openai.com 으로 추정한 것은 OpenAI 호환 자체 구축 AI
    # (base_url에 기관 내부 서버 지정)일 수 있다. 단정하면 내부 AI까지 차단한다.
    inferred: bool = Field(default=False, description="True=주소 리터럴 없이 SDK 호출 모양으로 추정한 목적지(api 전용)")
    sdk_default_endpoint: bool = Field(
        default=False,
        description=("True=SDK 를 import 했고 파일에 접속 주소를 바꾸는 설정이 없음 — 그 SDK 의 기본 목적지(외부)로 간다고 본다. "
                     "Google GenAI·Cohere SDK 만(OpenAI·Anthropic 은 환경변수로 주소를 바꾸는 일이 흔해 제외)"),
    )
    internal_base_url: bool = Field(
        default=False,
        description="True=같은 파일에 base_url·api_base 가 내부 주소(사설 대역·localhost·사내 이름)로 지정됨 — 추정 목적지는 자체 구축 AI 로 본다",
    )


class ScanSummary(BaseModel):
    finding_count: int
    by_severity: dict[str, int]
    by_decision: dict[str, int]
    highest_severity: Severity | None = None
    #: **소스 발견 기준(legacy)** — 배포 게이트 판정이 아니다. 게이트는 의존성을
    #: 기준으로 막고 소스는 보조(``gate.py``)이므로, 배포 판정은 ``ScanReport.gate``
    #: 를 읽어야 한다. 이 필드를 판정으로 쓰면 "소스 차단 = 배포 차단"이라는 옛
    #: 의미가 되살아난다(실측 2026-08-29: 포털이 폴백으로 이 값을 읽고 있었다).
    blocked: bool = False
    #: ``blocked`` 와 같은 값에 **뜻이 드러나는 이름**을 붙인 것 — "소스에 차단 등급
    #: 발견이 있다"는 사실이지 배포 판정이 아니다. 실측(2026-09-16)에서 `blocked=true`
    #: 와 `gate.verdict=conditional` 이 한 보고서에 함께 있어 읽는 사람이 혼동했다.
    #: 계약 v1 안에서 이름을 바꾸지 않고 **추가**한다.
    has_block_level_findings: bool = False
    #: 고유 (파일, 줄) 수 — 같은 줄에 GOV·KISA 두 룰이 걸리면 finding_count 는 2,
    #: location_count 는 1. 담당자가 고칠 단위는 위치다.
    location_count: int = 0
    block_location_count: int = 0
    #: 근거 강도별 건수(confirmed · likely · pattern-only). ``block_by_confidence`` 는
    #: 그중 차단 등급만. "차단 875건" 이 "확인 1 + 패턴 후보 874" 임을 값으로 보이기 위한 것.
    by_confidence: dict[str, int] = Field(default_factory=dict)
    block_by_confidence: dict[str, int] = Field(default_factory=dict)
    #: 단계별 감쇄 건수({"test_path": 3, "evidence_policy": 12, …}) — "도구가 스스로 낮춘 것"의 집계.
    #: 금지문 감쇄·문자열 감쇄처럼 조용히 동작하던 단계가 보고서에 숫자로 드러난다(§4-3).
    adjustments: dict[str, int] = Field(default_factory=dict)
    #: 경로 성격별 집계 — runtime(운영 코드) · test(테스트 경로) · sample(fixtures·examples·
    #: corpus 같은 시험·예제 경로). 값은 {"total": n, "block": n}. **판정은 바꾸지 않는다** —
    #: "차단 13건"이 "운영 0 + 시험 13"임을 읽는 사람이 바로 알게 하려는 집계다(개선요청 #34 A-3).
    #: 시험 경로 감등은 넣지 않았다: Django fixtures 는 실제 개인정보 덤프가 놓이는 자리다.
    by_path_class: dict[str, dict[str, int]] = Field(default_factory=dict)


class SkippedFile(BaseModel):
    path: str
    reason: str


# ---------------------------------------------------------------------------
# Policy / approval / audit — used by agencies that operationalize the tool.
# These models intentionally avoid storing raw code or PII: only hashes,
# rule IDs, redacted evidence, and identifiers.
# ---------------------------------------------------------------------------


class PolicyDecision(BaseModel):
    """A single decision row applied to one finding under a given profile."""

    rule_id: str
    profile: str
    decision: Decision
    reason: str = ""
    agency: str = ""
    requires_approval: bool = False
    expires_at: date | None = None


class BypassApproval(BaseModel):
    """A maintainer / security officer signing off on a temporary exception."""

    finding_id: str
    rule_id: str
    profile: str
    approver_role: str
    approver_id: str = Field(default="", description="agency-managed identifier; never an email")
    approved_at: date
    expires_at: date
    justification: str = Field(default="", max_length=1000)


class AuditEvent(BaseModel):
    """One JSONL audit row. Designed to be appended, never updated.

    The payload is hash-centric: we never store raw code or PII so that the
    audit trail itself does not become a new exfiltration target.
    """

    inspection_id: str | None = None
    checker_version: str | None = None
    source_digest: str | None = None
    policy_digest: str | None = None
    rules_digest: str | None = None
    input_scope: str | None = None
    event_type: Literal[
        "scan", "block", "warn", "approve_bypass", "reload_rules", "update_intel",
        # 패키지 판정 — "언제 무엇을 허용·차단했는가"가 공공기관 감사 대상이다.
        # scan 계열 이벤트는 ScanReport 를 전제로 해 패키지 판정을 담지 못한다.
        "package_check", "package_check_batch",
    ]
    timestamp: str  # ISO-8601
    tool: str
    profile: str = ""
    rule_id: str = ""
    decision: Decision | None = None
    target_hash: str = Field(default="", description="sha256 of file path + content size, never the content itself")
    finding_id: str = ""
    redacted_evidence: str = ""
    user_role: str = ""
    agency: str = ""
    caller: str = Field(
        default="",
        description=(
            "호출 주체 식별자(예: 'harness:auto', 'registry:manual', 'cli'). "
            "레지스트리 request_type(AUTO/MANUAL) 구분의 근거 — 호출자가 자율 신고한 값. "
            "개인 식별자(이름·이메일·사번·PC명·IP)를 넣지 말 것 — 감사에 필요한 것은 "
            "'무엇이 호출했는가'이지 '누가'가 아니다."
        ),
    )
    # ── package_check 계열 전용 ───────────────────────────────────────────
    # 패키지명·버전은 해시하지 않고 그대로 남긴다. 이 값들은 비밀이 아니고,
    # "무엇을 허용·차단했는가"가 이 이벤트의 존재 이유이기 때문이다.
    package: str = Field(default="", description="pkg:pypi/requests@2.31.0 형태의 패키지 식별자")
    verdict: str = Field(default="", description="패키지 판정(PackageCheckResult.verdict) 또는 집계 판정")
    checked: bool | None = Field(
        default=None,
        description="취약점 검사가 실제 수행됐는가. False 는 '안전'이 아니라 '판정 못 함'",
    )
    # ── 0.8 변조 감지 사슬 ─────────────────────────────────────────────────
    # 각 줄은 앞 줄의 chain 을 prev_chain 으로 안고, 자기 내용(이 두 필드 제외, 키 정렬)과 함께 해시된다.
    # 한 줄을 고치거나 지우면 그 뒤 전부가 어긋난다(`gvskb audit verify`). 0.7 이전 줄은 사슬이 없다.
    prev_chain: str = Field(default="", description="앞 이벤트의 chain(파일 첫 줄은 'genesis')")
    chain: str = Field(default="", description="sha256(prev_chain + 표준형 본문)[:24]")


#: 이 JSON 을 읽는 자동화(포털·하네스·레지스트리)와의 계약 버전.
#:
#: 왜 필요한가: 소비자들이 **없는 필드를 읽고 조용히 틀린 값을 쓰는** 사고가 두 번
#: 반복됐다(2026-08-30 의존성 집계 0건, 2026-09-12 배포 판정 역전). 버전이 없으면
#: 소비자는 자기가 무엇을 읽고 있는지 확인할 방법이 없다. 필드를 **없애거나 뜻을
#: 바꿀 때** 올린다(필드 추가는 역호환이므로 올리지 않는다).
SCAN_REPORT_SCHEMA_VERSION = 1


class ScanCoverage(BaseModel):
    """검사 범위가 온전했는가 — 기계가 읽는 형태.

    예전에는 이 사실이 ``skipped_files[].reason`` **한국어 문장 안에만** 있었고,
    포털·하네스가 그 문장을 정규식으로 뒤져 판단했다(`max_files=` 글자 매칭).
    문구를 한 번 다듬으면 두 소비자가 동시에 "전부 검사 완료"로 착각하는 구조라,
    사실을 값으로 옮긴다. 문장은 사람용으로 그대로 남는다.
    """

    input_scope: Literal["snippet", "file", "directory"] | None = None
    languages: list[dict] = Field(default_factory=list)
    source_languages: list[str] = Field(default_factory=list)
    restricted_languages: list[str] = Field(default_factory=list)
    partial_languages: list[str] = Field(default_factory=list)
    input_types: list[str] = Field(default_factory=list)
    issues: list[dict] = Field(default_factory=list)
    issue_count: int = 0
    unsupported_manifest_count: int = 0
    unsupported_manifests: list[dict[str, str]] = Field(default_factory=list)
    missing_sources: list[str] = Field(default_factory=list)
    asset_inventory_version: int = 0
    missing_source_count: int = 0
    truncated: bool = Field(
        default=False,
        description="파일 수 상한(max_files)에 걸려 검사되지 않은 파일이 있는가",
    )
    over_limit_count: int = Field(
        default=0, description="상한 초과로 검사되지 않은 '검사 대상' 파일 수"
    )
    max_files: int = Field(default=0, description="이번 검사에 적용된 파일 수 상한")
    scanned_count: int = Field(default=0, description="실제로 검사한 파일 수")
    skipped_count: int = Field(default=0, description="검사에서 제외된 파일 수(사유 포함)")
    # 크기 상한(2026-09-18). 실측에서 `server.js` 1MB 가 상한에 걸려 빠졌는데 위의
    # `truncated` 는 파일 **수** 상한만 알아 false 였다 — 유일한 서버 파일이 빠진 검사가
    # 온전한 검사로 읽혔다. 실행 소스가 빠지면 `complete=false` 이고 게이트는 승인하지 않는다.
    max_file_bytes: int = Field(default=0, description="이번 검사에 적용된 파일 크기 상한(바이트)")
    oversized_source_count: int = Field(
        default=0, description="크기 상한을 넘어 검사되지 않은 **실행 소스** 파일 수"
    )
    oversized_source_files: list[str] = Field(
        default_factory=list, description="그 경로(최대 50개 — 건수는 oversized_source_count 가 전부)"
    )
    oversized_data_count: int = Field(
        default=0, description="크기 상한을 넘은 데이터·설정·마크업 파일 수(실행 소스 아님)"
    )
    complete: bool = Field(
        default=True,
        description="검사 대상 실행 소스를 빠짐없이 봤는가(파일 수·크기 상한 어느 쪽에도 걸리지 않음)",
    )


class EngineUnavailable(BaseModel):
    """돌지 못한 엔진과 그 사유."""

    name: str
    reason: str = ""


class AnalysisSkip(BaseModel):
    """흐름 분석이 건너뛴 파일 묶음 — 엔진·사유 하나."""

    engine: str
    reason: str = Field(description="budget(일의 양 한도) · parse_error(구문 오류) · too_large(크기 상한) · error(분석 오류)")
    file_count: int = 0
    files: list[str] = Field(default_factory=list, description="건너뛴 파일 경로(최대 20개, 건수는 file_count)")


class ScanEngines(BaseModel):
    """이번 검사에서 **실제로 돌아간** 엔진.

    semgrep 은 네이티브 Windows 를 지원하지 않아 기관 PC 에서 조용히 빠진다.
    regex·taint 검사는 남지만 JS/TS 정밀 분석 한 겹이 사라지는데, 결과에는 그
    사실이 없었다. 그래서 개발자 PC 와 기관 PC 의 보고서가 **똑같이 '이상 없음'**
    으로 보였다 — "검사했는데 깨끗함"과 "그 검사는 안 돌았음"이 구분되지 않는 것은
    이 도구가 가장 경계하는 조용한 초록불이다.
    """

    used: list[str] = Field(default_factory=list, description="정상 수행된 엔진 이름")
    unavailable: list[EngineUnavailable] = Field(
        default_factory=list, description="설치·플랫폼 문제로 수행되지 않은 엔진"
    )
    failed: list[EngineUnavailable] = Field(
        default_factory=list, description="수행 중 오류로 중단된 엔진"
    )
    # 이 검사 대상에서 **반드시 돌았어야 하는** 엔진. 언어별 필수 엔진 판정을
    # 소비자(포털)가 하드코딩하지 않도록 체커가 계산해 준다: regex 는 항상,
    # Python 소스가 있으면 python-ast, JS/TS 소스가 있으면 js-taint. semgrep 은
    # 보조 엔진이라 들어가지 않는다. required 에 있는 엔진이 failed·unavailable 이면
    # 소비자는 그 결과를 통과로 읽으면 안 된다(incomplete).
    required: list[str] = Field(
        default_factory=list, description="대상 언어 기준 필수 엔진(없으면 판정 불가)"
    )
    # 흐름 분석(python-flow·js-flow)이 **파일 단위로 건너뛴** 사실. 두 분석은 일의 양 한도를 넘거나 구문 오류가 있는
    # 파일을 통째로 건너뛴다(일부만 본 결과는 내지 않는다) — 예전에는 그 사실이 남지 않아 "흐름을 봤는데 깨끗함"과
    # 구분되지 않았다. 둘 다 선택 엔진이고 발견은 검토 수준이라 게이트 판정에는 쓰지 않는다(보고·안내용).
    analysis_skips: list[AnalysisSkip] = Field(
        default_factory=list,
        description="흐름 분석이 건너뛴 파일 — 엔진·사유(budget·parse_error·too_large·error)별 파일 수와 경로(최대 20)",
    )


class SourceSnapshot(BaseModel):
    """무엇을 검사했는가 — 대상 소스의 신원.

    보고서에는 "어떤 기준(엔진·룰셋)으로 판정했나"는 있었지만 **"어느 시점 소스를
    보았나"** 가 없었다. 결재 붙임으로 제출되는 문서인데 대상이 특정되지 않아,
    검사 뒤 코드를 고쳐 배포해도 보고서만으로는 구분할 수 없었다.
    """

    commit: str | None = Field(default=None, description="검사 시점 git 커밋 해시(없으면 None)")
    branch: str | None = Field(default=None, description="검사 시점 브랜치 이름")
    dirty: bool | None = Field(
        default=None,
        description="커밋되지 않은 변경이 있었는가. True 면 커밋 해시만으로 재현되지 않는다",
    )
    lockfiles: dict[str, str] = Field(
        default_factory=dict,
        description="락파일 경로 → sha256. 패키지 판정을 재현할 수 있게 한다",
    )
    # 소스 결속(2026-09-18). 커밋 해시는 "무엇이 커밋됐나"이고 아래는 **"무엇을 읽었나"**다.
    # dirty=True 여도 이 값이 같으면 같은 소스에 대한 판정이다.
    content_tree_hash: str | None = Field(
        default=None, description="검사한 파일들의 (경로, 내용 sha256) 를 정렬해 묶은 sha256"
    )
    file_count: int = Field(default=0, description="content_tree_hash 에 들어간 파일 수")
    file_hashes: dict[str, str] = Field(
        default_factory=dict, description="검사한 파일 경로(`/` 구분) → 내용 sha256"
    )


class ScanReport(BaseModel):
    #: 이 결과를 읽는 자동화와의 계약 버전. 소비자는 모르는 버전을 만나면
    #: '통과'가 아니라 '판정 불가'로 다뤄야 한다.
    schema_version: int = SCAN_REPORT_SCHEMA_VERSION
    # 0.8 — 결과 계약 버전(semver, gvskb.contract.CONTRACT_VERSION). 스캐너가 주입. 구버전 JSON 은 None.
    comparison: dict | None = None
    inspection_id: str | None = Field(default=None, pattern="^[a-f0-9]{32}$")
    contract_version: str | None = Field(
        default=None,
        description="결과 계약 버전(semver). minor 는 필드·열거형 추가, major 는 schema_version 과 함께 오른다. 구버전은 None.",
    )
    target: str
    language: str | None = None
    scenario: str | None = None
    profile: str = "public-default-strict"
    profile_digest: str | None = Field(default=None, description="실제 적용한 정책 설정 SHA-256")
    summary: ScanSummary
    findings: list[Finding]
    scanned_files: list[str] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    external_surface: list[ExternalConnection] = Field(
        default_factory=list,
        description="외부 연결 인벤토리(검토용) — 위험 건수와 분리. 비어있으면 섹션 미표시.",
    )
    # 실행 모드·인텔 기준일 — 상위(스캐너/서버)가 주입하는 선택 정보.
    # None이면 리포트에 아무것도 표시하지 않는다(역호환: 구버전 JSON도 그대로 파싱).
    scan_mode: str | None = Field(
        default=None,
        description="검사 실행 모드: 'online' | 'offline'(망분리). None이면 리포트에 미표시.",
    )
    #: 이 결과를 만든 정확한 CLI 명령. `gvskb report <json>` 으로 다시 렌더할 때
    #: 폴백 문구가 `--check-deps`·`--max-files` 를 잃어 재현자가 **더 깨끗한 결과**를
    #: 받던 결함(실측 2026-08-29)을 막는다. None=미기록(구버전 JSON).
    reproduce_command: str | None = Field(default=None)
    #: 점검 시작 때 사용자가 적은 대상 버전·검사 대상 범위(`gvskb scan --project-version`·`--declared-scope`).
    #: 체커는 추정해 채우지 않는다 — 없으면 None 이고 리포트는 「입력하지 않음」으로 둔다.
    #: SBOM 원본(`metadata.component.version`, 속성 `gvskb:declared_scope`)과 두 리포트 머리에 같은 값이 실린다.
    project_version: str | None = Field(
        default=None,
        description="사용자가 점검 시작 때 적은 대상 프로그램 버전. None=입력 없음(추정하지 않음).",
    )
    declared_scope: str | None = Field(
        default=None,
        description="사용자가 점검 시작 때 적은 검사 대상 범위(예: 'Python 서버 · 웹 프런트엔드'). None=입력 없음.",
    )
    # 분석 출처 증명(provenance) — "어떤 엔진이 언제 판단했나"를 결과에 각인해
    # 레지스트리·감사로그가 재현 가능한 근거를 갖게 한다. 구버전 JSON 역호환 위해 None 허용.
    engine_version: str | None = Field(
        default=None,
        description="검사를 수행한 gvskb 버전(gvskb.__version__). 스캐너가 생성 시 주입.",
    )
    generated_at: str | None = Field(
        default=None,
        description="이 결과가 생성된 시각(UTC ISO-8601). 스캐너가 생성 시 주입.",
    )
    # 룰셋 신원 — 게이트의 재현성 전제. 판정을 재현하려면 **엔진과 룰셋 둘 다**
    # 필요하다(엔진 코드가 바뀌어도 판정은 바뀐다). 한쪽만 적으면 재현 가능한
    # 것처럼 보이는 착시가 생기므로 반드시 쌍으로 노출한다.
    ruleset_version: str | None = Field(
        default=None,
        description="이 판정에 쓰인 룰셋 버전(rules/RULESET.lock). 선언이 없으면 None.",
    )
    ruleset_digest: str | None = Field(
        default=None,
        description="판정에 쓰이는 룰 필드만의 지문. 버전 선언이 없어도 비교에 쓸 수 있다.",
    )
    ruleset_drift: str | None = Field(
        default=None,
        description=(
            "룰이 바뀌었는데 버전이 그대로일 때의 설명. None이면 선언과 실제가 일치."
        ),
    )
    ruleset_note: str | None = Field(
        default=None,
        description=(
            "룰셋 신원에 대한 보조 경고(드리프트는 아님). 현재 용도: 실험 모드"
            "(GVSKB_ALLOW_PROPOSED)로 초안 룰이 집행 중일 때 — 초안은 룰셋 버전에"
            " 고정되지 않으므로 이 판정은 승인 룰만으로 재현되지 않는다."
        ),
    )
    intel_freshness: dict | None = Field(
        default=None,
        description="의존성·인텔 캐시 기준일(예: {'advisory_db': '2026-06-01'}). None이면 미표시.",
    )
    #: 이 결과를 만든 체커가 최신 릴리스였는가 — ``release_check.check_for_update()`` 스냅샷.
    #: 구판 체커로 만든 보고서가 스스로 그 사실을 말하게 한다(실측 2026-10-13: 다른 PC 의
    #: 0.4.0 이 갱신되지 않은 채 서버와 다른 판정을 냈고, 보고서만으로는 알 수 없었다).
    #: None = 확인 안 함(망분리·옵트아웃·네트워크 실패·구버전 JSON).
    checker_update: dict | None = Field(
        default=None,
        description=(
            "체커 최신 릴리스 대조 — {'installed','latest','tag','update_available',"
            "'wheel_url','install_command','checked_at','source'}. None=확인 안 함."
        ),
    )
    dependency_audit: dict | None = Field(
        default=None,
        description=(
            "의존성(패키지) 취약점 검사 결과 — scan_dependencies/audit_manifest 반환값. "
            "단일 audit dict 또는 {'audits': [...]}(여러 매니페스트). None이면 섹션 미표시. "
            "보안팀이 코드+패키지 위험을 한 문서에서 보도록 리포트에 병합된다."
        ),
    )
    #: 배포 게이트 판정 스냅샷 — 저장 직전 ``gate.gate_status()`` 결과. 예전에는
    #: 렌더 시점에만 계산돼 JSON 에 없었고, JSON 만 읽는 소비자(포털·하네스)는
    #: ``summary.blocked``(소스 기준)로 판정해 사람용 보고서와 다른 답을 냈다.
    gate: dict | None = Field(
        default=None,
        description="배포 게이트 판정(verdict/blocked/block_reasons/…). None=아직 계산 전",
    )
    #: 보안성검토 서식 v1.2 「AI 체커 점검 항목」 8개 결과표(설계 A4). 게이트 판정과 별개의 칸이다.
    form_v12: dict | None = Field(
        default=None,
        description=(
            "보안성검토 서식 v1.2 AI체커 8개 항목 결과 — items[{key,label,result(적합|부적합|확인 필요|판정 불가),"
            "count,basis,action,rules}] · overall · summary. 「적합」은 탐지 룰 기준이며 안전 보증이 아니다. None=계산 전"
        ),
    )
    #: 0.9 P2 — 사업별 승인 외부 목적지(.gvskb-network.yaml, network_approvals.py). 차단은 풀지 못하고 승인 여부만 기록한다.
    network_approvals: dict | None = Field(
        default=None,
        description="승인 외부 목적지 목록 — {source, approved[{host,purpose,approver,expires,reference}], invalid[{host,reason}]}. 파일 없으면 None",
    )
    #: 0.9 — 보안성검토 결과 「AI활용 프로그램 개발시 필수 준수사항」 8개 결과표 + 사람 점검 체크리스트(nis_items.py).
    nis_items: dict | None = Field(
        default=None,
        description=(
            "보안성검토 결과 필수 준수사항 8개 — items[{key,label,result(적합|부적합|확인 필요|판정 불가|사람 점검),count,basis,"
            "action,rules}] · overall · summary · checklist[{area,item,hint}](자동 점검 밖). 게이트 판정과 별개. None=계산 전"
        ),
    )
    #: 46차 — 패키지(의존성) 검사가 **어떤 모드로, 어떤 위협정보 기준으로** 수행됐는가.
    #: 패키지 검사는 이제 옵션이 아니라 기본이다. 그래서 "안 했다"도 기록해야 한다 —
    #: 기록이 없으면 '검사했는데 깨끗함'과 '검사하지 않음'이 같은 모양이 된다.
    #: {'mode': 'local'|'online'|'off', 'requested_mode', 'manifests_found': int,
    #:  'intel': {'state': 'ok'|'stale'|'missing', 'as_of', 'max_age_days', 'sources', 'missing', 'stale'},
    #:  'auto_refresh': {...} | None, 'note': str}. None = 구버전 JSON(모드 미기록).
    dependency_check: dict | None = Field(
        default=None,
        description=(
            "패키지 검사 실행 기록 — mode(local=로컬 위협정보 대조·자동 갱신 시 외부 접속 가능 / online=OSV·저장소 실시간 조회 / "
            "off=사용자가 생략), intel(위협정보 캐시 상태: ok|stale|missing, as_of 수집 시각). None=미기록(구버전)."
        ),
    )
    posture_notes: list[dict] = Field(
        default_factory=list,
        description=(
            "보안 자세 관찰(정보). 룰이 못 보는 **부재형** 항목 — 웹 서버 진입점은 있는데 "
            "CSP·X-Frame-Options·쿠키 보호 속성 설정 흔적이 저장소 어디에도 없을 때. "
            "판정(block/warn)·게이트와 무관하며 finding 이 아니다(개선요청 #34 D4·E). "
            "각 항목: id · level · title · detail · files · safe_fix · references."
        ),
    )
    unsupported_platforms: list[dict] = Field(
        default_factory=list,
        description="Electron·브라우저 확장·VS Code 확장 — [{kind, label, file, packages}]. 기본 패키지 밖이나 외부 CDN 을 쓰면 게이트 차단 사유다.",
    )
    pii_data_files: dict | None = Field(
        default=None,
        description=(
            "0.7.0 — 데이터 파일(csv·tsv·txt·log·xlsx) 개인정보 검사 기록: {scanned, aggregated, threshold, extensions}. "
            "개인정보 룰만 돌리고 기준 이상이면 GOV-PII-DATAFILE-001 한 건으로 집계한다. None=데이터 파일 없음."
        ),
    )
    pii_patterns: dict | None = Field(
        default=None,
        description=(
            "0.7.0 — 기관 개인정보 패턴 파일(--pii-patterns) 적용 기록: {source, name, count, hits, files, invalid}. "
            "GOV-PII-ORGPATTERN-001 로 보고하며 룰셋 지문에는 들어가지 않는다. None=미사용."
        ),
    )
    runtime_pins: list[dict] = Field(
        default_factory=list,
        description=(
            "프로젝트가 선언한 런타임 버전 — [{runtime(node|python|electron|next), spec, where, file, line}]. "
            "서식 「언어(버전)」과 지원 종료 판단의 근거다. 비어 있으면 **근거 없음**이지 최신이 아니다."
        ),
    )
    autoexec_surface: list[dict] = Field(
        default_factory=list,
        description=(
            "자동 실행 표면 인벤토리(37차). 저장소를 열거나(.vscode/tasks.json) 에이전트 세션을 켜거나"
            "(.claude/settings.json hooks) 파이썬을 기동하면(*.pth·sitecustomize.py) 실행되는 자리와 "
            "에이전트 지시 파일(CLAUDE.md 등)·MCP 설정·워크플로의 목록. 일반 스캔의 제외 규칙과 무관하게 "
            "이름으로 찾아 **파서로만** 읽는다. 각 항목: path · kind · parsed · note · finding_count. "
            "parsed=false 는 '깨끗함'이 아니라 '해석 못 함'이다(skipped_files 에도 사유가 남는다)."
        ),
    )
    duplicate_files: list[dict] = Field(
        default_factory=list,
        description=(
            "내용이 완전히 같은 파일 묶음 — [{'hash': 'ab12…', 'paths': [...]}]. "
            "같은 인증서·키가 여러 경로에 복사돼 발견이 배수로 보이는 상황을 "
            "리포트가 '동일 파일 N곳'으로 설명하게 한다."
        ),
    )
    profile_fallback: dict | None = Field(
        default=None,
        description=(
            "요청한 프로파일을 찾지 못해 적용되지 않았을 때만 채워진다 — "
            "{'requested','applied','reason','available'}. 프로파일이 다르면 **판정 기준 "
            "자체가 다르므로**, 이를 표시하지 않으면 보고서가 근거를 틀리게 말한다."
        ),
    )
    vendor_bundles: list[dict] = Field(
        default_factory=list,
        description=(
            "벤더링된 프런트엔드 라이브러리(`*.min.js`) 식별 결과 — "
            "[{'path','name','version','evidence','ecosystem'}]. `version` 이 None 이면 "
            "'이름은 알지만 버전 미상'(판정 불가)이다. 소스 룰 검사에서는 제외하되 "
            "**컴포넌트 취약점 검사 대상**으로 넘겨 조용히 사라지지 않게 한다."
        ),
    )
    suppression_summary: dict | None = Field(
        default=None,
        description=(
            "승인된 예외(.gvskb-exceptions.yaml) 적용 요약 — "
            "{'applied': N, 'expired': [...], 'invalid': [...]}. None이면 예외 없음."
        ),
    )
    coverage: ScanCoverage = Field(
        default_factory=ScanCoverage,
        description=(
            "검사 범위의 온전함(구조화). `skipped_files` 의 한국어 문장을 파싱하던 "
            "소비자들이 이 값을 읽도록 신설 — 문구 변경이 게이트를 조용히 무력화하던 결함."
        ),
    )
    engines: ScanEngines = Field(
        default_factory=ScanEngines,
        description="실제로 수행된 / 수행되지 못한 검사 엔진. 판정의 깊이를 읽는 사람이 알게 한다.",
    )
    source_snapshot: SourceSnapshot | None = Field(
        default=None,
        description="검사 대상 소스의 신원(git 커밋·락파일 해시). git 저장소가 아니면 None.",
    )
    disclaimer: str = (
        "이 결과는 자동 보안 보조 검토입니다. 공공기관 운영 반영 전에는 기관 보안 담당자의 "
        "정책과 최신 법령·지침을 함께 확인해야 합니다."
    )


# ---------------------------------------------------------------------------
# Package check — check_package / scan_dependencies 의 통일 결과 스키마.
# 온라인(OSV 실조회)과 오프라인(로컬 캐시) 경로가 손조립 dict 로 서로 다른 키를
# 반환하던 문제를 없애고, 레지스트리(SafePackageRecord.checks)가 파싱 오류 없이
# 저장할 수 있는 단일 계약을 만든다. 모든 신규 필드는 기본값이 있어 역호환된다.
# ---------------------------------------------------------------------------


class PackageRegistryMetadata(BaseModel):
    """공식 패키지 저장소(pypi.org·registry.npmjs.org) 메타데이터 스냅샷.

    실재 확인(C4-EXISTENCE)·쿨다운(C1)·라이선스(LIC)·설치 스크립트(C2)의 원천.
    오프라인이거나 조회 실패면 exists=None — '미확인'이지 '안전'이 아니다.
    """

    exists: bool | None = Field(
        default=None,
        description="공식 저장소 실재 여부. None=미확인(오프라인·조회 실패) — '안전' 아님",
    )
    latest_version: str | None = None
    queried_version: str | None = Field(default=None, description="검사 대상 버전(미지정 시 최신)")
    version_exists: bool | None = Field(
        default=None,
        description="검사 대상 **버전**의 실재 여부. 패키지는 있어도 버전이 없으면 False. "
                    "None=버전 미지정 또는 미확인. 존재하지 않는 버전은 설치 불가·오타·조작 신호다",
    )
    version_published_at: str | None = Field(default=None, description="검사 대상 버전의 발행 시각(ISO)")
    version_age_days: int | None = Field(default=None, description="버전 발행 후 경과일 — 쿨다운 판정 근거")
    first_published_at: str | None = Field(default=None, description="패키지 최초 발행 시각(ISO) — 신생 탐지 근거")
    package_age_days: int | None = None
    license: str | None = None
    supplier: str | None = Field(
        default=None,
        description=(
            "공급자·저작자 표시(레지스트리 응답을 그대로 옮김, 우리가 검증하지 않음). "
            "npm 은 대체로 채워지지만 PyPI 는 PEP 621 저작자 정보가 이 필드로 안 넘어오는 "
            "패키지가 흔하다 — None 이 '조회 실패'가 아니라 '레지스트리에 없음'일 수 있다."
        ),
    )
    repository_url: str | None = Field(
        default=None,
        description="소스 저장소·홈페이지 URL(레지스트리 project_urls/repository 필드 그대로).",
    )
    install_scripts: Literal["none", "present", "unknown"] = Field(
        default="unknown",
        description="설치 스크립트(preinstall/install/postinstall) 존재 여부. PyPI는 미개봉 검사라 unknown",
    )
    install_script_names: list[str] = Field(default_factory=list)
    deprecated: bool | None = Field(default=None, description="npm deprecated 표시 여부")
    # 41차 — 이전 판과의 비교로 얻는 신뢰 신호. 모두 조건부(차단 아님).
    previous_version: str | None = Field(default=None, description="비교 기준이 된 바로 아래 정식 버전")
    provenance: bool | None = Field(
        default=None,
        description="출처 증명(attestation) 유무. **안전 근거가 아니다** — 신호가 있으면 그대로 적는다",
    )
    trust_signals: list[dict] = Field(
        default_factory=list,
        description="[{key, label, severity, detail}] — tools/trust_signals.TRUST_SIGNAL_LABELS 의 키",
    )
    source: str = Field(default="", description="메타데이터 출처(예: 'pypi.org JSON API')")
    fetched_at: str | None = Field(default=None, description="조회 시각(UTC ISO)")
    error: str | None = None


class CooldownCheck(BaseModel):
    """쿨다운(C1) 판정 — '발행 직후 버전은 기다렸다 쓴다'는 VCPS 핵심 통제."""

    cooldown_days: int = Field(description="적용된 대기 기준일(E등급·정책에서 결정)")
    env_grade: str | None = Field(default=None, description="적용된 실행환경 등급(E0~E2). None=기본값")
    version_age_days: int | None = None
    ok: bool | None = Field(
        default=None,
        description="True=경과일 충족, False=대기 필요(HOLD), None=발행일 미상으로 판정 불가",
    )


class PackageCheckResult(BaseModel):
    """check_package 1건의 통일 결과 — 온라인/오프라인 공통.

    verdict 사다리(우선순위순): malicious > registry_rejected > not_found >
    vulnerable > cooldown_hold > checked_stale > registry_approved >
    checked_clean > unknown > error. '판정 불가(unknown)'는 안전이 아니며
    requires_review=True 로 명시된다.

    ``registry_*`` 는 기관 레지스트리의 **판정**이고
    나머지는 이 도구의 **관측**이다. 둘을 섞지 않는다:

    - ``registry_rejected`` 가 ``not_found`` 보다 위 — 기관의 명시적 차단이 더 강한 신호
    - ``registry_approved`` 가 ``checked_clean`` 보다 위 — 사람이 확인한 것이 자동 판정보다 강함
    - **``malicious`` 는 최상위** — 기관 승인도 로컬 악성 탐지를 덮지 못한다.
      승인은 시점의 판단이고 위협 정보는 그 뒤에도 갱신되기 때문이다.
    """

    name: str
    version: str | None = None
    version_exact: bool = Field(
        default=True,
        description=(
            "``version`` 이 **실제로 쓰이는 버전**인가, 아니면 매니페스트 제약의 경계값인가. "
            "``requests>=2.28`` 은 '2.28 이상'이지 '2.28'이 아니다 — 설치된 것은 2.31.0 일 수 "
            "있다. False 인 판정은 그 버전에 대한 **관측이 아니라 가정**이므로 레지스트리에 "
            "사실로 제출하지 않는다(연동합의 §5-D)."
        ),
    )
    #: 판정에 실제로 쓴 버전. 미고정 요청은 최신판으로 판정한다(`version_resolution="latest-assumed"`).
    resolved_version: str | None = Field(default=None, description="OSV 대조에 쓴 버전(미고정이면 최신판)")
    version_resolution: Literal["pinned", "latest-assumed", "unresolved"] | None = Field(
        default=None, description="pinned=요청 버전 그대로 · latest-assumed=미고정이라 최신판 기준 · unresolved=버전을 정할 수 없음",
    )
    ecosystem: str
    checked: bool = Field(default=False, description="취약점 검사가 실제 수행됐는가(실재확인과 별개)")
    verdict: Literal[
        "malicious", "not_found", "vulnerable", "cooldown_hold",
        # 이름·버전 신호 — 레지스트리 실재 여부와 **독립**으로 적용한다. 예전엔
        # 인기 패키지와 1자 차이 이름이라도 레지스트리에 존재하면 '이상 없음'으로
        # 통과했다(실측 2026-08-29: npm 의 `expresss` 는 실존하는 자리차지 패키지).
        # 스쿼터가 이름을 등록해 두면 휴리스틱이 정확히 그 상황에서 무력화됐다.
        "suspicious_name", "version_not_found",
        "checked_stale", "checked_clean", "unknown", "error",
        # 기관 레지스트리 판정 — 이 도구의 관측이 아니라 기관의 결정이다.
        "registry_approved", "registry_rejected",
        # 판정 대상이 아닌 실행환경 등급(E3 대민·개인정보 등)으로 요청받았다.
        # `unknown`(검사했는데 모름)과 다르다 — **검사 자체를 하지 않았다.**
        # 낮은 등급으로 바꿔 계산한 값을 이 업무의 기준인 것처럼 내놓지 않는다.
        "unsupported_env_grade",
    ] = "unknown"
    verdict_severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    requires_review: bool = True
    offline: bool = False
    #: 46차 — 어느 경로로 판정했나: 'local'(로컬 위협정보 캐시) | 'offline'(GVSKB_MODE=offline) | 'online'(47차부터 명시) | None(구버전).
    check_mode: str | None = None
    # 실재·메타데이터 (VCPS C4/C1/C2/LIC)
    exists: bool | None = Field(default=None, description="registry_metadata.exists 의 요약 복사본")
    registry_metadata: PackageRegistryMetadata | None = None
    registry_meta_state: str | None = Field(
        default=None,
        description="로컬 검사의 레지스트리 정보 번들(A13) 상태 — hit·missing·stale. None=번들을 받은 적 없음 또는 온라인 검사",
    )
    cooldown: CooldownCheck | None = None
    license_verdict: Literal["allowed", "review_required", "unknown"] | None = Field(
        default=None, description="VCPS 라이선스 허용목록 대조 결과. None=미확인",
    )
    # 취약점·악성 (VCPS C6)
    is_malicious_package: bool = False
    vulnerability_count: int = 0
    malicious_advisory_count: int = 0
    malicious_possible: list[dict] = Field(
        default_factory=list,
        description=(
            "악성 권고가 있지만 이 설치본이 해당하는지 판정하지 못한 경우 — 버전 미고정·범위 표기 등. "
            "[{id, summary, modified, versions, reason}]. 악성 확정이 아니고 안전도 아니다(게이트 조건부)."
        ),
    )
    max_cve: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] = Field(
        default="NONE",
        description="발견된 취약점의 최고 심각도. UNKNOWN=취약점은 있으나 심각도 미상(안전 아님)",
    )
    in_kev: bool = Field(default=False, description="CISA KEV(실제 악용 목록) 교차 일치 여부")
    kev_checked: bool = Field(
        default=False,
        description=(
            "KEV 대조가 실제로 성립했는가 — **``in_kev=False`` 를 '악용 목록에 없음'이라는 "
            "사실로 읽어도 되는지**를 정하는 값. False 면 '악용 없음'이 아니라 '대조 못 함'이다. "
            "``cache_sources_used`` 가 비었는지로 추론하면 안 된다: 악성 피드만 있고 KEV 캐시가 "
            "없는 경우 목록은 비어 있지 않은데 KEV 대조는 되지 않았다."
        ),
    )
    advisories: list[dict] = Field(
        default_factory=list,
        description=(
            "개별 취약점 목록 — {id, severity, summary, fixed_versions, modified}. "
            "``vulnerability_count`` 와 **같은 단위**이며 잘라내지 않는다. 예전에는 5건만 "
            "남겨, 26건이라고 적으면서 내역은 5건뿐인 조용한 절단이 있었다."
        ),
    )
    recommended_version: str | None = Field(
        default=None,
        description=(
            "나열된 취약점을 모두 넘어서는 최소 상한 — '이 버전 이상으로 올리세요'. "
            "advisory 중 하나라도 고쳐진 버전을 모르면 **None** 이다(올리면 다 해결된다는 "
            "잘못된 안심을 주지 않는다). 버전 비교가 불가능한 표기도 None."
        ),
    )
    advisory_summary: dict | None = Field(
        default=None,
        description="권고 요약 — {total, kev, remote_unauthenticated, critical_high}. advisories 는 급한 순서(실제 악용 → 로그인 없이 원격 → 높음)로 정렬돼 있다",
    )
    upgrade_plan: dict | None = Field(
        default=None,
        description=(
            "올릴 버전 계획 — {version, issues, resolves, unfixed, unfixed_ids, urgent_unfixed_ids, complete}. 같은 취약점의 권고"
            "(GHSA·PYSEC 별칭)는 한 건으로 센다. complete 가 참일 때만 recommended_version 과 같고 '올리면 전부 해소'다. "
            "거짓이면 version 으로 resolves 건이 해소되고 unfixed 건은 수정판 정보가 없다"
        ),
    )
    supplemented_ids: list[str] = Field(default_factory=list, description="검증한 공식 권고로 보충한 OSV 누락 ID")
    kev_signals: list[dict] = Field(default_factory=list)
    heuristics: dict = Field(default_factory=dict)
    # 캐시·출처 증명
    cache_sources_used: list[str] = Field(default_factory=list)
    cache_freshness: dict = Field(default_factory=dict)
    cache_ecosystems: list[str] = Field(default_factory=list)
    cache_stale_sources: list[str] = Field(default_factory=list)
    source: str = ""
    # ── 기관 레지스트리 연동(선택) ────────────────────────────────────────
    # 연동은 GVSKB_REGISTRY_URL 환경변수 옵트인이며, 미설정 시 아래 값들은
    # 기본값 그대로 남는다(기존 동작과 100% 동일).
    registry_status: Literal[
        "ok", "unreachable", "rejected", "item_failed", "unauthorized", "disabled",
    ] = Field(
        default="disabled",
        description=(
            "레지스트리 조회 결과 상태. unreachable 은 '승인받았다'가 아니라 "
            "'물어보지 못했다' — 두 경우가 화면에서 구분돼야 한다. "
            "rejected 는 서버가 요청 형식을 거부한 것(재시도 무의미)이라 "
            "unreachable(재시도 유효)과 조치가 다르다. "
            "item_failed 는 배치는 성공했으나 **이 항목만** 판정되지 않은 것 — "
            "배치가 200 이라고 모든 항목이 답을 받은 것은 아니다."
        ),
    )
    registry_decision: dict | None = Field(
        default=None,
        description="레지스트리 원본 판정(status·max_env·approved_by·expires_at 등). 미조회 시 None",
    )
    registry_stale: bool = Field(
        default=False,
        description=(
            "이 판정이 보관 기한을 넘긴 로컬 캐시에서 나왔는가. True 여도 **차단은 "
            "그대로 유지된다**(조회 실패가 차단을 풀면 우회 수단이 된다) — 다르게 "
            "다뤄야 하는 것은 판정이 아니라 안내다."
        ),
    )
    engine_version: str | None = None
    checked_at: str | None = Field(default=None, description="검사 시각(UTC ISO)")
    error: str | None = None
    note: str | None = None
    disclaimer: str = ""

"""검사 엔진 등록부 — "어떤 룰을 어느 엔진이 어떤 깊이로 내는가"의 **한 벌**.

왜 따로 두나(설계 21, 2026-12-12): 룰은 Markdown 한 파일씩 모듈형인데, 발행 주체(엔진)는 ``scanner.py`` 의
하드코딩 목록과 시험 파일의 예외 목록 두 곳에 흩어져 있어 새 룰 하나에 세 곳을 손으로 맞춰야 했다.
여기서는 각 엔진 모듈이 이미 선언한 상수(``ENGINE``·``RULE_IDS``)를 모아 명세 하나로 만들고, 룰 머리말의
``engines:`` 선언과 대조한다(``validation.py``·``catalog.py``). 엔진을 **옮기거나 새로 만들지 않는다** — 등록만 한다.

용어
- depth(깊이): 패턴(줄 단위 정규식) · 구조(AST·설정 구조 해석) · 흐름(요청 값·개인정보의 흐름 추적) · 문자(코드포인트) · 맥락(파일 이름·프로젝트 구성을 함께 봄)
- scope(범위): code = 코드 조각(``scan_code``)으로 재현 가능 · project = 파일 이름·프로젝트 맥락이 필요(``scan_path``)
- tier(계층): required = 돌지 않으면 판정 불가 · builtin = 기본 포함 · optional = 선택 설치·외부 도구
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable

ALL_LANGS: tuple[str, ...] = ("python", "javascript", "typescript", "html", "config")


@dataclass(frozen=True)
class EngineSpec:
    name: str                 # Finding.engine 에 적히는 문자열 그대로
    label_ko: str
    depth: str                # 패턴 · 구조 · 흐름 · 문자 · 맥락
    scope: str                # code · project
    tier: str                 # required · builtin · optional
    languages: tuple[str, ...]
    rule_ids: tuple[str, ...]  # 이 엔진이 발행하는 룰. regex 는 비움(패턴이 있는 모든 룰)
    module: str               # 코드 위치(사람이 찾아가는 길)
    description: str
    install: str = ""         # optional 일 때 설치 방법
    # ── 3단계(2026-12-12): scanner.py 가 등록부를 돌기만 하도록, 실행 주체도 여기 선언한다 ──
    adapter: str = ""         # 코드 범위 어댑터 클래스 "scanners.모듈:클래스" — 빈 값이면 host 엔진 안에서 돈다
    collector: str = ""       # 프로젝트 범위 수집기 함수 "scanners.모듈:collect" — scan_path 가 등록부 순서로 부른다
    host: str = ""            # 자기 어댑터·수집기가 없을 때 실제로 실행되는 자리(엔진 이름 또는 "scan_path")
    unavailable_reason: str = ""  # optional 엔진이 없을 때 보고서에 적는 사유(무엇을 잃었는지)


def _ids(mod, attr: str = "RULE_IDS") -> tuple[str, ...]:
    return tuple(getattr(mod, attr))


@lru_cache(maxsize=1)
def registry() -> tuple[EngineSpec, ...]:
    """엔진 명세 전체. 지연 import — 수집기 모듈들은 regex_scanner 를 import 하므로 모듈 상단에서 끌어오지 않는다."""
    from .scanners import (
        agent_surface, authz_posture, autoexec_surface, ci_workflow, ecosystem_surface, hidden_text,
        npm_surface, runtime_version, trust_boundary,
    )

    return (
        # ── 코드 범위 어댑터 — 이 순서가 실행 순서다. 앞이 기준 발견을 깔고, 뒤의 더 정밀한 엔진이 _dedupe 로 대신한다.
        EngineSpec("regex", "정규식 패턴", "패턴", "code", "required", ALL_LANGS, (),
                   "scanners/regex_scanner.py",
                   "룰 머리말 `detection.patterns` 를 줄 단위로 맞춘다. 패턴이 있는 모든 룰의 기본 발행자. 값 검증기·제외 패턴·"
                   "주석/문자열 맥락 감쇄를 함께 적용한다.",
                   adapter="scanners.regex_scanner:RegexScanner"),
        EngineSpec("python-ast", "Python 구문 트리", "구조", "code", "required", ("python",),
                   ("KISA-PY-INPUT-02", "KISA-PY-INPUT-05", "KISA-PY-SEC-04", "KISA-PY-CODE-03", "KISA-PY-TIME-02",
                    "GOV-SQL-INJECTION-001", "GOV-SQL-DDL-DYNAMIC-001", "GOV-LLM-PROMPT-INJECTION-001"),
                   "scanners/ast_scanner.py",
                   "AST 로 문자열 조립·호출 인자를 해석한다(SQL 조립·eval 인자·프롬프트 결합). 정규식이 못 가르는 '형태만 같은 것'을 가른다.",
                   adapter="scanners.ast_scanner:PythonAstScanner"),
        EngineSpec("python-flow", "Python 요청 값·개인정보 흐름", "흐름", "code", "required", ("python",),
                   ("KISA-PY-INPUT-03", "KISA-PY-INPUT-04", "KISA-PY-INPUT-07", "KISA-PY-INPUT-12",
                    "GOV-PII-STORE-001", "GOV-PII-LOG-001", "GOV-PII-EXFIL-001"),
                   "scanners/py_web_flows.py · scanners/pii_flows.py",
                   "웹 요청 값이 변수·같은 파일 함수를 거쳐 싱크(대리 요청·템플릿·파일 경로·리다이렉트)에 닿는 흐름, 개인정보 이름표 값이 "
                   "저장·로그·외부 전송 싱크에 닿는 흐름. python-ast 어댑터 안에서 돈다.",
                   host="python-ast"),
        EngineSpec("js-taint", "JS/TS 줄 단위 오염 추적", "흐름", "code", "required", ("javascript", "typescript", "html"),
                   ("KISA-JS-INPUT-01", "KISA-JS-INPUT-02", "KISA-JS-INPUT-04"),
                   "scanners/js_taint.py · scanners/html_sink_context.py",
                   "요청 값을 줄 단위로 따라가 SQL·eval·DOM 싱크를 본다. HTML 의 인라인 <script> 도 같은 엔진이 본다.",
                   adapter="scanners.js_taint:JsTaintScanner"),
        EngineSpec("semgrep", "Semgrep(보조)", "구조", "code", "optional", ("javascript", "typescript", "python"),
                   (), "scanners/semgrep_scanner.py",
                   "외부 도구. 설치돼 있을 때만 보조 발견을 낸다(네이티브 Windows 미지원). 고정 룰 목록 없음.",
                   install="semgrep 설치(WSL·Linux)",
                   adapter="scanners.semgrep_scanner:SemgrepScanner",
                   unavailable_reason=(
                       "semgrep 실행 파일 또는 룰이 없습니다 — JS/TS AST 정밀 분석이 수행되지 "
                       "않았습니다(네이티브 Windows 미지원). regex·taint 검사는 수행됐습니다.")),
        EngineSpec("hidden-text", "숨은 문자", "문자", "code", "builtin", ALL_LANGS,
                   (hidden_text.HIDDEN_RULE_ID, hidden_text.BIDI_RULE_ID), "scanners/hidden_text.py",
                   "보이지 않는 유니코드(제로폭·변형 선택자)와 양방향 제어 문자를 코드포인트 단위로 본다. 다른 엔진과 겹치는 룰이 없어 순서 무관.",
                   adapter="scanners.hidden_text:HiddenTextScanner"),
        EngineSpec("agent-surface", "에이전트·스틸러 행위 결합 판정", "구조", "code", "builtin", ALL_LANGS,
                   _ids(agent_surface), "scanners/agent_surface.py",
                   "AI 코딩 CLI 권한 우회 호출, 자격증명 다건 수집 + 외부 전송, dead-drop·웹훅·DNS 명령 채널 — 신호 둘 이상이 결합할 때만.",
                   adapter="scanners.agent_surface:AgentSurfaceScanner"),
        EngineSpec("ts-structure", "JS/TS 구조 해석", "구조", "code", "optional", ("javascript", "typescript"),
                   ("KISA-JS-INPUT-02",), "scanners/ts_structure.py",
                   "글자를 쪼개 가린 eval 처럼 정규식으로 안 보이는 구조를 tree-sitter 로 본다.",
                   install="pip install vibecode-checker[ts]",
                   adapter="scanners.ts_structure:TsStructureScanner",
                   unavailable_reason=(
                       "JS/TS 구조 해석 엔진(tree-sitter)이 설치되지 않았습니다 — `pip install vibecode-checker[ts]` 로 선택 설치. "
                       "없어도 regex·taint 검사는 그대로 수행됐고 판정 기준은 같습니다(글자를 쪼개 가린 eval 등 일부만 놓칠 수 있음).")),
        # js-flow 는 ts-structure 뒤 — 같은 내용이면 공용 파서의 직전 결과를 그대로 쓴다.
        EngineSpec("js-flow", "JS/TS 웹 요청 값 흐름", "흐름", "code", "optional", ("javascript", "typescript"),
                   ("KISA-JS-INPUT-01", "KISA-JS-INPUT-03", "KISA-JS-INPUT-05", "KISA-JS-INPUT-07", "KISA-JS-INPUT-12",
                    "KISA-JS-INPUT-13", "GOV-PII-LOG-001", "GOV-PII-STORE-001", "GOV-PII-EXFIL-001"),
                   "scanners/js_web_flows.py · scanners/js_flow_scanner.py",
                   "Express·Koa·Hono·Fastify·Next.js 의 요청 값을 변수·같은 파일 함수 2단계까지 따라간다(tree-sitter).",
                   install="pip install vibecode-checker[ts]",
                   adapter="scanners.js_flow_scanner:JsFlowScanner",
                   unavailable_reason=(
                       "JS/TS 요청 값 추적 엔진(tree-sitter)이 설치되지 않았습니다 — `pip install vibecode-checker[ts]` 로 선택 설치. "
                       "없어도 regex·taint 검사는 그대로 수행됐고 판정 기준은 같습니다(요청 값이 변수·함수를 거쳐 위험한 호출에 닿는 "
                       "검토 수준 발견만 빠집니다).")),
        EngineSpec("trust-boundary", "신뢰 경계(검증 없는 출처 → 결정·실행)", "흐름", "code", "builtin",
                   ("python", "javascript", "typescript"),
                   _ids(trust_boundary), "scanners/trust_boundary.py",
                   "서명 없는 JWT 디코드 결과로 인가, 서명 검증 없는 웹훅 본문 처리, 요청 헤더·매개변수 리터럴 비교로 인증 부여, "
                   "LLM 응답의 실행·SQL·HTML 직접 사용, AI 도구 인자의 셸·파일 실행, 거부 없는 재귀 병합(프로토타입 오염). "
                   "출처의 신뢰 등급과 쓰임이 어긋날 때만(설계 20 WP2). 정규식·파서 어느 쪽에도 기대지 않아 순서 무관.",
                   adapter="scanners.trust_boundary:TrustBoundaryScanner"),
        # ── 프로젝트 범위 수집기 — scan_path 가 이 순서로 부른다(autoexec 가 먼저 '이미 검사한 파일'을 받는다).
        EngineSpec("autoexec-surface", "저장소를 열면 실행되는 설정", "맥락", "project", "builtin", ("config",),
                   _ids(autoexec_surface), "scanners/autoexec_surface.py",
                   ".vscode/tasks.json·AI 도구 훅과 권한·MCP 설정·*.pth/sitecustomize — 파일 이름·위치와 구조를 함께 본다. "
                   "어떤 설정도 실행하지 않는다.",
                   collector="scanners.autoexec_surface:collect"),
        EngineSpec("ci-workflow", "GitHub Actions 워크플로", "맥락", "project", "builtin", ("config",),
                   _ids(ci_workflow), "scanners/ci_workflow.py",
                   "PR 코드 실행·비밀값 덤프·스크립트 삽입·원격 실행·미고정 액션·권한. autoexec-surface 수집기 안에서 돈다.",
                   host="autoexec-surface"),
        EngineSpec("npm-surface", "npm 설치 표면", "맥락", "project", "builtin", ("config",),
                   _ids(npm_surface), "scanners/npm_surface.py",
                   "설치 스크립트(preinstall/postinstall)·락파일 출처. autoexec-surface 수집기 안에서 돈다.",
                   host="autoexec-surface"),
        EngineSpec("runtime-version", "런타임 지원 종료", "맥락", "project", "builtin", ("config",),
                   _ids(runtime_version), "scanners/runtime_version.py",
                   "Node·Python·Electron 지원 종료·구버전 선언(.nvmrc·engines·runtime.txt 등). autoexec-surface 수집기 안에서 돈다.",
                   host="autoexec-surface"),
        EngineSpec("ecosystem-surface", "플랫폼별 보안 설정", "맥락", "project", "builtin", ("javascript", "typescript", "config"),
                   _ids(ecosystem_surface), "scanners/ecosystem_surface.py",
                   "Electron·VS Code 확장·Chrome 확장·MCP 서버 — 해당 의존성이 있을 때만 켜진다.",
                   collector="scanners.ecosystem_surface:collect"),
        EngineSpec("authz-posture", "인가 자세(진입점 ↔ 가드)", "맥락", "project", "builtin", ("python", "javascript", "typescript"),
                   _ids(authz_posture), "scanners/authz_posture.py",
                   "라우트·Next.js 라우트 핸들러·서버 액션·NestJS·tRPC 진입점과 인증 가드(데코레이터·미들웨어·전역 훅)를 짝 맞춘다. "
                   "관리자 경로 보호 부재·인증 없는 상태 변경·소유 확인 없는 조회(IDOR)·공개 번들 비밀.",
                   collector="scanners.authz_posture:collect"),
        # ── scan_path 가 파일 순회 중 직접 판정하는 것 — 수집기로 떼어내기엔 순회와 한 몸이다.
        EngineSpec("secret-file", "비밀 키 파일", "맥락", "project", "builtin", ("config",),
                   ("GOV-SECRET-KEYFILE-001",), "scanner.py (scan_path)",
                   "파일 이름(.pem·.key·id_rsa…)과 내용을 함께 본다.",
                   host="scan_path"),
        EngineSpec("pii-datafile", "개인정보 데이터 파일 집계", "맥락", "project", "builtin", ("config",),
                   ("GOV-PII-DATAFILE-001",), "scanner.py (scan_path)",
                   "csv·tsv·txt·log·xlsx 에 주민번호·휴대전화·카드번호가 5건 이상이면 파일 단위 한 건.",
                   host="scan_path"),
        EngineSpec("org-pii-patterns", "기관 개인정보 패턴", "맥락", "project", "builtin", ("config",),
                   ("GOV-PII-ORGPATTERN-001",), "scanner.py (scan_path)",
                   "`--pii-patterns` 로 기관이 준 패턴 파일. 룰셋 지문 밖.",
                   host="scan_path"),
    )


#: regex·구문/흐름 어댑터 — 이들이 내는 룰은 `path_level_rule_ids()` 가 아니라 어댑터 자신이 맡는다.
_ADAPTER_FAMILY = frozenset({"regex", "python-ast", "python-flow", "js-taint", "js-flow", "ts-structure", "semgrep"})


def by_name(name: str) -> EngineSpec | None:
    return next((e for e in registry() if e.name == name), None)


def names() -> tuple[str, ...]:
    return tuple(e.name for e in registry())


def claimed_rule_ids() -> dict[str, tuple[str, ...]]:
    """룰 id → 그 룰을 발행한다고 등록된 엔진 이름들(regex 제외 — regex 는 패턴 유무로 안다)."""
    out: dict[str, list[str]] = {}
    for e in registry():
        for rid in e.rule_ids:
            out.setdefault(rid, []).append(e.name)
    return {k: tuple(v) for k, v in out.items()}


def path_level_rule_ids() -> tuple[str, ...]:
    """``scan_path`` 단계(수집기·판정기)가 발행하는 룰 — 어댑터 계열 밖의 엔진 전부. 순서는 등록부 순."""
    out: list[str] = []
    for e in registry():
        if e.name in _ADAPTER_FAMILY:
            continue
        for rid in e.rule_ids:
            if rid not in out:
                out.append(rid)
    return tuple(out)


def project_scope_rule_ids() -> frozenset[str]:
    """파일 이름·프로젝트 맥락이 있어야 판정되는 룰(코드 조각으로는 재현 불가)."""
    return frozenset(rid for e in registry() if e.scope == "project" for rid in e.rule_ids)


def engines_for_rule(rule_id: str, has_patterns: bool) -> tuple[str, ...]:
    """등록부에서 **추론**한 발행 엔진 — 패턴이 있으면 regex, 더해서 그 룰을 등록한 엔진들."""
    out: list[str] = ["regex"] if has_patterns else []
    out.extend(claimed_rule_ids().get(rule_id, ()))
    return tuple(dict.fromkeys(out))


def depth_of(engine_names: Iterable[str]) -> tuple[str, ...]:
    seen: list[str] = []
    for n in engine_names:
        spec = by_name(n)
        if spec and spec.depth not in seen:
            seen.append(spec.depth)
    return tuple(seen)


# ── 3단계(2026-12-12): 등록부에서 실행 주체를 만든다 — scanner.py 는 이 둘을 돌기만 한다 ──────────────────

def _load(ref: str):
    """"scanners.모듈:이름" → 그 객체. 지연 import — 등록 선언만으로는 어떤 모듈도 끌어오지 않는다."""
    import importlib

    mod_path, _, attr = ref.partition(":")
    mod = importlib.import_module("." + mod_path, package=__package__)
    return getattr(mod, attr)


@lru_cache(maxsize=1)
def adapters() -> tuple:
    """코드 범위 어댑터 인스턴스 — 등록부 순서 그대로가 실행 순서다(``scanner._ADAPTERS`` 의 정본)."""
    return tuple(_load(e.adapter)() for e in registry() if e.adapter)


def collectors() -> tuple[tuple[EngineSpec, object], ...]:
    """프로젝트 범위 수집기 — (명세, ``collect(root, ctx)``) 를 등록부 순서로."""
    return tuple((e, _load(e.collector)) for e in registry() if e.collector)


def unavailable_reasons() -> dict[str, str]:
    """엔진이 없을 때 보고서에 적을 사유(등록부 선언). 없는 엔진은 호출자가 기본 문구를 쓴다."""
    return {e.name: e.unavailable_reason for e in registry() if e.unavailable_reason}


def runs_in(name: str) -> str:
    """엔진이 실제로 실행되는 자리 — 자기 어댑터/수집기면 자기 이름, 아니면 host."""
    spec = by_name(name)
    if spec is None:
        return ""
    return spec.name if (spec.adapter or spec.collector) else spec.host


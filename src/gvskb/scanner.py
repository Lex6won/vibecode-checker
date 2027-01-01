"""Public scanner facade.

Runs every registered ``ScannerAdapter`` and combines their findings into a
single ``ScanReport``. When two adapters report the same ``(rule_id, file,
line)`` the more precise engine wins (currently: python-ast > regex).

External callers should continue to use ``scan_code`` / ``scan_file`` /
``scan_path`` here; the per-engine adapters live in ``gvskb.scanners``.

Rules are still loaded once at import via the regex adapter. ``RULES`` and
``reload_rules`` are re-exported for backwards compatibility.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tokenize
from pathlib import Path
from typing import Iterable

from .policy import (
    CONSTRUCT_EVIDENCE_RULE_IDS, ENGINE_PRECISION, SEVERITY_RANK, adjustment_counts, attenuate,
    is_value_based, normalize_newlines, split_lines,
)
from .profiles import ProfileSpec, apply_profile, load_profile
from .scanners.external_surface import (
    dedupe_connections,
    extract_api_connections,
    extract_static_resources,
    inventory_packages,
)
from .scanners.regex_scanner import (
    RULES as RULES,
    build_finding,
    dedupe_by_group,
    lookup_rule,
    redact_evidence as _redact_evidence,
    redact_secret_material as _redact_secret_material,
    reload_rules as _reload_runtime_rules,
)
from .schema import (
    EXPOSURE_CATEGORIES,
    Decision,
    EngineUnavailable,
    ExternalConnection,
    Finding,
    ScanCoverage,
    ScanEngines,
    ScanReport,
    ScanSummary,
    Severity,
    SkippedFile,
    SourceSnapshot,
)

# 어댑터 실행 순서는 엔진 등록부(engines.py)의 선언 순서다(설계 21, 3단계 — 2026-12-12).
# 예전엔 여기 하드코딩 목록 9개를 두고 등록부와 따로 맞췄다. 이제 scanner.py 는 등록부를 돌기만 한다:
# 앞 어댑터가 기준 발견을 깔고, 뒤의 더 정밀한 엔진이 _dedupe 로 대신한다. SemgrepScanner 는 실행 파일·룰이 없으면
# 스스로 꺼지므로 포함해도 안전하다. 시험이 `_ADAPTERS` 를 참조하므로 이름은 남긴다.
from . import engines as _engines  # noqa: E402 — 위 import 블록과 같은 묶음

_ADAPTERS = list(_engines.adapters())

# Engine precision ranking — higher number wins on collisions.
_ENGINE_PRECISION = ENGINE_PRECISION   # 한 벌 — policy.py (예전엔 regex_scanner 와 semgrep 순서가 반대였다)

#: 엔진이 없을 때 사용자에게 보일 사유 — 등록부의 `unavailable_reason` 선언(없으면 "없음"만으로는 무엇을 잃었는지 모른다).
_ENGINE_UNAVAILABLE_REASON = _engines.unavailable_reasons()


def _run_adapter(adapter, code: str, *, failures: dict[str, str], **kwargs) -> list[Finding]:
    """어댑터 1개를 돌리고, 실패하면 **사실로 기록**한 뒤 계속 진행한다.

    엔진 하나가 죽었다고 검사 전체를 중단하면 아무 결과도 못 준다. 그렇다고
    조용히 넘기면 "그 엔진이 안 돈 결과"가 "깨끗한 결과"와 같아 보인다 —
    이 프로젝트가 가장 경계하는 침묵이다. 그래서 계속하되 남긴다.
    """
    try:
        return list(adapter.scan(code, **kwargs))
    except Exception as exc:  # noqa: BLE001 — 엔진 실패가 검사를 막으면 안 된다(사실은 남긴다)
        failures.setdefault(getattr(adapter, "name", "unknown"), f"{type(exc).__name__}: {exc}")
        return []


def _language_of(filename: str) -> str | None:
    """파일명에서 언어를 추론한다(인라인 무시 집계의 주석 표시 판단용)."""
    from .scanners.regex_scanner import _infer_language

    return _infer_language(filename, None)


def _scanned_languages(filename: str, language: str | None) -> set[str]:
    """이 파일이 어떤 언어로 검사됐는가 — ``engines.required`` 계산용."""
    from .scanners.regex_scanner import _infer_language

    lang = _infer_language(filename, language)
    return {lang} if lang else set()


def content_tree_hash(file_hashes: dict[str, str]) -> str:
    """검사한 파일들의 (경로, 내용 sha256) 를 정렬해 하나로 묶은 sha256.

    커밋 해시는 "무엇이 커밋됐나"이고 이 값은 **"무엇을 실제로 읽었나"**다. 작업트리가
    dirty 여도(실측 999건 사례: `dirty=true`, 재현 불가) 이 값이 같으면 같은 소스를
    본 것이다. 경로는 `/` 로 정규화한다 — Windows 와 Linux 에서 같은 값이 나와야 한다.
    """
    h = hashlib.sha256()
    for path in sorted(file_hashes):
        h.update(path.encode("utf-8", "replace"))
        h.update(b"\0")
        h.update(file_hashes[path].encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def read_source_text(f: Path) -> tuple[str | None, str | None]:
    """(본문, 건너뛴 사유). BOM 제거·cp949 폴백. 검사와 `verify-tree` 가 **같은 규칙**으로 파일을 읽어야 지문이 맞는다."""
    try:
        head = f.read_bytes()[:4096]
    except OSError as exc_io:
        return None, f"read error: {exc_io!s}"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded = f.read_text(encoding="utf-16")
            if "\x00" not in decoded:
                return decoded, None
        except (OSError, UnicodeError):
            pass
        return None, "encoding: invalid UTF-16"
    if _looks_binary(head):
        return None, "binary content (NUL detected)"
    try:
        # utf-8-sig: BOM 을 **제거하고** 읽는다. utf-8 로 읽으면 BOM 이
        # U+FEFF 문자로 남아 `ast.parse` 가 SyntaxError 를 내고, AST 정밀
        # 엔진이 조용히 꺼진 채 regex 로만 검사된다(실측: Windows·한글
        # 환경에서 흔한 BOM 파일 2개에서 SQL 테인트 분석이 통째로 누락).
        return f.read_text(encoding="utf-8-sig"), None
    except UnicodeDecodeError:
        try:
            return f.read_text(encoding="cp949"), None
        except UnicodeDecodeError:
            return None, "encoding: not utf-8 or cp949"


def source_digest(text: str) -> str:
    """검사가 file_hashes 에 남기는 내용 해시 — 읽은 본문의 sha256(줄바꿈은 읽을 때 정규화됨)."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def source_snapshot_for(root: Path, *, file_hashes: dict[str, str] | None = None) -> SourceSnapshot | None:
    """검사 대상 소스의 신원 — git 커밋·브랜치·작업트리 상태 + 읽은 내용의 해시.

    제출 보고서가 **어느 시점 코드**에 대한 것인지 특정한다. git 정보는 저장소가
    아니거나 git 이 없으면 ``None`` — 모르는 것을 지어내지 않는다. 그래도 읽은
    파일의 내용 해시(``content_tree_hash``·``file_hashes``)는 git 과 무관하게 남긴다.

    ``dirty=True`` 는 커밋되지 않은 변경이 있었다는 뜻이고, 그러면 커밋 해시만으로는
    이 판정이 재현되지 않는다. 숨기지 않고 값으로 남긴다.
    """
    import subprocess

    def _git(*args: str) -> str | None:
        try:
            out = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True, text=True, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return out.stdout.strip() if out.returncode == 0 else None

    commit = _git("rev-parse", "HEAD")
    hashes = dict(file_hashes or {})
    if not commit and not hashes:
        return None
    status = _git("status", "--porcelain") if commit else None
    branch = _git("rev-parse", "--abbrev-ref", "HEAD") if commit else None
    return SourceSnapshot(
        commit=commit or None,
        branch=branch or None,
        dirty=bool(status) if status is not None else None,
        lockfiles=_lockfile_digests(root),
        content_tree_hash=content_tree_hash(hashes) if hashes else None,
        file_count=len(hashes),
        file_hashes=hashes,
    )


#: 판정 재현에 필요한 락파일 — 이 해시가 같으면 패키지 판정 대상도 같다.
_LOCKFILE_NAMES = (
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "uv.lock", "requirements.txt",
)


def _lockfile_digests(root: Path) -> dict[str, str]:
    """루트 바로 아래 락파일들의 sha256. 읽기 실패는 조용히 건너뛴다."""
    out: dict[str, str] = {}
    for name in _LOCKFILE_NAMES:
        p = root / name
        try:
            if p.is_file():
                out[name] = hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            continue
    return out


#: 언어별 필수 엔진. regex 는 언어와 무관하게 항상 필수다. semgrep 은 보조다.
_REQUIRED_ENGINE_BY_LANGUAGE = {
    "python": "python-ast",
    "javascript": "js-taint",
    "typescript": "js-taint",
    # HTML 의 인라인 <script> 는 javascript 로 한 번 더 검사한다(scan_code 참고).
    "html": "js-taint",
}


#: required 의 출력 순서 — 언어 집합과 무관하게 항상 이 순서다(소비자 대조 안정성).
_REQUIRED_ENGINE_ORDER = ("regex", "python-ast", "js-taint")


def required_engines(languages: Iterable[str] | None) -> list[str]:
    """검사 대상 언어 집합 → 필수 엔진 목록(고정 순서, 중복 없음)."""
    wanted = {"regex"}
    for lang in languages or ():
        normalized = str(lang or "").lower()
        engine = _REQUIRED_ENGINE_BY_LANGUAGE.get(normalized)
        if engine:
            wanted.add(engine)
    return [engine for engine in _REQUIRED_ENGINE_ORDER if engine in wanted]


def engine_status(
    failures: dict[str, str] | None = None,
    *,
    languages: Iterable[str] | None = None,
) -> ScanEngines:
    """이번 검사에서 어떤 엔진이 돌았고 무엇이 빠졌는가.

    보고서가 판정의 **깊이**를 말하게 하는 값이다. 같은 코드라도 semgrep 이 없는
    PC 에서는 JS/TS 정밀 분석이 빠진 채 '이상 없음'이 나오는데, 예전에는 그
    차이가 결과 어디에도 남지 않아 두 보고서가 똑같아 보였다.

    ``languages`` 는 실제로 검사한 파일들의 언어 집합 — 여기서 ``required`` 를
    계산한다. 필수 엔진이 failed·unavailable 이면 소비자는 통과로 읽지 않는다.
    """
    failures = failures or {}
    used: list[str] = []
    unavailable: list[EngineUnavailable] = []
    failed: list[EngineUnavailable] = []
    for adapter in _ADAPTERS:
        name = getattr(adapter, "name", "unknown")
        if name in failures:
            failed.append(EngineUnavailable(name=name, reason=failures[name]))
            continue
        check = getattr(adapter, "is_available", None)
        try:
            available = bool(check()) if callable(check) else True
        except Exception:  # noqa: BLE001 — 가용성 조회 실패도 '미가용'으로 다룬다
            available = False
        if available:
            used.append(name)
        else:
            unavailable.append(EngineUnavailable(
                name=name,
                reason=_ENGINE_UNAVAILABLE_REASON.get(name, "이 환경에서 사용할 수 없습니다"),
            ))
    # 어댑터가 아닌 엔진(프로젝트 범위 수집기)의 실패도 보고서에 남긴다 — 예전엔 dict 에만 적히고 engines.failed 에는
    # 빠져 "수집기가 안 돈 결과"가 "깨끗한 결과"와 같아 보였다(설계 21, 3단계에서 등록부 순회로 바꾸며 바로잡음).
    adapter_names = {getattr(a, "name", "unknown") for a in _ADAPTERS}
    for name, reason in failures.items():
        if name not in adapter_names:
            failed.append(EngineUnavailable(name=name, reason=reason))
    return ScanEngines(used=used, unavailable=unavailable, failed=failed,
                       required=required_engines(languages))

# SEVERITY_RANK 는 policy.py 에서 가져온다(한 벌).


# ── 테스트 코드 경로 감쇄 ──────────────────────────────────────────────────
# 테스트 픽스처의 "비밀번호"·"주민번호"는 대개 진짜가 아니다. 그런데 값만 보는
# 룰은 진짜와 구분하지 못해, 실측에서 시크릿·PII 오탐 8건이 **전부** tests/ 밑에
# 있었고 그것만으로 배포 차단 판정이 났다. 발견을 지우지는 않는다 — 테스트에
# 진짜 키를 넣는 사고도 흔하기 때문이다. 등급만 낮춰 리포트에는 남기고 게이트는
# 통과시킨다.
_TEST_PATH_SEGMENTS = {
    "test", "tests", "__tests__", "spec", "specs", "testdata", "__mocks__",
}
# 검증 스크립트 폴더(`scripts/verification/verify-*.cjs` — 실측 2026-12-04 Electron 파일 관리자). `verification`·`verify`
# 는 운영 모듈 이름으로도 흔하다(본인확인·이메일 인증 → 개인정보를 다루는 바로 그 자리). 그래서 **도구 폴더 아래**에
# 있을 때만 테스트 경로로 본다 — 모르면 낮추지 않는다.
_VERIFY_SEGMENTS = {"verification", "verify"}
_TOOLING_PARENTS = {"scripts", "script", "tools", "tool", "tooling", "dev", "devtools", "ci"}
_TEST_FILE_RE = re.compile(
    r"(?:^|[._-])(?:test|spec)s?\.[A-Za-z0-9]+$"   # foo.test.mjs · bar.spec.ts
    r"|^test_[^/\\]*\.py$"                          # test_foo.py
    r"|_test\.py$"                                  # foo_test.py
    r"|^conftest\.py$"
    r"|^(?:verify|measure)-[^/\\]*\.(?:c|m)?jsx?$",   # verify-launcher.cjs · measure-navigation.cjs(검증 스크립트)
    re.IGNORECASE,
)

# 값의 진위가 판정을 좌우하는 계열만 감쇄한다. 주입·XSS 같은 *코드 모양* 룰은
# 테스트 코드에서도 그대로 둔다 — 모양이 잘못된 건 어디서든 잘못된 것이다.
#
# 목록을 여기 다시 적지 않는다(schema.EXPOSURE_CATEGORIES 참조). 예전에는
# 같은 집합이 regex_scanner 에도 따로 적혀 있었고 둘 다 public-sector-internal
# 이 빠져 있어, 테스트 픽스처의 사설 IP 48건이 차단으로 올라왔다.
_VALUE_BASED_CATEGORIES = EXPOSURE_CATEGORIES

_TEST_PATH_REASON = "테스트 코드 경로 — 값이 실제 자격증명·개인정보가 아닐 가능성이 높음"


def is_test_path(filename: str) -> bool:
    """경로가 테스트 코드로 보이는지."""
    if not filename or filename == "<memory>":
        return False
    normalized = filename.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    dirs = [p.lower() for p in parts[:-1]]
    if any(p in _TEST_PATH_SEGMENTS for p in dirs):
        return True
    if any(p in _VERIFY_SEGMENTS for p in dirs) and any(p in _TOOLING_PARENTS for p in dirs):
        return True
    return bool(parts and _TEST_FILE_RE.search(parts[-1]))


def attenuate_test_path_findings(findings: list[Finding], filename: str) -> list[Finding]:
    """테스트 경로의 값 기반 발견을 low·warn 으로 낮춘다(삭제하지 않음)."""
    if not is_test_path(filename):
        return findings
    adjusted: list[Finding] = []
    for finding in findings:
        if not is_value_based(finding) or finding.severity == Severity.low:
            adjusted.append(finding)
            continue
        adjusted.append(attenuate(finding, step="test_path", reason=_TEST_PATH_REASON, severity=Severity.low))
    return adjusted


# ── 환경 설정 견본 감쇄 ─────────────────────────────────────────────────────
# `.env.example` 에는 안내 문구(`your-api-key`)도, 실제로 쓰던 키도 들어간다. 그래서 파일 이름만으로 낮추지 않는다.
# 값이 스스로 견본이라고 말할 때만 낮추고, 무작위로 보이는 값은 그대로 차단한다.
_ENV_SAMPLE_RE = re.compile(r"(?:^|[._-])env(?:\.[a-z]+)?\.(?:example|sample|template|dist)$", re.IGNORECASE)
_ENV_VALUE_RE = re.compile(r"""^\s*(?:export\s+)?\w+\s*=\s*(["']?)([^"'#\s]+)\1\s*(?:#.*)?$""")
_SAMPLE_VALUE_RE = re.compile(
    r"<[A-Za-z _-]+>"
    r"|your[_-][A-Za-z0-9_-]{2,40}"
    r"|change[_-]?me"
    r"|(?=[A-Za-z_-]*(?:sample|example|placeholder|dummy|changeme|x{6}))[A-Za-z_-]{4,64}"
    r"|(?=[a-z_-]*(?:password|secret|key|token)$)[a-z]{2,16}(?:[_-][a-z]{2,16}){2,5}",
    re.IGNORECASE,
)


def attenuate_env_sample_findings(findings: list[Finding], code: str, filename: str) -> list[Finding]:
    """환경 설정 견본 파일의 안내 문구를 낮춘다(삭제하지 않음)."""
    if not _ENV_SAMPLE_RE.search(filename.replace("\\", "/").rpartition("/")[2]):
        return findings
    lines = split_lines(code)
    adjusted: list[Finding] = []
    for finding in findings:
        number = finding.location.line or 0
        value = _ENV_VALUE_RE.match(lines[number - 1]) if 0 < number <= len(lines) else None
        if value and is_value_based(finding) and _SAMPLE_VALUE_RE.fullmatch(value[2]):
            finding = attenuate(finding, step="env_sample", severity=Severity.low,
                                reason="환경 설정 견본 파일의 안내 문구 — 실제 값이 아닐 가능성이 높음")
        adjusted.append(finding)
    return adjusted


#: "이렇게 하지 마세요"라고 **말하는** 줄. 보안 가이드·룰 설명·체크리스트·
#: 인수인계 문서는 자기가 금지한 토큰을 문장 안에 그대로 담는다.
#:
#: 실측(2026-08-09, 사용자 제보): 룰 파일에 새로 쓴
#: ``description: LLM 응답을 그대로 실행(execute)하지 말고 검증하세요`` 가
#: **'LLM 출력 실행 위험'으로 차단**됐다. 도구가 자기가 하라고 쓴 문장을
#: 막은 것이다. 제보자는 그 문장을 구조화 필드로 바꿔 없앴다 —
#: **도구가 문서를 고치게 만든 것이 이 결함의 진짜 피해다.**
_PROHIBITION_RE = re.compile(
    r"(?i)("
    r"하지\s*(?:말|마)|말\s*것|말고|금지|삼가|피하세요|피할\s*것|않도록|"
    # 동사+`지 마세요` 일반형 — `이렇게 쓰지 마세요: eval(x)` 가 감쇄되지 않았다
    # (실측 2026-08-29). 위의 `하지 마` 는 '하다' 한 동사만 알았다.
    r"[가-힣]+지\s*(?:마세요|마십시오|마라|말라)|"
    r"안\s*됩니다|안\s*된다|위험합니다|주의하세요|대신\s|권장하지|"
    # 영문 토큰은 `\s` 가 아니라 `\b` 로 끊는다. `avoid\s` 로 두었더니
    # 줄 **끝**에 온 `// avoid` 가 매치되지 않아, 같은 모양이 뒤 공백
    # 유무로 다르게 판정됐다(적대적 검증에서 검출).
    # 왼쪽에도 `\b` — `never_cache = eval(x)`·`deprecated_eval(y)` 처럼 식별자
    # 안의 조각이 안내문으로 읽혀 실코드가 감쇄됐다(적대적 검증 2026-08-29).
    r"\bmust\s+not|\bshould\s+not|\bdo\s+not|\bdon't|\bnever\b|\bavoid\b|"
    r"\bforbidden\b|\bprohibited\b|\bdeprecated\b|\binstead\s+of"
    r")"
)

_PROHIBITION_REASON = (
    "금지·주의 문구가 있는 안내문으로 보임 — 실행되는 코드가 아니라 "
    "'이렇게 하지 말라'는 설명일 가능성이 높음"
)


def attenuate_prohibition_prose_findings(
    findings: list[Finding], code: str, filename: str = "",
) -> list[Finding]:
    """금지 문구가 같은 줄에 있는 **실행 위험** 발견을 low·warn 으로 낮춘다.

    **삭제하지 않고 낮춘다.** 안내문처럼 보인다는 것은 확률이지 확신이 아니다.
    ``os.system(cmd)  # 하지 말 것`` 처럼 진짜 코드에 반성문이 달린 경우가
    있고, 그걸 조용히 지우면 놓친 사실이 아무 데도 남지 않는다.

    **노출 위험(비밀값·개인정보·내부망)에는 적용하지 않는다.** "비밀번호를
    하드코딩하지 마세요: password = hunter2" 라고 써 두면, 하지 말라고 적혀
    있어도 비밀번호는 그대로 노출돼 있다. 의도가 위험을 지우지 못한다.

    룰 파일 8개에 같은 제외 패턴을 흩뿌리지 않고 여기 한 곳에 둔다 — 같은
    목록을 여러 곳에 적으면 언젠가 어긋난다(이 프로젝트가 세 번 겪었다).
    """
    from .scanners.regex_scanner import _COMMENT_MARKERS_BY_LANG, _comment_start, _infer_language

    lines = split_lines(code)
    lang = _infer_language(filename, None) if filename else None
    # 데이터·설정 파일(YAML·JSON·.env)의 값은 글이다 — 코드 파일만 주석 영역을 요구한다.
    is_code_file = bool(lang) and lang in _COMMENT_MARKERS_BY_LANG and lang not in {"data", "config"}
    adjusted: list[Finding] = []
    for finding in findings:
        line_no = finding.location.line
        if (
            is_value_based(finding)
            # 출처를 **추적해 확인한** 발견은 주석 한 마디로 내리지 않는다 — `os.system(cmd)  # avoid`
            # 가 critical → low 가 됐다(전면 점검 §3-4). 사람의 메모가 데이터 흐름을 지우지 못한다.
            or finding.confidence == "confirmed"
            or finding.severity == Severity.low
            or not line_no
            or line_no > len(lines)
        ):
            adjusted.append(finding)
            continue
        line = lines[line_no - 1]
        m = _PROHIBITION_RE.search(line)
        if m is None:
            adjusted.append(finding)
            continue
        # 코드 파일에서는 금지 문구가 **주석 영역**에 있을 때만 안내문이다 — 문자열·식별자 안의
        # 낱말(`never_cache = …`)은 코드다. 산문 파일(.md·.txt·언어 미상)은 줄 전체가 글이다.
        if is_code_file:
            cs = _comment_start(line, lang)
            if cs < 0 or m.start() < cs:
                adjusted.append(finding)
                continue
        adjusted.append(attenuate(finding, step="prohibition_prose", reason=_PROHIBITION_REASON, severity=Severity.low))
    return adjusted


_STRING_LITERAL_REASON = (
    "문자열 리터럴 안의 코드 모양 — 실행되는 코드가 아니라 문자열(테스트 입력·"
    "메시지·템플릿)일 가능성이 높음"
)

_STR_PREFIX_CHARS = "rRbBuUfF"


def _python_lines_with_strings_blanked(code: str) -> dict[int, str] | None:
    """각 줄에서 **문자열 리터럴 내용만 공백으로** 지운 사본. 파싱 실패면 None.

    줄 번호 → 지워진 줄. 여러 줄 문자열은 걸친 줄 전부에서 지운다. 따옴표는
    남겨 두어 `exec("...")` 의 바깥 `exec(` 는 그대로 보인다. 주석 본문도 지운다.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(code).readline))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return None
    lines = code.split("\n")
    out: dict[int, list[str]] = {}
    fstring_middle = getattr(tokenize, "FSTRING_MIDDLE", -1)
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            # 주석도 실행되지 않는다. 자기검사(2026-08-29) 때 테스트의 설명 주석
            # 한 줄이 문자열 감쇄를 통과한 뒤 재매치돼 차단으로 남았다.
            (sl, sc), (_el, ec) = tok.start, tok.end
            buf = out.setdefault(sl, list(lines[sl - 1]))
            for i in range(sc, min(ec, len(buf))):
                buf[i] = " "
            continue
        if tok.type != tokenize.STRING and tok.type != fstring_middle:
            continue
        (sl, sc), (el, ec) = tok.start, tok.end
        for ln in range(sl, el + 1):
            if ln - 1 >= len(lines):
                break
            buf = out.setdefault(ln, list(lines[ln - 1]))
            a = sc if ln == sl else 0
            b = ec if ln == el else len(buf)
            if tok.type == tokenize.STRING:
                body = tok.string
                stripped = body.lstrip(_STR_PREFIX_CHARS)
                q = 3 if stripped.startswith(('"""', "'''")) else 1
                if ln == sl:
                    a = sc + (len(body) - len(stripped)) + q
                if ln == el:
                    b = ec - q
            for i in range(max(a, 0), min(b, len(buf))):
                buf[i] = " "
    return {ln: "".join(buf) for ln, buf in out.items()}


def _match_starts_in_code(
    patterns: list, original_lines: list[str], blanked_line: str, line_no: int, code: str = "", multi_patterns: list | None = None,
) -> bool:
    """원래 줄에서의 매치가 **문자열 밖**에서 시작하는가 — 설정형 룰(`string_arguments`) 전용.

    `jwt.decode(t, options={"verify_signature": False})` 는 코드(`jwt.decode`)에서 시작해 문자열 키를 지난다 → 참.
    `scan_code("jwt.decode(t, verify=False)")` 는 매치 전체가 문자열 안이다 → 거짓(감쇄 유지).
    문자열 내용은 지운 줄에서 공백이므로, 매치의 첫 비공백 글자가 지운 줄에서도 그대로면 코드다.
    여러 줄에 걸친 패턴(`allow_origins=["*"], … allow_credentials=True`)은 파일 전체에서 찾아 이 줄에서 시작하는 매치만 본다.
    """
    if not (0 < line_no <= len(original_lines)):
        return False
    original = original_lines[line_no - 1]

    def in_code(column: int, end_column: int) -> bool:
        while column < end_column and column < len(original) and original[column].isspace():
            column += 1
        return column < len(blanked_line) and column < len(original) and column < end_column and blanked_line[column] == original[column]

    for pattern in patterns:
        for m in pattern.finditer(original):
            if in_code(m.start(), m.end()):
                return True
    if multi_patterns and code:
        line_start = sum(len(text) for text in code.splitlines(keepends=True)[: line_no - 1])
        line_end = line_start + len(original)
        for pattern in multi_patterns:
            for m in pattern.finditer(code):
                if m.start() > line_end:
                    break
                if line_start <= m.start() <= line_end and in_code(m.start() - line_start, min(m.end(), line_end) - line_start):
                    return True
    return False


def attenuate_string_literal_findings(
    findings: list[Finding], code: str, filename: str,
) -> list[Finding]:
    """Python 문자열 리터럴 **안에서만** 매치된 코드 모양 발견을 low·warn 으로.

    실측(2026-08-29, 자기검사): tests/*.py 의 코드 실행·명령 주입 발견 159건이
    **전부** `scan_code("eval(x)")` 같은 문자열 안이었다(tokenize 로 159/159).
    실행되는 코드가 아니다. 그러나 **지우지 않는다** — 코드 생성기가 취약 코드를
    문자열로 써내거나 `f.write("eval(user_input)")` 하는 사례가 있다.

    노출 위험(비밀값·개인정보·내부망)은 문자열 안에 있는 것이 정상 형태이므로
    적용하지 않는다. AST 엔진 발견은 문자열을 보고하지 않으므로 regex 만 본다.
    판정 방법: 그 줄에서 문자열 내용을 지운 뒤 룰 패턴이 **하나도** 안 맞으면
    매치가 문자열 안에 있었던 것이다 — 컬럼 정보 없이도 확정된다.
    """
    if not filename.lower().endswith((".py", ".pyw")):
        return findings
    if not any(
        f.engine == "regex" and not is_value_based(f) and f.severity != Severity.low
        for f in findings
    ):
        return findings
    blanked = _python_lines_with_strings_blanked(code)
    if blanked is None:
        return findings
    original_lines = code.split("\n")
    adjusted: list[Finding] = []
    for finding in findings:
        line_no = finding.location.line or 0
        if (
            finding.engine != "regex"
            or is_value_based(finding)
            or finding.severity == Severity.low
            or line_no not in blanked
        ):
            adjusted.append(finding)
            continue
        rule = lookup_rule(finding.rule_id)
        patterns = (rule or {}).get("patterns") or []
        if not patterns or any(p.search(blanked[line_no]) for p in patterns):
            adjusted.append(finding)      # 문자열 밖에도 매치가 있다 — 진짜 코드
            continue
        if (rule or {}).get("string_arguments") and _match_starts_in_code(
                patterns, original_lines, blanked[line_no], line_no, code, (rule or {}).get("multi_patterns")):
            adjusted.append(finding)      # 설정형 룰 — 코드에서 시작해 문자열 인자를 포함한 매치
            continue
        adjusted.append(attenuate(finding, step="string_literal", reason=_STRING_LITERAL_REASON, severity=Severity.low))
    return adjusted


_RULE_DOC_REASON = "룰 정의 문서 — 탐지 예시 코드이지 프로젝트 코드가 아님"

_RULE_DOC_FRONTMATTER_START_RE = re.compile(r"^---\s*\n")


def _looks_like_rule_definition(text: str, suffix: str) -> bool:
    """이 파일이 **탐지 룰 정의·벤치마크 매니페스트**인가(경로와 무관하게).

    실측(2026-08-29, 자기검사): 파일명에 secret/password 가 든 룰 문서 6개가
    '비밀 파일 특례'로 스캔돼 룰의 **예시 코드**가 치명 35건으로 올라왔다.
    `rules/` 경로를 제외하면 진짜 프로젝트의 `rules/` 업무 코드가 사각지대가
    되므로 **구조 마커**로 판단한다 — 룰 문서·semgrep 룰·벤치마크 매니페스트에만
    있는 형태다. 판정되면 제외가 아니라 **감쇄**한다(룰 예시에 진짜 키를 붙여
    넣는 사고는 실제로 가능하다).
    """
    head = text[:4000]
    if suffix == ".md":
        # 닫는 `---` 를 요구하지 않는다 — 룰 문서의 frontmatter 는 패턴·주석·예시가
        # 길어 4,000자를 넘기 일쑤다(실측: GOV-SECRET-APIKEY-001.md). 시작 표식과
        # 세 마커가 앞부분에 함께 있으면 충분히 특정된다.
        if not _RULE_DOC_FRONTMATTER_START_RE.match(head):
            return False
        return bool(
            re.search(r"^id:\s*\S", head, re.M)
            and re.search(r"^severity:\s*\S", head, re.M)
            and re.search(r"^(?:detection:|\s+patterns:)", head, re.M)
        )
    if suffix in {".yaml", ".yml"}:
        semgrep = (
            re.search(r"^rules:\s*$", head, re.M)
            and re.search(r"^\s+(?:-\s+)?id:\s*\S", head, re.M)
            and re.search(r"^\s+(?:pattern|patterns|pattern-either|pattern-regex):", head, re.M)
        )
        bench = (
            re.search(r"^cases:\s*$", head, re.M)
            and "sink:" in text
            and "expected_rule_ids" in text
        )
        return bool(semgrep or bench)
    if suffix == ".json":
        return '"expected_rule_ids"' in text or ('"cases"' in head and '"sink"' in text)
    return False


def attenuate_rule_definition_findings(findings: list[Finding]) -> list[Finding]:
    """룰 정의 문서의 발견을 low·warn 으로 — 비밀 자재 검사(`secret-file`)는 제외."""
    adjusted: list[Finding] = []
    for finding in findings:
        if finding.engine == "secret-file" or finding.severity == Severity.low:
            adjusted.append(finding)
            continue
        adjusted.append(attenuate(finding, step="rule_definition", reason=_RULE_DOC_REASON, severity=Severity.low))
    return adjusted


def reload_rules() -> int:
    """Reload the regex rule cache from disk. AST adapter follows along."""
    return _reload_runtime_rules()


def _provenance() -> dict:
    """분석 출처 각인 — 모든 ScanReport 에 엔진 버전·생성 시각(UTC)을 박는다.

    레지스트리·감사로그가 "어떤 엔진이 언제 판단했나"를 재현 가능하게 만드는
    최소 단위다. import 실패가 스캔을 막지 않도록 방어적으로 감싼다.
    """
    try:
        from gvskb import __version__
        ver: str | None = __version__
    except Exception:  # pragma: no cover - defensive
        ver = None
    from datetime import datetime, timezone
    from uuid import uuid4
    from .contract import CONTRACT_VERSION
    out = {
        "inspection_id": uuid4().hex,
        "engine_version": ver,
        "contract_version": CONTRACT_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    out.update(_ruleset_identity())
    return out


# 룰셋 신원은 **프로세스당 한 번**만 계산한다. 324개 룰 지문은 ~10ms 인데,
# scan_path 는 파일마다 scan_code 를 부르므로 파일 수만큼 곱해지면 눈에 띈다.
_RULESET_IDENTITY_CACHE: dict | None = None


def _ruleset_identity() -> dict:
    """(룰셋 버전, 지문, 드리프트 설명) — 실패해도 스캔을 막지 않는다."""
    global _RULESET_IDENTITY_CACHE
    if _RULESET_IDENTITY_CACHE is not None:
        return _RULESET_IDENTITY_CACHE
    identity: dict = {"ruleset_version": None, "ruleset_digest": None,
                      "ruleset_drift": None, "ruleset_note": None}
    try:
        from . import ruleset as _ruleset
        from .loader import load_all_rules
        from .scanners.regex_scanner import _resolve_rules_dir
        rules_dir = _resolve_rules_dir()
        verdict = _ruleset.verify_lock(load_all_rules(rules_dir), rules_dir)
        identity["ruleset_digest"] = verdict["actual"]
        identity["ruleset_version"] = verdict["version"]
        if verdict["status"] != "ok":
            identity["ruleset_drift"] = verdict["message"]
        # 실험 모드 — 초안(proposed) 룰까지 집행 중. 초안은 룰셋 지문 밖이므로
        # (지문은 승인 룰만 덮는다) 이 사실을 보고서가 스스로 밝혀야 한다.
        # 조용히 두면 "버전 X로 재현된다"는 거짓 약속이 된다.
        if os.environ.get("GVSKB_ALLOW_PROPOSED", "").lower() in {"1", "true", "yes"}:
            identity["ruleset_note"] = (
                "실험 모드(GVSKB_ALLOW_PROPOSED)로 초안(proposed) 룰이 집행 중입니다 — "
                "초안은 룰셋 버전에 고정되지 않으므로 이 판정은 승인 룰만으로 재현되지 않습니다."
            )
    except Exception:  # pragma: no cover - 방어: 신원 계산 실패가 검사를 막지 않는다
        pass
    _RULESET_IDENTITY_CACHE = identity
    return identity


def reset_ruleset_identity_cache() -> None:
    """룰 디렉터리를 바꾼 뒤(테스트·`GVSKB_RULES_DIR` 변경) 다시 계산하게 한다."""
    global _RULESET_IDENTITY_CACHE
    _RULESET_IDENTITY_CACHE = None


def _current_scan_mode() -> str | None:
    """Honest mode marker for the report — set only in offline (air-gapped) mode.

    Online is the implicit default (``None``), so normal reports are unchanged.
    In offline mode dependency/intel checks run against a local cache only, so
    the report must say so — an unchecked package is 'not judged', not 'safe'.
    """
    return "offline" if os.environ.get("GVSKB_MODE", "").lower() == "offline" else None


def _intel_freshness() -> dict | None:
    """오프라인 모드에서 리포트에 실릴 인텔 캐시 기준일(source_id → 날짜).

    보안팀이 "몇 월 며칠 캐시 기준의 판정인지"를 리포트만 보고 알 수 있어야
    반입 주기를 판단할 수 있다. 온라인 모드는 실시간 조회이므로 None.
    로드 실패는 스캔을 막지 않는다 — 기준일 표기만 생략된다.
    """
    if _current_scan_mode() != "offline":
        return None
    try:
        from .intel.cache import IntelCache
        cache = IntelCache()
        fresh: dict[str, str] = {}
        for sid in cache.list_sources():
            entry = cache.load(sid)  # sha256 재검증 포함 — 변조 캐시는 표기하지 않음
            if entry is not None and entry.fetched_at:
                fresh[sid] = entry.fetched_at[:10]  # 날짜만 — 리포트 가독성
        return fresh or None
    except Exception:  # noqa: BLE001 — 표기 실패가 검사를 막으면 안 된다
        return None


def _highest(findings: Iterable[Finding]) -> Severity | None:
    highest: Severity | None = None
    for finding in findings:
        if highest is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[highest]:
            highest = finding.severity
    return highest


_SAMPLE_PATH_SEGMENTS = {
    "fixtures", "fixture", "examples", "example", "samples", "sample", "demo", "demos",
    "corpus", "eval_corpus", "e2e", "__fixtures__", "testdata", "mocks", "__mocks__",
}


# 업로드 데이터 — 사용자가 제출한 파일이 저장되는 자리. 실측(999건 사례)에서
# `public/uploads/**/*.XML` 의 카드번호 2건이 "소스 취약점"으로 올라왔다. 코드가
# 아니라 **데이터 위생** 문제이고, 그 자리의 코드 모양 발견은 실행 코드가 아니다.
# `media` 는 넣지 않는다 — 옛 Django 프로젝트는 `media/js/` 에 실행 코드를 둔다.
_UPLOAD_DATA_SEGMENTS = {
    "uploads", "upload", "_uploads", "uploaded", "attachments", "attachment",
    "userfiles", "user-files", "user_files", "user_uploads",
}
# 빌드·시드 도구 — 최상위 디렉터리 이름 또는 파일 이름으로 본다. 표시만 하고
# **제외하지 않는다**: 빌드 스크립트의 `vm.runInContext` 는 공급망 위험이다(실측 `_seed/*/build.js`).
_BUILD_TOOL_TOP_SEGMENTS = {
    "_seed", "seed", "seeds", "scripts", "script", "tools", "devtools", "dev-tools",
    "build-scripts", "ci", ".github", ".gitlab", ".circleci",
}
_BUILD_TOOL_FILE_RE = re.compile(
    r"^(?:build[\w.-]*|gulpfile|gruntfile|webpack(?:\.[\w-]+)?\.config|vite\.config|rollup\.config"
    r"|esbuild(?:\.[\w-]+)?|postcss\.config|tailwind\.config|babel\.config|jest\.config"
    r"|vitest\.config|tsup\.config)\.[cm]?[jt]sx?$|^setup\.py$",
    re.IGNORECASE,
)

PATH_CLASSES: tuple[str, ...] = ("runtime", "test", "sample", "upload-data", "build-tool")


def path_class(filename: str) -> str:
    """runtime · test · sample · upload-data · build-tool — 경로의 성격.

    집계·표시용이다. 판정에 쓰는 것은 ``upload-data`` 의 코드 모양 발견 감쇄 하나뿐
    (``attenuate_upload_data_findings``)이고, ``build-tool`` 은 표시만 한다.
    """
    if not filename or filename == "<memory>":
        return "runtime"
    parts = [p.lower() for p in filename.replace("\\", "/").split("/") if p]
    dirs = parts[:-1]
    if any(p in _UPLOAD_DATA_SEGMENTS for p in dirs):
        return "upload-data"
    if any(p in _SAMPLE_PATH_SEGMENTS for p in dirs):
        return "sample"
    if is_test_path(filename):
        return "test"
    if (dirs and dirs[0] in _BUILD_TOOL_TOP_SEGMENTS) or _BUILD_TOOL_FILE_RE.match(parts[-1]):
        return "build-tool"
    return "runtime"


_UPLOAD_DATA_REASON = (
    "업로드 데이터 경로 — 실행되는 소스가 아니라 사용자 제출 파일. 코드 모양 발견은 "
    "참고용이며, 업로드 파일을 실행·제공하는 경로는 별도로 검토하세요"
)


def attenuate_upload_data_findings(findings: list[Finding], filename: str) -> list[Finding]:
    """업로드 데이터 경로의 **코드 모양** 발견을 low·warn 으로 낮춘다.

    값 기반 발견(비밀·개인정보)은 그대로 둔다 — 업로드 폴더에 든 카드번호는 저장소에
    커밋된 개인정보이고, 그 자리가 `public/` 아래면 웹으로 노출된다. 그것은 데이터
    위생 문제로 보고서가 따로 묶는다(``by_path_class``).
    """
    if path_class(filename) != "upload-data":
        return findings
    adjusted: list[Finding] = []
    for finding in findings:
        if is_value_based(finding) or finding.severity == Severity.low:
            adjusted.append(finding)
            continue
        adjusted.append(attenuate(finding, step="upload_data", reason=_UPLOAD_DATA_REASON, severity=Severity.low))
    return adjusted


# ── 예외 삼킴 룰의 프런트엔드/백엔드 구분 ──────────────────────────────────
# 실측(999건 사례): KISA-JS-ERR-03 119건 중 111건이 HTML 화면 코드의 `catch(e){}` 였다.
# 룰의 근거(가이드 §제4절 3)는 **키 조회·인증 실패가 삼켜져 기본값으로 진행**되는
# 서버 측 사고다. 화면 폴백(`try { render() } catch(e){}`)과 같은 등급으로 두면
# 진짜 위험이 섞여 보이지 않는다. 낮추되 지우지 않고, 민감 문맥이면 낮추지 않는다.
_SWALLOWED_EXCEPTION_RULE_IDS = frozenset({"KISA-JS-ERR-02", "KISA-JS-ERR-03"})
_FRONTEND_SIGNAL_RE = re.compile(
    r"\b(?:document|window|localStorage|sessionStorage|navigator)\s*\.|\baddEventListener\s*\(|\bquerySelector",
)
_BACKEND_SIGNAL_RE = re.compile(
    r"\brequire\s*\(|\bmodule\.exports\b|\bprocess\.env\b|\bexpress\s*\(|\bapp\.(?:get|post|put|delete|use|listen)\s*\("
    r"|\bres\.(?:status|json|send|cookie)\s*\(|\bfrom\s+['\"](?:fs|http|https|crypto|path|express|koa|fastify|pg|mysql2?"
    r"|mongoose|sequelize|jsonwebtoken|bcrypt\w*|child_process)['\"]",
)
_SENSITIVE_CTX_RE = re.compile(
    r"(?i)token|auth|login|passw|secret|crypt|\bsign|verify|permission|\brole|sql|query\s*\(|\bdb\.|session"
    r"|cookie|payment|결제|인증|권한|암호|세션|키\s*조회|private",
)
_FRONTEND_EXC_REASON = (
    "프런트엔드 화면 코드의 예외 삼킴 — 화면 폴백으로 보임(±6줄에 인증·암호·DB·세션 문맥 없음). "
    "서버 측 키 조회·인증 실패를 삼키는 경우가 아니면 기능 안정성 문제로 다루세요"
)
_SENSITIVE_CTX_WINDOW = 6


def is_frontend_js(code: str, filename: str) -> bool:
    """이 파일이 브라우저에서 도는 화면 코드인가(HTML 이거나, DOM 신호만 있고 Node 신호가 없음)."""
    low = filename.lower()
    if low.endswith((".html", ".htm", ".xhtml")):
        return True
    if _BACKEND_SIGNAL_RE.search(code):
        return False
    return bool(_FRONTEND_SIGNAL_RE.search(code))


def attenuate_frontend_exception_findings(
    findings: list[Finding], code: str, filename: str,
) -> list[Finding]:
    if not any(f.rule_id in _SWALLOWED_EXCEPTION_RULE_IDS for f in findings):
        return findings
    if not is_frontend_js(code, filename):
        return findings
    lines = split_lines(code)
    adjusted: list[Finding] = []
    for f in findings:
        if f.rule_id not in _SWALLOWED_EXCEPTION_RULE_IDS or f.severity == Severity.low:
            adjusted.append(f)
            continue
        idx = f.location.line - 1
        window = "\n".join(lines[max(0, idx - _SENSITIVE_CTX_WINDOW): idx + _SENSITIVE_CTX_WINDOW + 1])
        if _SENSITIVE_CTX_RE.search(window):
            adjusted.append(f)          # 민감 문맥 — 등급 유지
            continue
        adjusted.append(attenuate(f, step="frontend_exception", reason=_FRONTEND_EXC_REASON, severity=Severity.low))
    return adjusted


# ── 카드번호 룰의 필드 문맥 ────────────────────────────────────────────────
# Luhn 을 통과한 16자리는 카드번호일 가능성이 높지만, 실측(999건 사례)의 2건은
# `<자재코드>4014-…</자재코드>` — 자재·품목 코드였다. 결제 문맥이면 그대로 두고,
# 코드·품목 문맥이면 낮춘다(지우지 않는다 — Luhn 통과는 여전히 근거다).
_CARD_RULE_ID = "GOV-PII-CARD-001"
_CARD_PAYMENT_CTX_RE = re.compile(
    r"(?i)card|카드|\bpan\b|payment|결제|cvv|cvc|expir|유효기간|billing|checkout|cardholder|신용|체크카드",
)
_CARD_NONPAYMENT_CTX_RE = re.compile(
    r"(?i)자재|자원|품목|물품|상품|부품|규격|코드|\bcode\b|\bsku\b|\bitem\w*\b|\bpart\w*\b|serial|일련|barcode|모델|model",
)
_CARD_CTX_REASON = (
    "카드번호 형식(Luhn 통과)이지만 필드 문맥이 자재·품목·코드 값으로 보임 — "
    "결제 정보가 아닌지 확인하세요. 결제 문맥이면 즉시 제거·재발급 대상입니다"
)


def attenuate_card_context_findings(findings: list[Finding], code: str) -> list[Finding]:
    if not any(f.rule_id == _CARD_RULE_ID for f in findings):
        return findings
    lines = split_lines(code)
    adjusted: list[Finding] = []
    for f in findings:
        if f.rule_id != _CARD_RULE_ID or f.decision != Decision.block:
            adjusted.append(f)
            continue
        idx = f.location.line - 1
        window = "\n".join(lines[max(0, idx - 1): idx + 2]) if 0 <= idx < len(lines) else ""
        if _CARD_PAYMENT_CTX_RE.search(window) or not _CARD_NONPAYMENT_CTX_RE.search(window):
            adjusted.append(f)
            continue
        adjusted.append(attenuate(f, step="card_context", reason=_CARD_CTX_REASON,
                                  severity=Severity.medium, decision=Decision.warn))
    return adjusted


# ── js-taint 출처 판정으로 XSS 차단을 단계화 ───────────────────────────────
_HTML_XSS_RULE_IDS = frozenset({"KISA-JS-INPUT-04", "GOV-HTML-DOM-XSS-001"})


def _attenuate_xss_by_taint(
    findings: list[Finding], code: str, script_view: str | None,
    filename: str, language: str | None, failures: dict[str, str],
) -> list[Finding]:
    """regex 의 HTML sink 차단을 js-taint 의 출처 판정(const/sanitized/tainted/unknown)에 맞춘다.

    엔진이 실패했거나 sink 모양을 모르면 차단이 그대로 남는다(fail-closed).
    """
    if not any(f.rule_id in _HTML_XSS_RULE_IDS and f.decision == Decision.block for f in findings):
        return findings
    if "js-taint" in failures:
        return findings
    from .scanners.html_sink_context import attenuate_by_taint_verdict
    from .scanners.js_taint import _is_js, classify_html_sinks
    target = code if _is_js(filename, language) else script_view
    if target is None:
        return findings
    try:
        verdicts = classify_html_sinks(target)
    except Exception as exc:  # noqa: BLE001 — 분류 실패는 엔진 실패로 기록하고 차단을 유지
        failures.setdefault("js-taint", f"{type(exc).__name__}: {exc}")
        return findings
    return attenuate_by_taint_verdict(findings, verdicts)


# ── eval 계열에 저장소 자신의 파일을 넣는 모양 ────────────────────────────────
# 실측(2026-12-04 Electron 파일 관리자): `vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'main.cjs')), sandbox)`
# 가 테스트 10곳에서 '코드 삽입' 차단(critical)이었다. 실행되는 문자열이 **이 저장소의 소스 파일**이면 공격자 값이
# 들어올 자리가 없다 — 테스트가 모듈을 격리 실행하는 흔한 모양이다. 테스트 경로면 발견을 빼고 관찰 메모를 남기며,
# 그 밖(운영 코드가 자기 파일을 eval)은 low·warn 으로 낮춘다(여전히 좋은 모양은 아니다). 식에 외부 출처가 섞이면
# (`readFileSync(path.join(__dirname, req.query.f))`) 그대로 차단 — 모르면 침묵.
_EVAL_RULE_IDS = frozenset({"KISA-JS-INPUT-02", "KISA-JS-API-02"})
_EVAL_CALL_RE = re.compile(
    r"(?<![\w$.])(?:eval|new\s+Function|(?:vm\s*\.\s*)?runIn(?:New|This)?Context)\s*\(")
_SELF_SOURCE_RE = re.compile(
    r"\breadFile(?:Sync)?\s*\(\s*(?:(?:path|p|nodePath)\s*\.\s*)?(?:join|resolve)\s*\(\s*__dirname\b"
    r"|\breadFile(?:Sync)?\s*\(\s*(?:__dirname\s*\+|`\$\{__dirname\})")
_EVAL_SELF_SOURCE_REASON = (
    "eval 계열에 들어가는 문자열이 저장소 자신의 소스 파일(__dirname 기준 readFile)이라 공격자 값이 들어올 자리가 없음 — "
    "다만 자기 파일을 문자열로 읽어 실행하는 모양 자체는 권장되지 않습니다(require/import 로 바꾸세요)"
)


def _eval_first_arg(line: str) -> str | None:
    """줄의 eval 계열 호출 **첫 인자** 텍스트(줄 끝까지 열려 있어도 그 안쪽). 호출이 없으면 None."""
    m = _EVAL_CALL_RE.search(line)
    if not m:
        return None
    depth = 0
    in_str: str | None = None
    start = m.end()
    i = start
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ("'", '"', "`"):
            in_str = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return line[start:i]
            depth -= 1
        elif ch == "," and depth == 0:
            return line[start:i]
        i += 1
    return line[start:]


def _eval_arg_is_self_source(arg: str, code: str) -> bool:
    from .scanners.js_taint import _SOURCE_RE
    arg = arg.strip()
    if not arg or _SOURCE_RE.search(arg):
        return False
    if _SELF_SOURCE_RE.search(arg):
        return True
    # 변수 한 홉 — `const source = fs.readFileSync(path.join(__dirname, 'x.cjs'), 'utf8'); vm.runInNewContext(source, …)`
    root = re.match(r"^([A-Za-z_$][\w$]*)(?:\s*\.\s*(?:slice|trim|replace|replaceAll|concat|toString)\s*\([^()]*\)|\s*\+\s*(?:'[^']*'|\"[^\"]*\"|`[^`$]*`))*\s*$", arg)
    if not root:
        return False
    decl = re.search(r"(?<![\w$.])(?:const|let|var)\s+" + re.escape(root.group(1)) + r"\s*=\s*(?:await\s+)?([^\n;]*)", code)
    if not decl:
        return False
    rhs = decl.group(1)
    return bool(_SELF_SOURCE_RE.search(rhs)) and not _SOURCE_RE.search(rhs)


def _attenuate_eval_self_source(findings: list[Finding], code: str, filename: str) -> list[Finding]:
    """eval 계열 발견 중 인자가 저장소 자신의 파일인 것 — 테스트 경로면 제거 + 관찰 메모, 그 밖은 low·warn."""
    if not any(f.rule_id in _EVAL_RULE_IDS for f in findings):
        return findings
    from .scanners.html_sink_context import note_eval_self_source_omission
    lines = split_lines(code)
    test_path = is_test_path(filename)
    out: list[Finding] = []
    noted: set[int] = set()        # 같은 줄에 INPUT-02·API-02 가 함께 걸려도 관찰 메모는 줄마다 한 번
    for f in findings:
        if f.rule_id not in _EVAL_RULE_IDS:
            out.append(f)
            continue
        idx = f.location.line - 1
        line = lines[idx] if 0 <= idx < len(lines) else ""
        arg = _eval_first_arg(line)
        if arg is None or not _eval_arg_is_self_source(arg, code):
            out.append(f)
            continue
        if test_path:
            if f.location.line not in noted:
                noted.add(f.location.line)
                note_eval_self_source_omission(filename, f.location.line, _EVAL_SELF_SOURCE_REASON)
            continue
        out.append(attenuate(f, step="eval_self_source", reason=_EVAL_SELF_SOURCE_REASON,
                             severity=Severity.low, decision=Decision.warn))
    return out


# ── 근거 수준 × 판정 ─────────────────────────────────────────────────────────
# 발견마다 근거 수준(confirmed · likely · pattern-only)을 적으면서도 **판정은 룰의
# 기본값(block)을 그대로 썼다.** 실측(2026-10-13, 실측 사례 비교): 차단 71건 중
# 정규식 한 줄로만 잡힌 15건(경로 조작 `tag=month.replace(…)`, XPath 의 서버 XML id,
# 함수명에 `Llm` 이 든 줄의 innerHTML, `disable_warnings`)이 전부 오탐이었고, 매개변수만
# 동적인 '유력' SQL 3건도 오탐이었다. 입력의 출처를 확인하지 못한 발견은 "확인 필요"로
# 남기되 배포를 막지 않는다 — 보고서에는 그대로 실리므로 재현율은 잃지 않는다.
#
# 예외: **구문 자체가 약점**인 룰. 값이 어디서 왔는지와 무관하게 그 코드 모양이 곧
# 위험이다(비밀값·개인정보 노출, 인증서 검증 해제, eval/exec, 디버그 모드, XXE 설정,
# 자동 이스케이프 해제, 한 줄에 출처(location)와 sink 가 함께 있는 DOM XSS).
_CONSTRUCT_EVIDENCE_RULE_IDS = CONSTRUCT_EVIDENCE_RULE_IDS   # 한 벌 — policy.py
_EVIDENCE_LABEL = {"likely": "유력(구조 추정)", "pattern-only": "패턴 일치만"}


def apply_evidence_policy(findings: list[Finding]) -> list[Finding]:
    """차단은 **입력의 출처를 실제로 추적한 발견(confirmed)** 에만 남긴다.

    유력·패턴 일치만인 차단은 경고(검토)로 내린다. 값 기반 룰(비밀·개인정보)과
    구문 자체가 약점인 룰은 예외다. 심각도는 바꾸지 않는다 — 위험 유형의 등급은
    그대로이고, 바뀌는 것은 '지금 막는가'뿐이다.
    """
    out: list[Finding] = []
    for f in findings:
        if (
            f.decision != Decision.block
            or f.confidence == "confirmed"
            or f.category in _VALUE_BASED_CATEGORIES
            or f.rule_id in _CONSTRUCT_EVIDENCE_RULE_IDS
        ):
            out.append(f)
            continue
        label = _EVIDENCE_LABEL.get(f.confidence, f.confidence)
        reason = (
            f"근거가 '{label}' — 입력의 출처를 확인하지 못한 발견은 차단하지 않습니다. 외부 입력·서버 "
            "응답이 이 자리에 닿는지 확인하고, 닿으면 조치하고 닿지 않으면 수용 예외로 기록하세요"
        )
        # 프로파일이 올린 차단도 같은 규칙을 받는다 — 정책 파일의 block 은 "근거가 확인되면 차단"이다.
        if any(a.get("step") == "profile" and a.get("to_decision") == "block" for a in f.adjustments):
            reason += " (프로파일 재정의의 차단도 근거가 확인될 때만 적용됩니다)"
        out.append(attenuate(f, step="evidence_policy", reason=reason, decision=Decision.warn))
    return out


def _path_level_policies(findings: list[Finding], filename: str, profile_spec) -> list[Finding]:
    """엔진 밖에서 만든 발견(비밀 파일 특례 등)도 **같은 판정 계층**을 탄다 — 프로파일 재정의·
    테스트 경로·업로드 데이터·근거 정책. 예전에는 프로파일·감쇄 전부 미적용이었다(§4-5)."""
    findings = apply_profile(findings, profile_spec)
    findings = attenuate_test_path_findings(findings, filename)
    findings = attenuate_upload_data_findings(findings, filename)
    return apply_evidence_policy(findings)


def _posture_notes(posture, skipped) -> list[dict]:
    """검사되지 않은 매니페스트(requirements.txt 등)의 위치도 프로젝트 루트 판정에 쓴다."""
    try:
        posture.register_paths([getattr(s, "path", "") for s in skipped])
        return posture.notes()
    except Exception:  # noqa: BLE001 — 관찰 실패가 검사를 막으면 안 된다
        return []


def _summary(findings: list[Finding]) -> ScanSummary:
    by_severity = {s.value: 0 for s in Severity}
    by_decision = {d.value: 0 for d in Decision}
    by_path_class: dict[str, dict[str, int]] = {
        k: {"total": 0, "block": 0} for k in PATH_CLASSES
    }
    by_confidence: dict[str, int] = {"confirmed": 0, "likely": 0, "pattern-only": 0}
    block_by_confidence: dict[str, int] = {"confirmed": 0, "likely": 0, "pattern-only": 0}
    for finding in findings:
        by_severity[finding.severity.value] += 1
        by_decision[finding.decision.value] += 1
        cls = by_path_class[path_class(finding.location.file)]
        cls["total"] += 1
        by_confidence[finding.confidence] = by_confidence.get(finding.confidence, 0) + 1
        if finding.decision == Decision.block and not finding.suppressed:
            cls["block"] += 1
            block_by_confidence[finding.confidence] = block_by_confidence.get(finding.confidence, 0) + 1
    blocked = any(f.decision == Decision.block for f in findings)
    return ScanSummary(
        finding_count=len(findings),
        by_severity=by_severity,
        by_decision=by_decision,
        highest_severity=_highest(findings),
        blocked=blocked,
        has_block_level_findings=blocked,
        location_count=len({(f.location.file, f.location.line) for f in findings}),
        block_location_count=len({
            (f.location.file, f.location.line)
            for f in findings if f.decision == Decision.block and not f.suppressed
        }),
        by_path_class=by_path_class,
        by_confidence=by_confidence,
        block_by_confidence=block_by_confidence,
        adjustments=adjustment_counts(findings),
    )


# AST 엔진이 파일을 성공적으로 파싱했다면, 같은 주제를 다루는 **줄 단위 regex
# 결과는 버린다**. regex 는 삽입 값의 출처(사용자 입력 vs 개발자 상수)를 알 수
# 없어 상수 기반 SQL 조립을 치명 위험으로 잘못 올렸고(실측 오탐), AST 는 그
# 구분을 한다. 파싱 실패 시에만 regex 가 예비 수단으로 남는다.
_AST_OWNED_RULE_IDS = frozenset({
    "GOV-SQL-INJECTION-001",
    "GOV-SQL-DDL-DYNAMIC-001",
    "GOV-LLM-PROMPT-INJECTION-001",
})


def _drop_regex_when_ast_owns(findings: list[Finding], ast_parsed: bool) -> list[Finding]:
    if not ast_parsed:
        return findings
    return [
        f for f in findings
        if not (f.engine == "regex" and f.rule_id in _AST_OWNED_RULE_IDS)
    ]


#: 변수·함수를 거친 흐름을 본 엔진 — 엔진 순위(ENGINE_PRECISION)에는 넣지 않는다(같은 줄 기존 발견의 근거·결정을
#: 낮추지 않게). 다만 같은 줄의 기존 발견이 **패턴 일치뿐이고 끝내 차단으로 남지 않을 것**이면 흐름을 본 발견(유력)이 남는다.
_FLOW_ENGINES = frozenset({"js-flow", "python-flow"})


def _flow_supersedes(flow: Finding, other: Finding) -> bool:
    """흐름 엔진의 발견이 같은 (룰, 파일, 줄)의 다른 발견을 대신해도 되는가.

    대신하면 근거는 '패턴 일치'에서 '유력'으로 오르고, 결정은 그대로다 — 패턴 일치 차단은 근거 정책이 어차피 검토로 내린다.
    기존 발견이 확인됨·유력이거나, 근거와 무관하게 차단으로 남는 룰(값 기반·구문 자체가 약점)이면 기존 발견이 남는다.
    """
    if flow.engine not in _FLOW_ENGINES or other.engine in _FLOW_ENGINES:
        return False
    if flow.confidence != "likely" or other.confidence != "pattern-only":
        return False
    return not _stays_blocked(other)


def _stays_blocked(f: Finding) -> bool:
    """근거와 무관하게 차단으로 남는 발견 — 값 기반이거나 구문 자체가 약점인 룰."""
    return f.decision == Decision.block and (
        f.category in _VALUE_BASED_CATEGORIES or f.rule_id in _CONSTRUCT_EVIDENCE_RULE_IDS)


def _with_path(kept: Finding, flow: Finding) -> Finding:
    """차단으로 남는 발견에 확인된 전달 경로만 옮겨 적는다. 결정과 심각도는 그대로다."""
    return kept.model_copy(update={"confidence": "confirmed", "evidence": flow.evidence})


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep the most precise engine's finding for each (rule_id, file, line)."""
    best: dict[tuple[str, str, int], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.location.file, f.location.line)
        prev = best.get(key)
        if prev is None:
            best[key] = f
        elif f.engine == "js-flow" and f.confidence == "confirmed" and prev.confidence != "confirmed":
            best[key] = _with_path(prev, f) if _stays_blocked(prev) else f
        elif prev.engine == "js-flow" and prev.confidence == "confirmed":
            if _stays_blocked(f) and not _stays_blocked(prev):
                best[key] = _with_path(f, prev)
        elif (f.engine == "ts-structure" and f.confidence == "likely" and prev.confidence == "pattern-only"
              and f.rule_id == "KISA-JS-INPUT-13" and not _stays_blocked(prev)):
            best[key] = f
        elif _flow_supersedes(f, prev):
            best[key] = f
        elif _flow_supersedes(prev, f):
            continue
        elif _ENGINE_PRECISION.get(f.engine, 0) > _ENGINE_PRECISION.get(prev.engine, 0):
            best[key] = f
    return list(best.values())


_HTML_SUFFIXES = (".html", ".htm", ".xhtml")
_SCRIPT_OPEN_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script\s*>", re.IGNORECASE)
_SCRIPT_TYPE_ATTR_RE = re.compile(r"""\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_JS_SCRIPT_TYPES = {
    "", "text/javascript", "application/javascript", "application/x-javascript",
    "text/ecmascript", "application/ecmascript", "module", "text/babel", "text/jsx",
}


def _script_tag_is_js(attrs: str) -> bool:
    """`type` 이 없거나 JS 계열이면 True. JSON·템플릿(`text/template`)은 False.

    정규식 한 줄의 부정 전방탐색으로 하려다 `["']?` 가 빈 문자열로 물러나며
    `type="module"` 을 비 JS 로 오판했다(2026-08-30) — 값을 꺼내 파이썬에서 비교한다.
    """
    m = _SCRIPT_TYPE_ATTR_RE.search(attrs)
    if m is None:
        return True
    value = (m.group(1) or m.group(2) or m.group(3) or "").strip().lower()
    return value in _JS_SCRIPT_TYPES


def _html_script_view(code: str, filename: str, language: str | None) -> str | None:
    """HTML 파일에서 인라인 <script> 본문만 남기고 나머지 줄은 비운 사본.

    스크립트 블록이 없으면 None. `type="application/json"` 같은 비 JS 블록은 제외.
    `<script src=…></script>` 처럼 본문이 없는 태그는 아무 줄도 남기지 않는다.
    """
    if language and language.lower() not in {"html", "xhtml"}:
        return None
    if not language and not filename.lower().endswith(_HTML_SUFFIXES):
        return None
    if "<script" not in code.lower():
        return None
    out: list[str] = []
    state = 0          # 0=마크업 · 1=JS 블록 안 · 2=비 JS 블록 안(건너뜀)
    found = False
    for raw in code.splitlines():
        pieces: list[str] = []
        cursor = 0
        while True:
            if state == 0:
                m = _SCRIPT_OPEN_RE.search(raw, cursor)
                if m is None:
                    break
                cursor = m.end()
                state = 1 if _script_tag_is_js(m.group(1) or "") else 2
                continue
            c = _SCRIPT_CLOSE_RE.search(raw, cursor)
            if c is None:
                if state == 1:
                    pieces.append(raw[cursor:])
                break
            if state == 1:
                pieces.append(raw[cursor:c.start()])
            state = 0
            cursor = c.end()
        body = " ".join(p for p in pieces if p.strip())
        if body.strip():
            found = True
            # 앞쪽 마크업 길이만큼 공백을 두어 열(column)도 대략 보존한다.
            out.append(" " * max(0, len(raw) - len(body)) + body)
        else:
            out.append("")
    return "\n".join(out) if found else None


def scan_code(
    code: str,
    *,
    filename: str = "<memory>",
    language: str | None = None,
    scenario: str | None = None,
    profile: str = "public-default-strict",
    categories: set[str] | None = None,
    collapse_duplicates: bool = True,
) -> ScanReport:
    """``collapse_duplicates=False`` 는 룰별 정확도 평가용 — dedup_group 으로
    묶인 룰이 서로를 가려 재현율이 0으로 보이는 것을 막는다."""
    return _scan_with_profile(
        code, filename=filename, language=language, scenario=scenario, profile=profile,
        profile_spec=load_profile(profile), categories=categories, collapse_duplicates=collapse_duplicates,
    )


def _scan_with_profile(
    code: str,
    *,
    filename: str,
    profile: str,
    profile_spec: ProfileSpec,
    language: str | None = None,
    scenario: str | None = None,
    categories: set[str] | None = None,
    collapse_duplicates: bool = True,
) -> ScanReport:
    # 판정 중인 파일을 문맥으로 둔다 — 정화 함수 이름을 이 파일의 import 로 연결하기 위해.
    from .scanners.flow_skips import active, collect
    from .scanners.html_sink_context import collect_html_sink_omissions, html_sink_omission_notes, use_file
    own = not active()                     # 폴더 점검(scan_path) 안이면 그쪽 집계기에 적는다
    with use_file(filename, code), collect() as skips, collect_html_sink_omissions() as omitted:
        report = _scan_code_impl(
            code, filename=filename, language=language, scenario=scenario, profile=profile,
            categories=categories, collapse_duplicates=collapse_duplicates, profile_spec=profile_spec,
        )
    if own:
        # A folder scan states this once for the whole report, so do not read the cache for each file.
        report.intel_freshness = _intel_freshness()
        from .scanners.regex_scanner import count_inline_ignores
        ignored = count_inline_ignores(code, _language_of(filename))
        if ignored:
            report.suppression_summary = {**(report.suppression_summary or {}), "inline_ignored": ignored}
    if own and skips:
        _attach_analysis_skips(report, skips)
    if own:
        from .inspection_scope import Inventory
        inventory = Inventory()
        inventory.observe(filename, language)
        inventory.content(filename, code)
        inventory.parse_source(filename, code)
        inventory.apply(report, "snippet")
    if own and omitted:
        report.posture_notes = [*report.posture_notes, *html_sink_omission_notes(omitted)]
    return report


def _attach_analysis_skips(report: ScanReport, store: dict) -> None:
    """흐름 분석이 건너뛴 파일을 보고서 `engines.analysis_skips` 에 싣는다(선택 필드)."""
    from .scanners.flow_skips import summary
    from .schema import AnalysisSkip

    if report.coverage is not None:
        report.coverage.complete = False
    if report.engines is not None:
        report.engines.analysis_skips = [AnalysisSkip(**s) for s in summary(store)]


def _scan_code_impl(
    code: str,
    *,
    filename: str,
    language: str | None,
    scenario: str | None,
    profile: str,
    profile_spec: ProfileSpec,
    categories: set[str] | None,
    collapse_duplicates: bool,
) -> ScanReport:
    # 모든 엔진이 **같은 본문**을 본다 — CRLF 를 먼저 정규화해 줄 번호 체계를 하나로.
    code = normalize_newlines(code)
    raw: list[Finding] = []
    engine_failures: dict[str, str] = {}
    for adapter in _ADAPTERS:
        raw.extend(_run_adapter(
            adapter,
            code,
            filename=filename,
            language=language,
            scenario=scenario,
            profile=profile,
            categories=categories,
            failures=engine_failures,
        ))
    # HTML 의 인라인 <script> 는 JavaScript 다. JS 룰은 languages=[javascript, typescript]
    # 라 .html 에서는 한 줄도 돌지 않았다 — 포털 `my-scans.html` 의 innerHTML XSS 를
    # 통째로 놓쳤다(개선요청 #34 D3, 2026-08-30). 룰 36개에 html 을 더하면 마크업
    # 본문(설명문의 `eval()`)에 JS 룰이 걸리므로, 스크립트 블록만 남긴 사본을
    # javascript 로 한 번 더 검사한다. 줄 번호는 보존된다.
    script_view = _html_script_view(code, filename, language)
    if script_view is not None:
        for adapter in _ADAPTERS:
            raw.extend(_run_adapter(
                adapter,
                script_view,
                filename=filename,
                language="javascript",
                scenario=scenario,
                profile=profile,
                categories=categories,
                failures=engine_failures,
            ))
    from .scanners.ast_scanner import python_ast_parsed
    raw = _drop_regex_when_ast_owns(raw, python_ast_parsed(code, filename, language))
    from .scanners.output_review import review, translations
    try:
        raw.extend(f for f in review(code, filename) if not categories or f.category in categories)
    except (ValueError, RecursionError, TypeError, AttributeError, IndexError, RuntimeError):
        from .scanners.flow_skips import record
        record("output-review", "error", filename)
    from .scanners.source_review import review_source
    from .project_policy import partial_checks
    reviews = list(review_source(code, filename))
    reviews.extend(partial_checks(filename, code))
    raw.extend(f for f in reviews if not categories or f.category in categories)
    # A different rule may become the representative on the same line. Do not leak a key in it.
    sensitive = {f.location.line for f in raw if f.rule_id == "GOV-SECRET-WEAK-KEY-001" or
                 (f.rule_id == "KISA-JS-SEC-06" and f.engine == "ts-structure")}
    sensitive.update(f.location.line for f in reviews if f.rule_id == "GOV-SOURCE-SEC-13")
    for row in raw:
        if row.location.line in sensitive:
            row.evidence = "인증 키가 있는 줄 · 원문 생략"
    from .scanners.input_context import refine
    findings = _dedupe(refine(raw, code, filename, categories))

    # Apply scenario-bound policy: decision overrides + severity_min filter.
    findings = apply_profile(findings, profile_spec)
    # 프로파일 뒤에 감쇄한다 — 프로파일의 decision 상향이 감쇄를 되돌리지 못하게.
    findings = attenuate_test_path_findings(findings, filename)
    findings = attenuate_env_sample_findings(findings, code, filename)
    # 업로드 데이터 경로의 코드 모양 발견 — 실행 코드가 아니다(값 기반 발견은 그대로).
    findings = attenuate_upload_data_findings(findings, filename)
    findings = translations(findings, code, filename)
    # HTML sink 의 문맥(정화 헬퍼 경유 · <style> CSS)도 같은 원칙으로 낮춘다 —
    # 삭제가 아니라 감쇄다. 판단이 틀렸을 때 위험이 사라지면 안 된다.
    from .scanners.html_sink_context import attenuate_html_sink_findings
    findings = attenuate_html_sink_findings(findings, code, filename)
    # 남은 HTML sink 차단은 js-taint 의 출처 판정으로 단계화한다:
    # 상수 → 없음 · 정화 → warn(추론) · 출처 미상 → warn(정밀 검토) · 외부 출처 → 차단.
    findings = _attenuate_xss_by_taint(findings, code, script_view, filename, language, engine_failures)
    # eval 계열에 저장소 자신의 파일을 넣는 테스트 — 테스트 경로면 발견에서 빼고 관찰 메모, 그 밖은 low·warn.
    findings = _attenuate_eval_self_source(findings, code, filename)
    from .scanners.js_proofs import filter_ui
    primary = {(f.location.line, f.rule_id) for f in findings}
    alternatives = {"GOV-SOURCE-OUTBOUND": "KISA-JS-INPUT-12", "GOV-SOURCE-COMMAND": "KISA-JS-INPUT-05",
                    "GOV-SOURCE-PATH": "KISA-JS-INPUT-03"}
    alternatives.update({"GOV-SOURCE-SCALAR-QUERY":"GOV-NOSQL-INJECTION-001", "GOV-SOURCE-SEC-13":"KISA-JS-SEC-13",
                         "GOV-SOURCE-WEAK-TOKEN":"KISA-PY-SEC-08"})
    findings = [f for f in findings if (f.location.line, alternatives.get(f.rule_id)) not in primary]
    # A question about the check adds nothing where the rule already reports the redirect.
    findings = [f for f in findings if not (f.rule_id == "GOV-SOURCE-REDIRECT" and "→ 이동 전" in (f.evidence or "")
                                            and (f.location.line, "KISA-JS-INPUT-07") in primary)]
    # 화면 코드의 예외 삼킴은 서버 측 키·인증 실패 삼킴과 등급이 다르다(민감 문맥이면 유지).
    if not categories and Path(filename).suffix.lower() in _SANITIZER_INDEX_SUFFIXES:
        from .scanners.review_signals import supplement
        supplement(findings, code, filename)
    findings = filter_ui(findings, code, filename)
    if Path(filename).suffix.lower() in {".py", ".pyw", ".java"}:
        from .scanners.boundary_review import java_review, python_review
        review = java_review if filename.lower().endswith(".java") else python_review
        findings.extend(f for f in review(code, filename) if not categories or f.category in categories)
    findings = attenuate_frontend_exception_findings(findings, code, filename)
    # Luhn 통과 카드번호가 자재·품목 코드 필드에 있으면 낮춘다(결제 문맥이면 유지).
    findings = attenuate_card_context_findings(findings, code)
    # "이렇게 하지 마세요"라고 말하는 줄 — 보안 가이드·룰 설명·인수인계 문서가
    # 자기가 금지한 토큰을 문장 안에 담는다. 역시 삭제가 아니라 감쇄다.
    findings = attenuate_prohibition_prose_findings(findings, code, filename)
    # 문자열 리터럴 안에서만 매치된 코드 모양 — 실행 코드가 아니다. 역시 감쇄.
    findings = attenuate_string_literal_findings(findings, code, filename)
    # 자원을 만들어 **호출자에게 넘기는** 함수에는 with 를 요구할 수 없다.
    from .scanners.resource_owner import attenuate_returned_resource_findings
    findings = attenuate_returned_resource_findings(findings, code, filename)
    # 마지막에 적용한다 — 엔진이 올린 근거 수준(confirmed)을 모두 반영한 뒤의 판정이어야 한다.
    findings = apply_evidence_policy(findings)
    for finding in findings:
        if finding.rule_id == "KISA-JS-INPUT-04" and finding.location and "${" in code:
            from .scanners.review_signals import partial_slots
            slots = partial_slots(code, finding.location.line)
            if slots:
                finding.safe_fix = "주변 템플릿에서 정화 호출이 보이지 않는 칸: " + ", ".join(slots) + ". " + finding.safe_fix
        if finding.rule_id == "KISA-JS-INPUT-04" and finding.confidence != "confirmed":
            finding.safe_fix += (" 입력 경로 확인 필요. 이 출력값은 저장·재조회되거나 다른 사용자에게 보이나요?"
                                 " 같은 행에서 빠진 정화가 있는지, HTML 본문·속성·URL별 처리가 맞는지 확인하세요.")
        if finding.rule_id == "KISA-JS-ERR-03" and "console." in (finding.evidence or ""):
            finding.why_it_matters = "로그 기록 후 안전하게 중단·복구되는지는 추가 확인이 필요합니다."
    if collapse_duplicates:
        # Fold only a pair emitted for the same direct redirect. A Location
        # header or a second redirect on the same line is a separate action.
        pairs = {r.location.line for r in reviews
                 if (r.rule_id == "KISA-JS-INPUT-07" and r.engine == "ts-structure")
                 or (r.rule_id == "GOV-SOURCE-REDIRECT" and r.location.column)}
        if pairs:
            from .scanners.regex_scanner import merge_redirect_reviews
            from collections import Counter
            counts = Counter(r.location.line for r in reviews if r.rule_id == "GOV-SOURCE-REDIRECT")
            findings = merge_redirect_reviews(findings, {n for n in pairs if counts[n] == 1})
        if any(f.rule_id == "GOV-SOURCE-MATH-CODE" for f in findings):
            from .scanners.regex_scanner import merge_math_reviews
            findings = merge_math_reviews(findings)
        findings = dedupe_by_group(findings)
    # 발견 지문(0.10) — 줄 번호가 밀려도 같은 자리를 같은 발견으로 잇는 키. 감쇄·중복 접기가 끝난 최종 목록에 붙인다.
    from .fingerprint import attach as _attach_fingerprints
    _attach_fingerprints(findings, code)
    effective_profile, profile_fallback = _profile_resolution(profile, profile_spec)

    return ScanReport(
        target=filename,
        language=language,
        scenario=scenario,
        profile=effective_profile,
        profile_fallback=profile_fallback,
        summary=_summary(findings),
        findings=findings,
        engines=engine_status(engine_failures, languages=_scanned_languages(filename, language)),
        coverage=ScanCoverage(scanned_count=1),
        # 인메모리 조각도 "이 파일을 검사함"으로 기록 — 발견 0이 "검사 안 됨"이
        # 아니라 "위험 없음"으로 올바르게 결론나게 한다.
        scanned_files=[filename],
        external_surface=dedupe_connections(
            extract_api_connections(code, filename) + extract_static_resources(code, filename)
        ),
        scan_mode=_current_scan_mode(),
        **_provenance(),
    )


def scan_file(path: str | Path, *, language: str | None = None, scenario: str | None = None) -> ScanReport:
    """파일 하나 — ``scan_path`` 와 **같은 전처리**(바이너리·미니파이드·비밀 파일 특례·거대 줄)를 탄다.

    예전에는 본문을 읽어 ``scan_code`` 에 바로 넘겨 경로마다 판정이 달랐다(전면 점검 §4-5).
    언어를 강제로 지정한 호출만 옛 경로(본문 직접 검사)를 쓴다.
    """
    p = Path(path)
    if language is None:
        return scan_path(p, scenario=scenario)
    # utf-8-sig — BOM 제거(그대로 두면 AST 파싱이 실패한다).
    return scan_code(p.read_text(encoding="utf-8-sig"), filename=str(p), language=language, scenario=scenario)


# ---------------------------------------------------------------------------
# Directory / path scanning — unchanged from the pre-adapter version
# ---------------------------------------------------------------------------

DEFAULT_INCLUDE_EXTS: frozenset[str] = frozenset({
    ".py", ".pyw",
    # 문서 — 개인정보·비밀값만 본다(regex_scanner). 인수인계 문서에 실명·연락처·키가 그대로 들어간다.
    ".md",
    # 서버 템플릿·노트북 — 실행 코드와 비밀값이 실린다(전면 점검 2026-10-13 §3-1 미검사 목록).
    ".jsp", ".ejs", ".hbs", ".ipynb", ".xhtml", ".j2", ".jinja", ".jinja2",
    # .mts/.cts 는 TypeScript 의 ESM/CJS 명시 확장자다. 실측(lexdiff)에서 이 두
    # 확장자가 목록에 없어 2,271줄과 외부 연결 11건(국외 5건 포함)이 '검사조차
    # 되지 않았다' — 발견 0이 안전으로 읽히는 가장 위험한 종류의 미탐이었다.
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".java", ".kt", ".scala",
    ".go", ".rs",
    ".rb", ".php",
    ".cs", ".vb",
    ".swift", ".m",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".sql",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".properties",
    ".html", ".htm", ".xml",
    ".vue", ".svelte",
    ".tf", ".tfvars",
    ".dockerfile",
    # 자격증명·키 자재 — 실측에서 SSL **개인키**(*_key.pem)가 소스에 있는데
    # 확장자 목록에 없어 '검사조차 되지 않았다'. 확장자만으로도 위험 신호이며,
    # 내용(PEM 헤더)까지 보면 개인키 노출을 확정할 수 있다.
    ".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".keystore",
    ".ppk", ".asc", ".gpg", ".kdbx",
})

# 파일 **이름**만으로 비밀 취급해야 하는 것들(확장자가 .txt 여도 검사한다).
# `.txt` 전면 스캔은 로그·문서까지 끌어들여 노이즈가 크므로 이름으로 선별한다.
_SECRET_FILENAME_RE = re.compile(
    r"(?:^|[._-])(?:password|passwd|pwd|secret|secrets|credential|credentials|"
    r"apikey|api[_-]?key|token|privatekey|private[_-]?key|id_rsa|id_dsa|id_ecdsa|id_ed25519)"
    r"(?:[._-]|$)",
    re.IGNORECASE,
)


# 확장자가 없거나 엉뚱한데 **이름만으로 반드시 검사해야 하는** 파일.
# `.env`·`.env.local`·`.env.production` 은 `Path.suffix` 가 ''·'.local' 이라 확장자 목록을
# 비껴가 **한 번도 검사되지 않았다**(전면 점검 2026-10-13 §3-1) — 비밀값이 가장 흔히 있는 자리다.
_NAME_INCLUDE_RE = re.compile(
    r"^(?:\.env(?:\..+)?|\.npmrc|\.pypirc|\.netrc|_netrc|\.htpasswd|\.git-credentials|web\.config"
    r"|\.pgpass|\.my\.cnf|\.boto|\.s3cfg)$",
    re.IGNORECASE,
)


def _is_name_included(name: str) -> bool:
    """확장자와 무관하게 이름으로 검사 대상인가(.env*, .npmrc, .pypirc, web.config …)."""
    return bool(_NAME_INCLUDE_RE.match(name))


def _is_secret_filename(name: str) -> bool:
    """이름만으로 비밀 자재로 봐야 하는 파일인가(password.txt, id_rsa 등)."""
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return bool(_SECRET_FILENAME_RE.search(name) or _SECRET_FILENAME_RE.search(stem))


# 제외 디렉터리 안에서도 **끝까지 찾아내야 하는** 자재의 확장자.
# `DEFAULT_INCLUDE_EXTS` 전체가 아니라 개인키·키스토어로 좁힌다 — 넓히면
# `.venv/…/certifi/cacert.pem`(공개 CA 번들) 같은 것이 프로젝트마다 딸려 온다.
# `.crt`·`.cer`·`.der` 는 공개 인증서라 제외한다. `.pem` 은 개인키일 수도
# 인증서일 수도 있어 포함하되, 심각도는 내용(PEM 헤더)이 가른다.
_SECRET_MATERIAL_EXTS: frozenset[str] = frozenset({
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx",
})


# 비밀 파일에 담긴 "값처럼 보이는 것" — 긴 hex / base64 / 무작위 문자열.
# 32자 이상만 본다(짧은 값은 설정·식별자일 가능성이 높아 오탐이 된다).
_SECRET_VALUE_RE = re.compile(
    r"^[A-Za-z0-9+/=_\-]{32,}$"
)
_HEXLIKE_RE = re.compile(r"^[0-9a-fA-F]{32,}$")

# 경로처럼 보이는 값 — 실측(2026-08-08) `BACKOFF_FILE="/tmp/claude-token-refresh-backoff"`
# 가 '32자 이상 무작위 값'으로 잡혔다. `/` 는 base64 알파벳이기도 해서 값 문자만
# 보면 구별되지 않는다. 경로는 **머리 모양**으로 갈린다: `/`·`./`·`../`·`~/`·`C:\`.
# base64 는 보통 `+` 나 `=` 를 동반하므로, 그 둘이 있으면 경로로 보지 않는다.
_PATHLIKE_RE = re.compile(r"^(?:~|\.{1,2})?/|^[A-Za-z]:[\\/]")

# 이름이 **공개 식별자**임을 말하는 키 — 값이 무작위해 보여도 비밀이 아니다.
# 실측: OAuth `CLIENT_ID="9d1c250a-…"`(UUID). client_id 는 브라우저 URL 에
# 그대로 실려 나가는 공개값이다. `CLIENT_SECRET` 은 여기에 들지 않는다(끝의
# `(?!...SECRET)` 가 아니라, 키 전체가 이 목록과 정확히 맞아야 한다).
_PUBLIC_ID_KEY_RE = re.compile(
    r"(?:^|[._-])(?:client[._-]?id|tenant[._-]?id|app[._-]?id|application[._-]?id|"
    r"project[._-]?id|account[._-]?id|issuer|audience|"
    r"\w*(?:file|path|dir|home|url|uri|endpoint))$",
    re.IGNORECASE,
)


def _looks_like_secret_material(text: str) -> tuple[bool, int, str]:
    """비밀 파일 내용이 '자격증명 값'으로 보이는가 → (판정, 줄번호, 근거 줄).

    파일명이 비밀을 뜻하는데 **내용이 긴 무작위 값 한 덩어리**면 그 값은 대개
    세션 서명키·API 키다. 주석·안내문만 있는 파일(예: "패스워드 없는 형태의
    인증서 파일입니다")은 제외해야 하므로 실제 값 형태만 본다.

    줄번호를 함께 돌려준다 — 이전에는 호출부가 ``line_no=1`` 을 박아서, 담당자가
    보고서를 보고 1행을 열면 아무것도 없었다. 근거 줄은 보여주면서 위치는 거짓인
    상태였고, 그러면 그 발견은 확인 자체가 되지 않는다.
    """
    for line_no, raw in enumerate(text.splitlines()[:40], start=1):   # 앞부분만
        line = raw.strip().strip("\"'")
        if not line or line.startswith(("#", "//", ";", "--")):
            continue
        # key=value 형태면 값 부분만 본다. 키 이름이 공개 식별자를 뜻하면 건너뛴다.
        if "=" in line:
            key, _, rest = line.partition("=")
            value = rest.strip().strip("\"'")
            if len(value) >= 32:
                if _PUBLIC_ID_KEY_RE.search(key.strip()):
                    continue
                line = value
        if _PATHLIKE_RE.match(line) and not any(c in line for c in "+="):
            continue
        if _HEXLIKE_RE.match(line) or _SECRET_VALUE_RE.match(line):
            return True, line_no, raw
    return False, 0, ""

# 의존성 매니페스트/락파일 — regex 스캔으로는 취약 버전이 잡히지 않으므로
# SCA(check-package / scan_dependencies)로 보내야 한다. 디렉터리 스캔 중
# 만나면 스킵하되 그 사실을 안내로 남긴다. (package.json은 .json으로 이미 스캔됨)
_DEP_MANIFEST_NAMES: frozenset[str] = frozenset({
    "requirements.txt", "poetry.lock", "pipfile.lock", "uv.lock",
    "yarn.lock", "package-lock.json", "pnpm-lock.yaml",
})

#: 제외하되 **보고서에 한 줄 남기는** 디렉터리 이름 — 캐시·VCS·node_modules 는 남기지 않는다(노이즈).
_RECORDED_EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({
    "vendor", "third_party", "thirdparty", "env", "coverage", "htmlcov",
})

DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn",
    "node_modules", "bower_components",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".venv", "venv", "env", ".env",
    ".tox", ".nox",
    ".idea", ".vscode",
    "coverage", ".coverage", "htmlcov",
    # 프런트엔드 빌드 출력·툴 캐시 — 모두 *생성물*이라 원본 소스가 아니다.
    # 미니파이드 번들을 스캔하면 룰이 import/토큰 단위로 대량 오탐을 낸다.
    ".next", ".nuxt", ".cache",
    # 이 도구가 만든 점검 보고서 — 반드시 제외해야 한다. 보고서에는 발견 사항의
    # **증거 문구가 인용**돼 있어(예: PEM 헤더), 다시 스캔하면 자기가 쓴 글을
    # 새 위험으로 잡는 자기 참조가 생긴다(실측: 재검사 때마다 발견이 2건씩 증식).
    ".check-reports",
    ".puppeteer-cache", ".tmp", "tmp", ".turbo", ".parcel-cache",
    ".svelte-kit", ".astro", ".vercel", ".netlify", ".output",
    ".angular", ".docusaurus", "storybook-static",
})

# 빌드 출력 디렉터리(이름 기준). DEFAULT_EXCLUDE_DIRS 의 부분집합으로, 이쪽은
# 제외하되 리포트에 "빌드 산출물 제외"로 *한 줄 기록*한다(정직성). 반대로
# .git/node_modules/__pycache__ 등 인프라 디렉터리는 조용히 제외한다.
_BUILD_OUTPUT_DIR_NAMES: frozenset[str] = frozenset({
    ".next", ".nuxt",
    ".puppeteer-cache", ".turbo", ".parcel-cache",
    ".svelte-kit", ".astro", ".vercel", ".netlify", ".output",
    ".angular", ".docusaurus", "storybook-static",
})

# 임시·업로드 스테이징 디렉터리. **빌드 산출물이 아니다.**
# 예전에는 `tmp`·`.tmp` 를 `_BUILD_OUTPUT_DIR_NAMES` 에 넣어 "빌드 산출물(압축/번들)
# — 원본 소스 아님"으로 기록했다. 그러나 일반명 `tmp/` 는 빌드 캐시가 아니라
# **파일 업로드를 받는 앱이 남의 데이터를 쌓아 두는** 관례적 위치다.
# 실측(2026-08-10): 보안 포털의 `tmp/scan-targets/` 에 업로드된 타 기관 프로젝트
# 3벌(8,522개 파일)이 남아 있었고, 그 안에 유효한 와일드카드 TLS **개인키 6사본**과
# 세션 서명키 3사본이 있었다. 보고서는 그것을 "원본 소스 아님" 한 줄로 적었다.
# 즉 이 도구가 **가장 위험한 자재가 쌓이는 곳을 골라서** 보지 않고 있었다.
_DATA_STAGING_DIR_NAMES: frozenset[str] = frozenset({"tmp", ".tmp"})

# 압축/번들 산출물로 스킵된 파일에 붙는 사유 마커. 리포트가 이 부분 문자열로
# "빌드 산출물 N건 제외" 한 줄을 집계한다(scanner→report 결합도 최소화).
BUILD_ARTIFACT_SKIP_REASON = "빌드 산출물(압축/번들) — 원본 소스 아님"


def build_output_dir_skip_reason(file_count: int) -> str:
    """빌드 출력 **디렉터리** 제외 사유 — 몇 개를 안 봤는지 함께 적는다.

    디렉터리를 1건으로 세면 규모가 사라진다. 파일 단위로는 "검사 제외 N건"을
    사유별로 정직하게 분해하면서, 디렉터리 뒤에 숨은 수천 건은 1줄로 보이던
    비대칭을 없앤다. 부분 문자열 "빌드 산출물"은 리포트 집계가 쓰므로 유지한다.
    """
    return f"{BUILD_ARTIFACT_SKIP_REASON} · 디렉터리 — {file_count}개 파일 미검사"


def staging_dir_skip_reason(file_count: int, secret_count: int) -> str:
    """임시·업로드 디렉터리 제외 사유.

    '빌드 산출물'이라는 표현을 쓰지 않는다 — 사실이 아니고, 읽는 사람이
    "생성물이니 안 봐도 되는 것"으로 읽는다. 여기 쌓이는 것은 대개 **남이 올린
    실제 데이터**다.
    """
    tail = (
        f" · 비밀 자재 {secret_count}건은 검사했습니다"
        if secret_count
        else " · 비밀 자재로 보이는 파일은 없었습니다"
    )
    return f"임시·업로드 디렉터리 — {file_count}개 파일 미검사{tail}"


# 제외 디렉터리에서 끌어올릴 비밀 자재 파일 수 상한. 여기 걸릴 정도면 이미
# "이 폴더에 키가 쌓여 있다"는 판정에 필요한 증거는 충분하고, 그 뒤로는 같은
# 사실을 되풀이하며 리포트만 길어진다.
_MAX_SWEPT_SECRET_FILES = 200


def _sweep_excluded_dir(
    dir_path: Path, exc: frozenset[str]
) -> tuple[int, list[Path]]:
    """제외 디렉터리를 **열지 않고** 걸어 (전체 파일 수, 비밀 자재 파일)을 돌려준다.

    제외의 목적은 '남의 코드·생성물을 룰로 검사하지 않는 것'이지 **'거기 무엇이
    있는지 모르는 것'이 아니다.**

    파일 단위에서는 이미 같은 실패를 겪고 고쳤다(확장자 목록 밖의 개인키가
    사라진 건 — `_is_secret_filename` 우회, 아래 786행 부근 주석). 그러나
    ``os.walk`` 는 ``dirnames`` 를 **먼저** 쳐내므로 그 안전장치가 디렉터리
    프루닝을 이기지 못했다. 실측(2026-08-10)에서 똑같은 ``ssl/`` 개인키가
    똑같이 사라졌다 — 이번엔 한 단계 위에서.

    중첩된 의존성·인프라 디렉터리(``.venv``·``node_modules``·``.git``)의 파일은
    **세되 비밀 자재 후보로는 보지 않는다.** 그쪽에는 `certifi/cacert.pem` 처럼
    프로젝트마다 딸려 오는 공개 CA 번들이 있어, 넣으면 노이즈가 실제 신호를 덮는다.
    """
    file_count = 0
    secrets: list[Path] = []
    for dirpath, _dirnames, filenames in os.walk(dir_path):
        try:
            rel_parts = Path(dirpath).relative_to(dir_path).parts
        except ValueError:                                  # pragma: no cover
            rel_parts = ()
        inside_vendor = any(part in exc for part in rel_parts)
        for name in filenames:
            file_count += 1
            if inside_vendor or len(secrets) >= _MAX_SWEPT_SECRET_FILES:
                continue
            p = Path(dirpath) / name
            if p.is_symlink():
                continue   # 트리 밖을 가리키는 링크는 읽지 않는다(위 walk 와 같은 이유)
            if p.suffix.lower() not in _SECRET_MATERIAL_EXTS and not _is_secret_filename(name):
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if 0 < size <= DEFAULT_MAX_FILE_BYTES:
                secrets.append(p)
    return file_count, secrets

# 벤더링된 서드파티 라이브러리(`static/xlsx.full.min.js` 같은 것). 빌드 산출물과
# **성격이 다르다** — 빌드 출력은 원본 소스가 따로 있지만, 벤더 번들은 그 자체가
# 프로젝트가 실제로 실행하는 남의 코드이고 알려진 취약점이 붙는다.
# 예전에는 둘을 같은 사유로 묶어 조용히 제외했고, 그 결과 실측 프로젝트의
# `xlsx 0.18.5`(CVE-2023-30533 등)를 아무도 보지 않았다. 소스 룰 검사는 계속
# 제외하되(오탐 방지 원래 의도), 컴포넌트 취약점 검사로 넘긴다.
VENDOR_BUNDLE_SKIP_REASON = (
    "벤더 번들(외부 라이브러리) — 소스 룰 검사 제외, 컴포넌트 취약점 검사 대상"
)

# 내용은 미니파이드인데 **어떤 라이브러리인지 식별되지 않은** 파일. 실측(2026-10-13,
# 약관 검색 프로젝트): 앱이 직접 만든 검색 데이터 535개(`data/catalog.js`·해시 이름의 gzip 조각)가
# "벤더 번들(외부 라이브러리)"로 적혀, 보고서만 보면 외부 라이브러리 535개가 있는 것처럼
# 읽혔다. 라이브러리라는 근거(이름 `.min.`·배너·버전)가 하나도 없으면 그렇게 부르지 않는다.
GENERATED_BUNDLE_SKIP_REASON = (
    "미니파이드·생성 파일(라이브러리로 식별되지 않음) — 원본 소스 아님, 소스 룰 검사 제외"
)

SELF_REPORT_SKIP_REASON = (
    "이 도구가 만든 점검 보고서 — 자기 참조 방지를 위해 검사하지 않습니다"
)


def _looks_like_gvskb_report(text: str, suffix: str) -> bool:
    """이 파일이 gvskb 가 만든 점검 보고서인가(폴더 이름과 무관하게).

    보고서에는 발견 사항의 **증거 문구가 인용**돼 있다(예: PEM 헤더). 그래서
    보고서를 다시 스캔하면 자기가 쓴 글을 새 위험으로 잡는다. 이 문제는 이미
    알려져 ``.check-reports`` 를 제외 목록에 넣어 막아 두었지만, 가드가
    **디렉터리 이름 하나**에만 걸려 있었다.

    실측(2026-08-10): 산출물을 ``reports/`` 에 쓰는 포털을 검사하자 전체 발견
    49건 중 **24건(49%)이 과거 보고서에서 나온 에코**였고, 그중 CRITICAL 이
    16건이었다. 최고 심각도 판정의 절반이 자기 출력물이었다는 뜻이다.

    이름 대신 **내용**으로 판단하면 폴더를 뭐라 부르든 막힌다.
    """
    if suffix == ".json":
        if '"ruleset_digest"' not in text or '"engine_version"' not in text:
            return False
        import json
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return False
        if not isinstance(data, dict) or not {"ruleset_digest", "engine_version"} <= data.keys():
            return False
        # ScanReport JSON — 이 세 개가 함께 있으면 다른 도구 산출물과 겹치지 않는다.
        # **앞부분만 보면 안 된다**: 필드 순서상 거대한 ``findings`` 배열이 먼저 나와
        # 마커가 한참 뒤로 밀린다(실측: 131KB 보고서에서 72,070자 지점). 앞 4,000자만
        # 보던 첫 구현이 바로 그 큰 보고서 하나를 놓쳐 에코 15건이 그대로 남았다.
        # 이미 메모리에 올라온 문자열의 부분 문자열 검색이라 추가 I/O 는 없다.
        return (
            '"ruleset_digest"' in text
            and '"engine_version"' in text
            and ('"findings"' in text or '"scanned_files"' in text)
        )
    if suffix in {".md", ".html", ".htm"}:
        # 제목은 구조상 문서 맨 앞(<title>·h1)에 온다. 본문 전체를 뒤지면 이 문구를
        # **화면에 띄우는 UI 소스**까지 보고서로 오인해 진짜 사각지대가 생긴다.
        if suffix == ".md":
            return text.lstrip().startswith("# " + _REPORT_TITLE_MARKER)
        title = re.search(r"(?i)<title>\s*코드 보안 검사 결과[^<]*</title>", text[:4000])
        return bool(title and not re.search(r"(?i)<(?:script|iframe|object|embed|form)\b|\bon\w+\s*=", text))
    return False


# 보고서 제목 — Markdown 은 `# 코드 보안 검사 결과`, HTML 은 같은 문구가 <title>·
# <h1> 에 실린다. report.py 가 이 문구를 바꾸면 여기도 함께 바꿔야 한다.
_REPORT_TITLE_MARKER = "코드 보안 검사 결과"

# 콘텐츠 해시가 박힌 빌드 파일명: app-3f9a2c1b.js, chunk.4F2A.css, main.min.js 등.
# Vite/webpack/rollup/esbuild 의 캐시버스팅 산출물을 파일명만으로 거른다.
# 숫자만 8자 이상(`migration_20240101.js`·`backup-20251013.ts`)은 날짜 스탬프이지 해시가
# 아니다 — 전면 점검(§3-1)에서 이 규칙에 걸려 조용히 제외됐다. 16진수 글자가 섞여야 해시다.
_HASHED_ASSET_RE = re.compile(
    r"[.\-_](?![0-9]{8,}\.)[0-9a-f]{8,}\.(?:js|mjs|cjs|jsx|ts|tsx|css|map)$",
    re.IGNORECASE,
)

# single-line 초장문(미니파이드) 판정 기준.
_MINIFIED_MAX_LINE = 2000   # 한 줄이 이 길이를 넘으면 사람이 읽는 소스가 아님
_MINIFIED_AVG_LINE = 400    # 평균 줄 길이가 이만큼 큰 다줄 번들도 미니파이드로 본다
_MINIFIED_MIN_BYTES = 1000  # 너무 짧은 파일은 판정 제외(정상적인 한 줄 파일 보호)

# 소스 파일 상한 — 실측(lexdiff)에서 568개 저장소가 500에서 잘려 70개가
# 검사되지 않았다. 걸린 시간은 전수 22초로, 아낀 2초와 맞바꾼 사각지대였다.
# 500은 "빠르게 끝내기" 위한 값이었지만 이 도구의 목적은 **빠짐없이 보는 것**이다.
# 20,000은 정상 저장소가 도달할 수 없는 값이면서(공공 프로젝트 실측 최대 수천),
# 잘못 지정한 경로(예: 사용자 홈)에서 무한정 도는 것은 막는 안전판이다.
DEFAULT_MAX_FILES = 20_000
SYMLINK_SKIP_REASON = (
    "심볼릭 링크 — 검사 트리 밖을 가리킬 수 있어 따라가지 않았습니다"
    "(실제 파일을 넣어 다시 검사하세요)"
)
# 파일 크기 상한. 실측(2026-09-16, 999건 사례)에서 **`server.js` 1,027,071 바이트가
# 1,000,000 상한에 걸려 검사되지 않았고**, coverage 는 `truncated=false` 였다 —
# 유일한 서버 실행 파일이 빠졌는데 보고서는 온전한 검사처럼 읽혔다. 8MB 는 실측
# 스캔 속도(≈1.75초/MB)로 한 파일 14초 안에 끝나는 값이고, 사람이 쓴 소스가 넘기
# 어려운 크기다. 넘는 **실행 소스**는 coverage 에 값으로 남고 게이트가 승인을
# 내리지 않는다(`coverage.oversized_source_files`).
DEFAULT_MAX_FILE_BYTES = 8_000_000

# 크기 상한 초과 시 "실행 소스"로 셀 확장자 — 데이터·마크업·설정은 따로 센다.
# JSON 시드 13MB 가 빠진 것과 서버 JS 1MB 가 빠진 것은 무게가 다르다.
_SOURCE_CODE_SUFFIXES: frozenset[str] = frozenset({
    ".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".java", ".kt", ".scala", ".go", ".rs", ".rb", ".php", ".cs", ".vb", ".swift", ".m",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".vue", ".svelte", ".html", ".htm",
})
_OVERSIZED_LIST_MAX = 50        # coverage 에 실을 경로 수 상한(건수는 전부 센다)
# 정화 함수 색인 대상 — sink 판정이 다른 파일의 정의를 본문으로 인정하기 위한 1차 읽기.
_SANITIZER_INDEX_SUFFIXES: frozenset[str] = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".html", ".htm",
})


def _profile_resolution(requested: str, spec) -> tuple[str, dict | None]:
    """(리포트에 적을 프로파일, 대체 사실) — 못 찾았으면 그 사실을 값으로 남긴다.

    요청한 이름을 그대로 적으면 **적용되지 않은 정책으로 판정한 것처럼** 보인다.
    실측(하네스 연동): MCP `scan_path(profile="dev-quick")` 이 정책을 못 찾아 아무
    필터도 걸리지 않았는데 보고서 머리표에는 `dev-quick` 이 찍혔다. CLI 는 경고 후
    기본값으로 바꿔 정직했지만 **API·MCP 경로에는 그 처리가 없었다** — 하네스가
    쓰는 쪽이 하필 그 경로다.
    """
    from .profiles import DEFAULT_PROFILE_ID, list_profiles

    if getattr(spec, "resolved", True):
        return requested, None
    try:
        available = list_profiles()
    except OSError:
        available = []
    return DEFAULT_PROFILE_ID, {
        "requested": requested,
        "applied": DEFAULT_PROFILE_ID,
        "reason": "정책 파일을 찾지 못했습니다(GVSKB_POLICIES_DIR 경로를 확인하세요)",
        "available": available,
    }


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def _looks_like_build_artifact_name(name: str) -> bool:
    """파일명만으로 **빌드 산출물**을 식별한다(콘텐츠 해시가 박힌 캐시버스팅 파일).

    ``*.min.*`` 은 여기서 빼야 한다 — 그것은 빌드 출력이 아니라 대개 벤더링된
    서드파티 라이브러리이고, `_looks_like_vendor_bundle_name` 이 따로 받는다.
    """
    return bool(_HASHED_ASSET_RE.search(name.lower()))


#: 이름만으로 벤더 라이브러리인 파일 — GitHub Linguist `vendor.yml`(MIT)의 "흔히 묶어 배포되는 JS 프레임워크"
#: 목록을 파일 이름 기준으로 옮기고, 지문표(`tools/js_fingerprints.py`)에 있는 라이브러리 이름을 보탰다.
#: 실측(2026-12-04): `xlsx.js`(미니파이드 아님)는 `.min.` 규칙에 걸리지 않아 소스 룰이 남의 코드를 훑었다.
_VENDOR_LIBRARY_FILENAME_RE = re.compile(
    r"^(?:"
    r"jquery(?:[.-][^/]*)?|jquery-ui(?:-\d[\d.]*)?(?:\.\w+)?|bootstrap(?:[.-][^/]*)?|angular(?:[.-][^/]*)?|d3(?:\.v\d+)?(?:[.-][^/]*)?"
    r"|react(?:-[^/.]*)?|react-dom(?:[.-][^/]*)?|modernizr(?:[.-][^/]*)?|knockout-[\d.]+(?:\.debug)?|prototype(?:[.-][^/]*)?"
    r"|mootools(?:[.-][^/]*)?|dojo|mochikit|yahoo-[^/]*|yui(?:[.-][^/]*)?|ckeditor|tiny_mce(?:[.-][^/]*)?|tinymce(?:[.-][^/]*)?"
    r"|chart(?:\.min|\.umd|\.bundle)*|html5shiv(?:-printshiv)?|cordova(?:[.-][^/]*)?|foundation(?:\.[^/]*)?|slick(?:\.[^/]*)?"
    r"|leaflet(?:[.-][^/]*)?|pdf\.worker|jquery\.datatables|datatables(?:\.[^/]*)?|fuelux|bootbox|shcore|shbrush[^/]*|[^/]*-vsdoc"
    r"|[^/]*\.intellisense|microsoft(?:mvc)?(?:ajax|validation)(?:\.debug)?"
    r"|xlsx(?:\.full|\.core|\.mini)?|lodash(?:[.-][^/]*)?|underscore(?:[.-][^/]*)?|moment(?:[.-][^/]*)?|axios(?:[.-][^/]*)?"
    r"|vue(?:[.-][^/]*)?|handlebars(?:[.-][^/]*)?|purify|dompurify(?:[.-][^/]*)?|select2(?:[.-][^/]*)?|sweetalert2?(?:[.-][^/]*)?"
    r"|summernote(?:[.-][^/]*)?|flatpickr(?:[.-][^/]*)?|toastr(?:[.-][^/]*)?|crypto-js|jszip(?:[.-][^/]*)?|swiper(?:[.-][^/]*)?"
    r"|html2canvas(?:[.-][^/]*)?|jspdf(?:[.-][^/]*)?|highcharts(?:[.-][^/]*)?|three(?:[.-][^/]*)?|backbone(?:[.-][^/]*)?|ember(?:[.-][^/]*)?"
    r")\.(?:js|mjs|cjs)$",
    re.IGNORECASE,
)


def _looks_like_vendor_bundle_name(name: str) -> bool:
    """``*.min.js`` 계열, 또는 이름이 널리 쓰는 라이브러리인 파일 — 벤더링된 프런트엔드 라이브러리 후보."""
    lower = name.lower()
    if ".min." in lower and lower.endswith((".js", ".mjs", ".cjs")):
        return True
    return bool(_VENDOR_LIBRARY_FILENAME_RE.match(lower))


#: 내용 지문을 시도할 JS 파일의 최소 크기와 머리글 힌트 — 라이브러리는 크고 배너(`/*!`·@license·Copyright)가 있다.
_VENDOR_FINGERPRINT_MIN_CHARS = 40_000
_VENDOR_HEAD_HINT_RE = re.compile(r"/\*!|@license|@preserve|\(c\)|copyright|\.version\s*=", re.IGNORECASE)


# 식별을 위해 읽어들일 최대 바이트. 라이브러리 자기 버전 대입은 파일 중간에
# 나올 수 있다(실측: xlsx 0.18.5 는 639KB 중 31.7% 지점) — 앞부분만 봐선 못 찾는다.
_VENDOR_READ_MAX_BYTES = 5_000_000


def _identify_vendor_bundle_file(
    p: Path, rel_path: str, *, detected_by: str = "name", text: str | None = None
) -> dict | None:
    """벤더 번들 파일을 읽어 컴포넌트(이름·버전)를 식별한다. 읽기 실패 시 None.

    ``detected_by`` 는 **무엇을 근거로 벤더로 봤는가**다.
    ``name`` = 파일명에 ``.min.`` (작성자가 명시적으로 배포본 라이브러리를 넣은 신호),
    ``content`` = 이름은 평범한데 내용이 미니파이드(자체 번들일 수도 있음).
    이 구분이 있어야 '식별 실패'를 어디까지 위험으로 올릴지 정할 수 있다.
    """
    from .tools.vendor_bundle import identify_vendor_bundle

    if text is None:
        try:
            with p.open("rb") as fh:
                raw = fh.read(_VENDOR_READ_MAX_BYTES)
        except OSError:
            return None
        text = raw.decode("utf-8", errors="replace")
    info = identify_vendor_bundle(rel_path, text).as_dict()
    try:
        with p.open("rb") as stream:
            payload = stream.read(_VENDOR_READ_MAX_BYTES + 1)
        if len(payload) <= _VENDOR_READ_MAX_BYTES:
            info["sha256"] = hashlib.sha256(payload).hexdigest()
    except OSError:
        pass
    info["detected_by"] = detected_by
    return info


# 본문에 박아 넣은 이미지·글꼴(`data:image/png;base64,…`). 코드가 아니라 자산이다.
# 실측(2026-10-13, 약관 검색 프로젝트): 로고 한 장이 27,893자 한 줄이라 **메인 HTML 전체가**
# "빌드 산출물"로 빠졌다. 그 파일에 인라인 스크립트가 있었다면 아무도 보지 않았다.
_DATA_URI_RE = re.compile(r"data:[\w/+.-]+;base64,[A-Za-z0-9+/=]+", re.IGNORECASE)


#: 이 길이를 넘는 **한 줄**은 데이터(JSON 리터럴·인라인 자산)로 보고 가린다 — 파일은 검사한다.
_GIANT_LINE_CHARS = 20_000
_GIANT_LINE_MARK = "/* gvskb: 긴 줄 {n:,}자 — 데이터로 보고 소스 룰 검사에서 생략(비밀값 검사는 수행) */"
#: 미니파이드로 판정된 파일에서 **비밀값 룰만** 돌릴 때의 크기 상한.
_SECRET_ONLY_MAX_BYTES = 2_000_000
#: 파일 하나에서 비밀값 룰로 따로 보는 거대 줄의 수 — 데이터 파일이 수백 줄짜리 거대 줄로 돼 있을 때 상한.
_GIANT_LINES_PER_FILE = 40
#: 검사 한 번에 비밀값 룰로 훑는 미니파이드 산출물의 수 상한(경로 순, 결정적). 실측 2026-10-14
#: 약관 검색 프로젝트: 한 줄짜리 데이터 JSON 536개 × 14ms = 7초. 이름이 비밀을 뜻하는 파일은 상한과 무관하게 본다.
_SECRET_SWEEP_MAX_FILES = 150
_SECRET_ONLY_CATEGORIES = frozenset({"secret-scanning"})
#: 비밀값 룰을 돌리기 전의 값싼 선별 — 이 낱말·접두어가 하나도 없는 번들은 볼 필요가 없다
#: (실측 2026-10-14 약관 검색 프로젝트: 미니파이드 조각 536개 × 룰 패턴 96개 = 6.7초).
_SECRET_HINT_RE = re.compile(
    r"(?i)secret|passw|pwd|api[_-]?key|token|private[_-]?key|credential|BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE"
    r"|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20}|sk_(?:live|test)_|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|npm_[A-Za-z0-9]{36}"
    r"|://[^/\s:]+:[^@\s]+@"
)


def _looks_minified(text: str) -> bool:
    """내용 기반 미니파이드 판정: 줄 몇 개짜리 초장문 또는 **중앙값** 줄 과대.

    `data:` URI 의 base64 본문은 길이에서 뺀다 — 자산이 길다고 코드가 압축된 것은 아니다.
    평균이 아니라 중앙값을 쓴다: 평범한 300줄 페이지에 1MB JSON 리터럴 한 줄이 박히면 평균은
    치솟지만 파일은 소스다(전면 점검 §3-1, 지도 뷰 프로젝트 DEMO 페이지가 통째로 빠졌다). 그 한 줄은
    `_mask_giant_lines` 가 따로 가린다.
    """
    if len(text) < _MINIFIED_MIN_BYTES:
        return False
    # 긴 리터럴을 한 줄에 둔 짧은 자체 모듈도 나머지 코드를 검사한다.
    if len(text) <= 250_000 and re.search(r"""(?m)^\s*(?:const|let|var)\s+[\w$]+\s*=\s*["'`][^\r\n]{1800,}["'`]\s*;?\s*$""", text):
        return False
    if "base64," in text:
        text = _DATA_URI_RE.sub("data:…", text)
        if len(text) < _MINIFIED_MIN_BYTES:
            return False
    lines = text.splitlines() or [text]
    lengths = sorted(len(ln) for ln in lines)
    longest = lengths[-1]
    if len(lines) <= 5 and longest >= _MINIFIED_MAX_LINE:
        return True
    median = lengths[len(lengths) // 2]
    return median >= _MINIFIED_AVG_LINE


def _mask_giant_lines(text: str) -> tuple[str, list[tuple[int, str]]]:
    """(가린 본문, [(줄 번호, 원래 줄)]) — 줄 번호는 유지된다."""
    if len(text) <= _GIANT_LINE_CHARS:
        return text, []
    out: list[str] = []
    giants: list[tuple[int, str]] = []
    for no, ln in enumerate(split_lines(text), start=1):
        if len(ln) > _GIANT_LINE_CHARS:
            giants.append((no, ln))
            out.append(_GIANT_LINE_MARK.format(n=len(ln)))
        else:
            out.append(ln)
    if not giants:
        return text, []
    return "\n".join(out) + ("\n" if text.endswith("\n") else ""), giants


def _secret_only_findings(text: str, rel: str, *, line_offset_map: dict[int, int] | None = None,
                          scenario: str | None = None, profile: str = "public-default-strict") -> list[Finding]:
    """비밀값 룰만으로 검사한다 — 미니파이드·거대 데이터 줄에도 키는 박힌다(credentials.json 한 줄)."""
    if len(text) > _SECRET_ONLY_MAX_BYTES or not _SECRET_HINT_RE.search(text):
        return []
    # 정규식 엔진만 돌린다 — 비밀값 룰은 전부 정규식이고, JS 오염 추적·외부 연결 추출을 1MB 데이터
    # 줄에 돌리면 파일당 수십 초가 든다(실측 2026-10-14 지도 뷰 프로젝트: 0.2초 → 38초).
    try:
        from .scanners.regex_scanner import RegexScanner
        found = RegexScanner().scan(text, filename=rel, scenario=scenario, profile=profile,
                                    categories=set(_SECRET_ONLY_CATEGORIES))
    except Exception:  # noqa: BLE001 — 보조 검사가 본 검사를 막으면 안 된다
        return []
    out: list[Finding] = []
    for f in found:
        if line_offset_map is not None and f.location.line in line_offset_map:
            f.location.line = line_offset_map[f.location.line]
        out.append(f)
    return out


# ── 개인정보 데이터 파일 · 기관 개인정보 패턴(9회차 P5, 0.7.0) ────────────────────────────────────
# 실측 사고: 점검 폴더에 든 명단 CSV·회원 xlsx·디버그 로그는 확장자 목록 밖이라 "검사 대상 확장자 아님"으로 빠졌다 —
# 주민번호 수천 건이 든 파일이 소스보다 위험한데 발견 0 이었다. 데이터 파일은 **개인정보 룰만** 돌리고(비밀값·주입 룰은 데이터에
# 의미가 없다), 개인정보 형식이 기준(5건) 이상 모이면 줄마다가 아니라 "개인정보가 담긴 데이터 파일" 한 건으로 올린다(값은 싣지 않음).
_PII_DATA_EXTS: frozenset[str] = frozenset({".csv", ".tsv", ".txt", ".log", ".xlsx"})
_PII_DATA_CATEGORIES: frozenset[str] = frozenset({"privacy-public-sector"})
_PII_VALUE_RULE_IDS: frozenset[str] = frozenset({"GOV-PII-RRN-001", "GOV-PII-PHONE-001", "GOV-PII-CARD-001"})
_PII_VALUE_LABELS = {"GOV-PII-RRN-001": "주민등록번호", "GOV-PII-PHONE-001": "휴대전화", "GOV-PII-CARD-001": "카드번호"}
PII_DATAFILE_RULE_ID = "GOV-PII-DATAFILE-001"
PII_ORG_PATTERN_RULE_ID = "GOV-PII-ORGPATTERN-001"
PII_DATAFILE_THRESHOLD = 5
_XLSX_MAX_MEMBER_BYTES = 30_000_000
_XLSX_CELL_RE = re.compile(r"<t(?:\s[^>]*)?>(.*?)</t>|<v>(.*?)</v>", re.S)
_ORG_PATTERN_MAX_PER_FILE = 50


def is_pii_data_file(name: str) -> bool:
    """개인정보 룰만 돌리는 데이터 파일인가(csv·tsv·txt·log·xlsx)."""
    return Path(name).suffix.lower() in _PII_DATA_EXTS


def _xlsx_text(path: Path) -> tuple[str | None, str | None]:
    """xlsx(zip) 의 공유 문자열·셀 값을 한 줄에 하나씩 — 표준 zipfile 만 쓴다(의존성 추가 없음). (본문, 건너뛴 사유)."""
    import html as _html
    import zipfile

    lines: list[str] = []
    try:
        with zipfile.ZipFile(path) as zf:
            members = [
                m for m in zf.infolist()
                if m.filename == "xl/sharedStrings.xml"
                or (m.filename.startswith("xl/worksheets/") and m.filename.endswith(".xml"))
            ]
            if not members:
                return None, "xlsx: 시트·문자열 표가 없음(엑셀 형식이 아님)"
            for m in members:
                if m.file_size > _XLSX_MAX_MEMBER_BYTES:
                    return None, f"xlsx: {m.filename} 이 상한({_XLSX_MAX_MEMBER_BYTES:,}B)을 넘어 읽지 않음"
                xml = zf.read(m.filename).decode("utf-8", errors="replace")
                for a, b in _XLSX_CELL_RE.findall(xml):
                    value = _html.unescape((a or b or "").strip())
                    if value:
                        lines.append(value)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return None, f"xlsx: 읽지 못함({type(exc).__name__})"
    return "\n".join(lines), None


def _aggregate_pii_datafile(findings: list[Finding], rel: str, total_lines: int) -> tuple[list[Finding], bool]:
    """개인정보 값 발견이 기준 이상이면 줄 단위 발견을 파일 단위 한 건(GOV-PII-DATAFILE-001)으로 바꾼다. (발견, 집계했는가)."""
    from collections import Counter

    hits = [f for f in findings if f.rule_id in _PII_VALUE_RULE_IDS and not f.suppressed]
    if len(hits) < PII_DATAFILE_THRESHOLD:
        return findings, False
    rule = lookup_rule(PII_DATAFILE_RULE_ID)
    if rule is None:
        return findings, False
    counts = Counter(f.rule_id for f in hits)
    lines_hit = len({f.location.line for f in hits})
    parts = " · ".join(f"{_PII_VALUE_LABELS.get(r, r)} {n}건" for r, n in counts.most_common())
    evidence = f"{parts} — {total_lines}줄 중 {lines_hit}줄 (값은 보고서에 싣지 않음)"
    agg = build_finding(rule, filename=rel, line_no=min(f.location.line for f in hits), evidence=evidence,
                        engine="pii-datafile", confidence="confirmed")
    agg = agg.model_copy(update={
        "why_it_matters": agg.why_it_matters + f"\n\n**집계:** {parts}. 개별 값은 싣지 않습니다 — 파일 자체를 반출·커밋 대상에서 빼세요.",
    })
    rest = [f for f in findings if f.rule_id not in _PII_VALUE_RULE_IDS]
    return [*rest, agg], True


def load_pii_patterns(path: str | Path) -> dict:
    """기관 개인정보 패턴 파일(YAML) → {source, name, patterns[{name, regex, severity, validator}], invalid[]}.

    룰셋 지문에 넣지 않는다(기관마다 다르다). 틀린 정규식·모르는 등급·검증기는 건너뛰고 ``invalid`` 에 남겨 보고서가 밝힌다.
    """
    import yaml
    from .scanners.regex_scanner import _VALIDATORS

    p = Path(path)
    raw = p.read_bytes()
    try:
        data = yaml.safe_load(raw.decode("utf-8-sig")) or {}
    except (yaml.YAMLError, UnicodeError):
        raise ValueError("기관 패턴 YAML 형식을 확인하세요") from None
    if not isinstance(data, dict):
        raise ValueError("기관 패턴 파일은 name·patterns 를 가진 YAML 매핑이어야 합니다")
    out: dict = {"source": p.name, "name": str(data.get("name") or p.stem), "patterns": [], "invalid": []}
    out.update(digest=hashlib.sha256(raw).hexdigest(), truncated_files=0)
    if not isinstance(data.get("patterns"), list) or not data["patterns"]:
        out["invalid"].append("등록된 패턴 없음")
        return out
    for item in data["patterns"]:
        if not isinstance(item, dict):
            out["invalid"].append("항목은 name·regex 를 가진 매핑이어야 함")
            continue
        name = item.get("name")
        regex = item.get("regex", item.get("pattern"))
        if not isinstance(name, str) or not isinstance(regex, str):
            out["invalid"].append("name·regex는 문자열이어야 함 (숫자 패턴은 따옴표로 감싸세요)")
            continue
        name = name.strip()
        if not name or not regex:
            out["invalid"].append(f"{name or '(이름 없음)'}: name·regex 필수")
            continue
        try:
            compiled = re.compile(regex)
        except (re.error, OverflowError):
            out["invalid"].append(f"{name}: 정규식 오류")
            continue
        if compiled.search("") or any(x["name"] == name for x in out["patterns"]):
            out["invalid"].append(f"{name}: 빈 값 일치 또는 이름 중복")
            continue
        sev = str(item.get("severity") or "medium").strip().lower()
        if sev not in ("low", "medium", "high", "critical"):
            out["invalid"].append(f"{name}: severity {sev!r} 모름(low|medium|high|critical)")
            continue
        validator_name = item.get("validator")
        validator = None
        if validator_name:
            validator = _VALIDATORS.get(str(validator_name))
            if validator is None:
                out["invalid"].append(f"{name}: 검증기 {validator_name!r} 없음")
                continue
        identity = json.dumps([name, regex, validator_name or ""], ensure_ascii=True)
        out["patterns"].append({"name": name, "regex": compiled, "severity": sev, "validator": validator,
                                "key": hashlib.sha256(identity.encode()).hexdigest()})
    return out


def _pilot_parse(text: str, rel: str) -> None:
    """실증에서 실행 없이 파싱한 결과를 기존 분석 누락 목록으로 전달한다."""
    import ast
    from .scanners.flow_skips import record
    from .scanners._ts_parse import parse

    ext = Path(rel).suffix.lower()
    try:
        if ext in {".py", ".pyw"}:
            ast.parse(text)
        elif ext in {".js", ".jsx", ".cjs", ".mjs", ".ts", ".tsx", ".cts", ".mts"}:
            tree = parse(text, rel)
            if tree is None or tree[0].has_error:
                record("pilot-parser", "parse_error" if tree else "error", rel)
    except (SyntaxError, ValueError, RecursionError):
        record("pilot-parser", "parse_error", rel)


def _org_pattern_findings(spec: dict, text: str, rel: str) -> list[Finding]:
    """기관 패턴을 줄 단위로 대조 — GOV-PII-ORGPATTERN-001, 등급은 패턴이 정한 값. 파일당 상한 50건."""
    from .fingerprint import SourceIndex

    index = None
    rule = lookup_rule(PII_ORG_PATTERN_RULE_ID)
    if rule is None or not spec.get("patterns"):
        return []
    out: list[Finding] = []
    for no, line in enumerate(split_lines(text), start=1):
        for pat in spec["patterns"]:
            count = sum(1 for m in pat["regex"].finditer(line)
                        if m.group(0) and (pat["validator"] is None or pat["validator"](m.group(0))))
            if not count:
                continue
            if len(out) >= _ORG_PATTERN_MAX_PER_FILE:
                spec["truncated_files"] += 1
                return out
            f = build_finding(rule, filename=rel, line_no=no, evidence=f"기관 패턴 일치 {count}건 (원문 제외)",
                              engine="org-pii-patterns", confidence="confirmed" if pat["validator"] else "pattern-only")
            # 여러 기관 패턴이 같은 줄에서 일치해도 순서가 바뀌거나 하나만 남을 때
            # 다른 패턴의 심의 이력이 연결되지 않아야 한다. 단일 패턴의 기존 지문은 유지한다.
            if len(spec["patterns"]) > 1:
                if index is None:
                    index = SourceIndex(text)
                namespace = f"{f.rule_id}:{pat['key']}"
                f.match_fingerprint = index.fingerprint(namespace, rel, no)
                digest = hashlib.sha256(f"{f.id}:{pat['key']}".encode()).hexdigest()[:10]
                f.id = f"{f.rule_id}:{digest}"
            out.append(f.model_copy(update={
                "severity": Severity(pat["severity"]),
                "why_it_matters": f.why_it_matters + f"\n\n**기관 패턴:** {pat['name']}",
            }))
    return out


def _rel(p: Path, root: Path, is_dir: bool) -> str:
    if not is_dir:
        return p.name
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _attach_fingerprints_from_tree(findings: list[Finding], root: Path, is_dir: bool) -> None:
    """지문이 아직 없는 발견에 **파일을 다시 읽어** 지문을 붙인다(scan_code 밖에서 만들어진 발견용). 파일마다 한 번만 읽는다."""
    from .fingerprint import attach
    pending = [f for f in findings if not f.match_fingerprint]
    if not pending:
        return
    by_file: dict[str, list[Finding]] = {}
    for f in pending:
        by_file.setdefault(str(f.location.file), []).append(f)
    for rel, group in by_file.items():
        text: str | None = None
        try:
            p = (root / rel) if is_dir else root
            if p.is_file():
                text, _why = read_source_text(p)
        except (OSError, ValueError):
            text = None
        attach(group, text)


def scan_path(
    path: str | Path,
    *,
    include_exts: set[str] | frozenset[str] | None = None,
    exclude_dirs: set[str] | frozenset[str] | None = None,
    scenario: str | None = None,
    profile: str = "public-default-strict",
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    caller: str = "",
    pii_patterns: str | Path | None = None,
) -> ScanReport:
    """Scan a file or directory tree on disk.

    ``pii_patterns`` 는 기관 개인정보 패턴 파일(YAML, 0.7.0) — 모든 검사 파일에 추가로 대조한다(룰셋 지문 밖).

    ``caller`` 는 호출 주체 자율 신고 값(예: 'harness:auto') — 감사로그의
    caller 필드로 전달돼 레지스트리 request_type(AUTO/MANUAL) 구분 근거가 된다.
    """
    root = Path(path)
    inc = frozenset(e.lower() for e in (include_exts or DEFAULT_INCLUDE_EXTS))
    exc = frozenset(exclude_dirs or DEFAULT_EXCLUDE_DIRS)
    skipped: list[SkippedFile] = []
    engine_failures: dict[str, str] = {}             # 엔진 이름 → 실패 사유(파일 전체 누적)
    languages_seen: set[str] = set()                 # 검사한 파일의 언어 집합 → engines.required
    inline_ignored = 0                               # `gvskb: ignore` 주석이 붙은 줄 수
    inline_overridden = 0                            # 그 주석이 confirmed 발견에는 적용되지 않은 건수(37차)
    vendor_bundles: list[dict] = []                  # 벤더 번들 식별 결과(SCA 대상)
    external: list[ExternalConnection] = []          # 외부 연결 인벤토리 누적
    manifest_files: list[tuple[Path, str]] = []      # (경로, ecosystem) — 플러그인 목록용

    if not root.exists():
        return ScanReport(
            target=str(root),
            scenario=scenario,
            profile=profile,
            summary=_summary([]),
            findings=[],
            scanned_files=[],
            skipped_files=[SkippedFile(path=str(root), reason="path does not exist")],
            scan_mode=_current_scan_mode(),
            intel_freshness=_intel_freshness(),
            **_provenance(),
        )

    from .scanners.asset_review import TEMPLATES, HTML, external_scripts
    from .inspection_scope import Inventory
    inventory = Inventory()
    files_to_scan: list[Path] = []
    unsupported_files = []
    # 제외 디렉터리에서 건져 올린 비밀 자재(개인키·키스토어 등). 제외 폴더 안에
    # 있다는 이유로 버리면, 이 변경이 고치려는 사각지대가 그대로 되살아난다.
    pending_secret_files: list[Path] = []
    secret_sweeps_done = 0
    over_limit_count = 0        # 상한 초과로 검사되지 않은 '검사 대상' 파일 수
    oversized_source: list[str] = []   # 크기 상한을 넘은 **실행 소스** 경로
    oversized_data = 0                 # 크기 상한을 넘은 데이터·설정·마크업 파일 수
    is_dir = root.is_dir()
    environments = {}

    if root.is_file():
        inventory.observe(root.name)
        inventory.probe(root,root.name)
        files_to_scan = [root]
    else:
        from .input_evidence import link_or_special, needs_inventory
        from .venv_inventory import installation_walk
        def walk_error(exc):
            inventory.issues.append(dict(kind="read",file=_rel(Path(exc.filename or root),root,is_dir),
                                         message="폴더를 읽지 못했습니다. 접근 권한을 확인하세요."))
        walk = installation_walk(root, walk_error, environments) if exclude_dirs is None else os.walk(root, onerror=walk_error)
        for dirpath, dirnames, filenames in walk:
            # 1) 이름 기반 제외 + 2) 경로 suffix 기반 제외(public/assets 등).
            # 빌드 출력 디렉터리는 제외하되 한 줄 기록하고, 인프라 디렉터리
            # (.git/node_modules 등)는 조용히 버린다.
            kept_dirs = []
            for d in dirnames:
                try:
                    rel_dir = str((Path(dirpath) / d).relative_to(root))
                except ValueError:
                    rel_dir = d
                # 임시·업로드 디렉터리는 caller 가 제외하기로 한 경우에만 이 경로를
                # 탄다 — 명시적으로 exclude_dirs 를 넘겨 tmp 를 뺀 호출자는 그
                # 폴더를 **검사하겠다는 뜻**이므로 가로채지 않는다.
                folder=Path(dirpath)/d
                try:
                    if link_or_special(folder,True):
                        skipped.append(SkippedFile(path=rel_dir,reason=SYMLINK_SKIP_REASON))
                        inventory.issues.append(dict(kind="read",file=rel_dir,message="연결 폴더의 내용을 확인할 수 없습니다."))
                        continue
                except OSError as error:
                    walk_error(error)
                    continue
                if exclude_dirs is None:
                    if d=="__pycache__":
                        try:
                            entries=list(folder.iterdir())
                            if all(f.suffix.lower()==".pyc" and not link_or_special(f) for f in entries):
                                skipped.append(SkippedFile(path=rel_dir+"/",reason=f"Python 캐시 · {len(entries)}개 파일 미검사"))
                                continue
                        except OSError as error:
                            walk_error(error)
                            continue
                    if d in exc and d not in {".git",".hg",".svn","node_modules","tmp",".tmp",".puppeteer-cache"}:
                        kept_dirs.append(d)
                        continue
                is_staging = d in _DATA_STAGING_DIR_NAMES and d in exc
                if d.lower() == "node_modules" and d in exc:
                    from .installed_tree import installed_reason, UNVERIFIED
                    problem = installed_reason(Path(dirpath) / d, root)
                    if problem==UNVERIFIED:
                        inventory.issues.append(dict(kind="dependency_review",file=rel_dir,message=problem))
                    elif problem:
                        unsupported_files.append(rel_dir.replace(chr(92), "/") + "/")
                        inventory.issues.append(dict(kind="installed", file=rel_dir, message=problem))
                is_build = d in _BUILD_OUTPUT_DIR_NAMES
                if d in exc and d in _RECORDED_EXCLUDED_DIR_NAMES:
                    # 자체 코드가 들어 있을 법한 이름(vendor·env·coverage…)은 **기록하고** 뺀다 —
                    # 전면 점검(§3-1): 제외 기록 없이 사라져 "조용히 버리지 않는다"는 약속과 어긋났다.
                    skipped.append(SkippedFile(
                        path=rel_dir.replace("\\", "/") + "/",
                        reason=f"제외 디렉터리({d}) — 이름 규칙으로 검사하지 않음. 자체 코드가 들어 있다면 폴더 이름을 바꾸세요",
                    ))
                    continue
                if is_staging or is_build:
                    if exclude_dirs is None:
                        if needs_inventory(folder, walk_error):
                            kept_dirs.append(d)
                            continue
                    # 버리되 **규모와 위험 자재는 남긴다**. 디렉터리를 1건으로
                    # 세면 그 뒤의 수천 건이 보고서에서 사라진다.
                    swept, secret_files = _sweep_excluded_dir(Path(dirpath) / d, exc)
                    skipped.append(SkippedFile(
                        path=rel_dir.replace("\\", "/") + "/",
                        reason=(
                            staging_dir_skip_reason(swept, len(secret_files))
                            if is_staging
                            else build_output_dir_skip_reason(swept)
                        ),
                    ))
                    pending_secret_files.extend(secret_files)
                    continue
                if d in exc:
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for name in filenames:
                suffix = Path(name).suffix.lower()
                observed = Path(dirpath) / name
                relative = _rel(observed, root, is_dir)
                if exclude_dirs is None and ".check-reports" in Path(relative).parts[:-1] and suffix in {".md", ".pdf"}:
                    skipped.append(SkippedFile(path=relative,reason="저장된 보고서 자료 제외"))
                    continue
                inventory.observe(relative)
                inventory.probe(observed,relative)
                if inventory.overrides.get(relative)=="binary":
                    skipped.append(SkippedFile(path=relative,reason="실행 파일·압축 자료 — 별도 확인 필요"))
                    continue
                if relative in inventory.files:
                    try:
                        inventory.files[relative] = (inventory.files[relative][0], observed.stat(follow_symlinks=False).st_size)
                    except OSError:
                        pass
                if suffix in (TEMPLATES | HTML) and suffix not in inc:
                    unsupported_files.append(_rel(Path(dirpath)/name, root, is_dir))
                    continue
                if len(files_to_scan) >= max_files:
                    # 상한 도달 뒤에도 **세는 것은 계속한다** — 이전에는 즉시
                    # break 해서, 잘려나간 70개 파일이 리포트에 '1건'으로만
                    # 보였다(파일 목록도 순회 비용도 read 가 아니라 거의 공짜다).
                    # 몇 개를 못 봤는지 모르면 사용자는 절단을 절단으로 못 읽는다.
                    if Path(name).suffix.lower() in inc or relative in inventory.overrides:
                        over_limit_count += 1
                    continue
                p = Path(dirpath) / name
                if p.is_symlink():
                    # 링크를 따라가지 않는다 — 검사 대상 트리 밖의 파일(예: 서버의
                    # /etc/shadow·다른 프로젝트의 .env)을 읽어 그 내용이 증거로
                    # 보고서에 실릴 수 있다. 업로드한 zip 에 링크를 넣는 것으로 충분하다.
                    skipped.append(SkippedFile(
                        path=_rel(p, root, is_dir),
                        reason=SYMLINK_SKIP_REASON,
                    ))
                    continue
                if name.lower() in _DEP_MANIFEST_NAMES:
                    skipped.append(SkippedFile(
                        path=_rel(p, root, is_dir),
                        reason="의존성 매니페스트 — 취약점은 `gvskb check-package` 또는 MCP `scan_dependencies`로 검사하세요",
                    ))
                    # 외부 연결 인벤토리용으로 *직접 의존성*만 읽는다(락파일 제외).
                    if name.lower() == "requirements.txt":
                        manifest_files.append((p, "pypi"))
                    continue
                if (
                    p.suffix.lower() not in inc
                    and relative not in inventory.overrides
                    and name.lower() not in {"dockerfile", "makefile"}
                    and not name.lower().startswith("dockerfile.")
                    and not name.lower().endswith(".dockerfile")
                    and not _is_secret_filename(name)
                    and not _is_name_included(name)
                    and not is_pii_data_file(name)          # 0.7.0 — 데이터 파일은 개인정보 룰만 돌린다
                ):
                    # **조용히 버리지 않는다** — 검사 대상이 아닌 파일도 기록해야
                    # "검사했는데 깨끗함"과 "아예 안 봤음"이 구분된다. 실측에서
                    # ssl/ 디렉터리의 개인키가 스캔·제외 어디에도 없이 사라졌다.
                    skipped.append(SkippedFile(
                        path=_rel(p, root, is_dir),
                        reason=f"검사 대상 확장자 아님({p.suffix or '확장자 없음'}) — 검사되지 않았습니다",
                    ))
                    continue
                # 벤더 번들(*.min.js)은 **조용히 빼지 않는다** — 소스 룰 검사에서만
                # 빼고, 어떤 컴포넌트인지 식별해 취약점 검사로 넘긴다.
                if _looks_like_vendor_bundle_name(name):
                    rel_path = _rel(p, root, is_dir)
                    vb = _identify_vendor_bundle_file(p, rel_path)
                    if vb is not None:
                        vendor_bundles.append(vb)
                    skipped.append(SkippedFile(
                        path=rel_path,
                        reason=VENDOR_BUNDLE_SKIP_REASON,
                    ))
                    continue
                # 콘텐츠 해시가 박힌 빌드 산출물은 원본이 따로 있으므로 스킵.
                # single-line 초장문(내용 기준)은 아래에서 텍스트 확인 후 거른다.
                if _looks_like_build_artifact_name(name):
                    skipped.append(SkippedFile(
                        path=_rel(p, root, is_dir),
                        reason=BUILD_ARTIFACT_SKIP_REASON,
                    ))
                    continue
                try:
                    size = p.stat().st_size
                except OSError as exc_io:
                    skipped.append(SkippedFile(path=_rel(p, root, is_dir), reason=f"stat error: {exc_io!s}"))
                    continue
                if size > max_file_bytes:
                    rel_big = _rel(p, root, is_dir)
                    if p.suffix.lower() in _SOURCE_CODE_SUFFIXES and path_class(rel_big) != "upload-data":
                        # 실행 소스가 빠진 것은 범위 결손이다 — 값으로 남긴다.
                        oversized_source.append(rel_big)
                        skipped.append(SkippedFile(
                            path=rel_big,
                            reason=(
                                f"too large ({size} bytes) — 실행 소스가 크기 상한({max_file_bytes:,})을 넘어 "
                                "검사되지 않았습니다. 파일을 나누거나 --max-file-bytes 를 올려 다시 검사하세요"
                            ),
                        ))
                    else:
                        oversized_data += 1
                        skipped.append(SkippedFile(path=rel_big, reason=f"too large ({size} bytes)"))
                    continue
                if size == 0:
                    continue
                files_to_scan.append(p)
            # 여기서 break 하지 않는다 — 남은 디렉터리도 끝까지 걸어야
            # over_limit_count 가 실제 미검사 건수가 된다. os.walk 는 파일을
            # 열지 않으므로 추가 비용은 디렉터리 목록 읽기뿐이다.

    # 제외 디렉터리에서 건진 비밀 자재는 **max_files 상한과 무관하게** 검사한다.
    # 상한은 잘못 지정한 경로에서 무한정 도는 것을 막는 안전판이지 위험 자재를
    # 버리라는 뜻이 아니고, 이 목록은 _MAX_SWEPT_SECRET_FILES 로 이미 유계다.
    files_to_scan.extend(pending_secret_files)

    if over_limit_count:
        skipped.append(SkippedFile(
            path=str(root),
            reason=(
                f"max_files={max_files} reached — {over_limit_count}개 파일이 "
                f"검사되지 않았습니다"
            ),
        ))

    all_findings: list[Finding] = []
    scanned: list[str] = []
    # 0.7.0 — 데이터 파일(개인정보 룰만)·기관 개인정보 패턴 집계
    data_files_scanned = 0
    data_files_aggregated = 0
    org_spec: dict | None = load_pii_patterns(pii_patterns) if pii_patterns else None
    org_hits = 0
    org_files = 0
    content_hashes: dict[str, list[str]] = {}   # 내용 해시 → 같은 내용 파일 경로들
    file_hashes: dict[str, str] = {}            # 경로 → 내용 sha256 (소스 결속용)
    from .scanners.posture import PostureCollector
    posture = PostureCollector()   # 부재형 관찰(보안 헤더·쿠키 속성) — 판정과 무관

    _read_text = read_source_text

    # 1차: 트리 전체의 정화 함수 색인. 프로젝트가 `lib/util.js` 에 둔 `esc()` 를
    # 다른 파일의 sink 판정이 **본문으로** 인정할 수 있게 한다(이름만으로는 안 된다).
    # JS·HTML 만 읽고 본문은 버린다 — 메모리에 트리를 올리지 않는다.
    from .scanners.html_sink_context import ProjectSanitizers, use_project
    project = ProjectSanitizers()
    from .scanners.python_links import build as index_python
    index_python(((f,_rel(f,root,is_dir)) for f in files_to_scan if f.suffix.lower() in {".py",".pyw"}),
                 project,_read_text)
    for f in files_to_scan:
        if f.suffix.lower() not in _SANITIZER_INDEX_SUFFIXES:
            continue
        text_idx, _why = _read_text(f)
        if text_idx is not None and not _looks_minified(text_idx):
            try:
                project.add_file(text_idx, _rel(f, root, is_dir))
            except Exception:  # noqa: BLE001 — keep scanning, but do not certify a partial index
                unsupported_files.append(_rel(f, root, is_dir))
                continue

    # 한 점검에서는 같은 정책으로 파일을 판정하고 지문을 남긴다. 다음 점검은 다시 읽는다.
    profile_spec = load_profile(profile)
    from .scanners.flow_skips import collect as _collect_flow_skips
    from .scanners.html_sink_context import collect_html_sink_omissions, html_sink_omission_notes
    pilot = os.environ.get("GVSKB_PILOT_COVERAGE") == "strict"
    from .scanners.asset_review import trusted_inventory
    trusted = trusted_inventory(root)
    with use_project(project), _collect_flow_skips() as flow_skips, collect_html_sink_omissions() as html_omitted:
        if project.boundaries or project.value_boundaries:
            from .scanners.flow_skips import record
            for boundary in sorted(project.value_boundaries):
                record("python-value-boundary","unsupported",boundary.replace("\\", "/"))
            for boundary in sorted(project.boundaries):
                record("python-module-boundary","unsupported",boundary.replace("\\", "/"))
        for f in files_to_scan:
            rel = _rel(f, root, is_dir)
            text, why = _xlsx_text(f) if f.suffix.lower() == ".xlsx" else _read_text(f)
            if text is None:
                skipped.append(SkippedFile(path=rel, reason=why or "read error"))
                continue
            # 이 도구가 만든 보고서는 폴더 이름과 무관하게 뺀다(자기 참조).
            # 내용을 이미 읽은 뒤라 추가 I/O 는 없다.
            if _looks_like_gvskb_report(text, f.suffix.lower()):
                skipped.append(SkippedFile(path=rel, reason=SELF_REPORT_SKIP_REASON))
                continue
            suffix = f.suffix.lower()
            inventory.content(rel, text)
            inferred=inventory.overrides.get(rel)
            if suffix in HTML:
                vendor_bundles.extend(external_scripts(text, rel, trusted))
            digest = source_digest(text) if pilot else None
            if pilot:
                # 데이터·벤더 파일까지 결속해 점검 뒤 입력이 바뀌면 지문도 바뀐다.
                file_hashes[rel.replace(chr(92), "/")] = digest
            if org_spec:
                extra = _path_level_policies(_org_pattern_findings(org_spec, text, rel), rel, profile_spec)
                if extra:
                    org_hits += len(extra)
                    org_files += 1
                    all_findings.extend(extra)
            # 0.7.0 — 데이터 파일(csv·tsv·txt·log·xlsx): 개인정보 룰만, 기준 이상이면 파일 단위 한 건으로 집계.
            # 미니파이드·벤더 판정보다 먼저 — CSV 의 긴 줄이 '번들'로 읽혀 비밀값 룰만 돌던 길을 막는다.
            if not inferred and is_pii_data_file(f.name):
                data_files_scanned += 1
                masked, giants = _mask_giant_lines(text)
                data_report = _scan_with_profile(masked, filename=rel, scenario=scenario, profile=profile, profile_spec=profile_spec,
                                        categories=set(_PII_DATA_CATEGORIES))
                for giant_no, giant_line in giants[:_GIANT_LINES_PER_FILE]:
                    data_report.findings.extend(
                        _scan_with_profile(giant_line, filename=rel, scenario=scenario, profile=profile, profile_spec=profile_spec,
                                  categories=set(_PII_DATA_CATEGORIES)).findings)
                data_findings, aggregated = _aggregate_pii_datafile(
                    data_report.findings, rel, masked.count("\n") + 1)
                if aggregated:
                    data_files_aggregated += 1
                    data_findings = [*[x for x in data_findings if x.rule_id != PII_DATAFILE_RULE_ID],
                                     *_path_level_policies([x for x in data_findings if x.rule_id == PII_DATAFILE_RULE_ID],
                                                           rel, profile_spec)]
                all_findings.extend(data_findings)
                scanned.append(rel)
                continue
            # 이름도 평범하고 압축도 안 된 큰 JS 가 **본문 지문**으로 라이브러리임이 확인되면 벤더 번들이다
            # (실측 2026-12-04 `xlsx.js`). 버전까지 읽힌 것만 — 아니면 그냥 소스로 검사한다.
            if (
                f.suffix.lower() in {".js", ".mjs", ".cjs"}
                and len(text) >= _VENDOR_FINGERPRINT_MIN_CHARS
                and _VENDOR_HEAD_HINT_RE.search(text[:8000])
            ):
                vb = _identify_vendor_bundle_file(f, rel, detected_by="fingerprint", text=text)
                if vb is not None and vb.get("version") and str(vb.get("evidence", "")).startswith("라이브러리 지문"):
                    vendor_bundles.append(vb)
                    skipped.append(SkippedFile(path=rel, reason=VENDOR_BUNDLE_SKIP_REASON))
                    continue
            # single-line 초장문/평균 줄 과대 = 미니파이드 번들. 룰 대량 오탐의 원인.
            # 다만 **파일명에 `.min.` 이 없어도** 미니파이드 `.js` 는 벤더 라이브러리를
            # 그대로 받아 둔 경우가 흔하다(`vendor/lib.js`). 이름 규칙으로만 걸면 그쪽이
            # 통째로 사각지대로 남으므로, 내용으로 판정된 것도 컴포넌트 식별을 시도한다.
            if _looks_minified(text):
                secret_sweep = True   # 식별된 벤더 라이브러리가 아니면 비밀값 룰만이라도 돌린다
                if f.suffix.lower() in {".js", ".mjs", ".cjs"}:
                    vb = _identify_vendor_bundle_file(f, rel, detected_by="content", text=text)
                    # 버전까지 읽힌 것만 벤더 번들이다. 이름도 평범하고 버전도 없으면
                    # 프로젝트가 생성한 데이터·번들로 적는다(컴포넌트 검사 대상 아님).
                    if vb is not None and vb.get("version"):
                        vendor_bundles.append(vb)
                        skipped.append(SkippedFile(path=rel, reason=VENDOR_BUNDLE_SKIP_REASON))
                        secret_sweep = False
                    else:
                        skipped.append(SkippedFile(path=rel, reason=GENERATED_BUNDLE_SKIP_REASON))
                else:
                    skipped.append(SkippedFile(path=rel, reason=BUILD_ARTIFACT_SKIP_REASON))
                # 빌드 산출물·생성 데이터라도 **비밀값은 박힌다** — `credentials.json` 한 줄 2,040자가
                # "빌드 산출물"로 빠지며 비밀 룰까지 꺼졌다(전면 점검 §3-1). 비밀값 룰만 돌린다.
                if secret_sweep and (secret_sweeps_done < _SECRET_SWEEP_MAX_FILES or _is_secret_filename(f.name)):
                    secret_sweeps_done += 1
                    all_findings.extend(_secret_only_findings(text, rel, scenario=scenario, profile=profile))
                continue
            # 내용 해시 — 같은 파일이 여러 경로에 복사돼 발견이 배수로 보이는 상황을
            # 리포트가 "동일 파일 N곳"으로 설명할 수 있게 한다(예: ssl/ 폴더 복제).
            digest = digest or source_digest(text)
            content_hashes.setdefault(digest, []).append(rel)
            file_hashes[rel.replace("\\", "/")] = digest
            # 거대한 데이터 줄(JSON 리터럴 1MB 등)은 가리고 검사한다 — 줄 하나 때문에 파일을
            # 버리지 않는다. 가린 줄은 비밀값 룰로만 따로 본다.
            inventory.parse_source(rel, text)
            masked, giants = _mask_giant_lines(text)
            report = _scan_with_profile(masked, filename=rel, language=inferred, scenario=scenario, profile=profile, profile_spec=profile_spec)
            if pilot or (giants and f.suffix.lower() in _SOURCE_CODE_SUFFIXES):
                if giants:
                    from .scanners.flow_skips import record
                    record("pilot-parser", "too_large", rel)
                else:
                    _pilot_parse(text, rel)
            for giant_no, giant_line in giants[:_GIANT_LINES_PER_FILE]:
                all_findings.extend(_secret_only_findings(
                    giant_line, rel, line_offset_map={1: giant_no}, scenario=scenario, profile=profile))
            # 엔진 실패·미가용은 파일마다 같지만, 실패는 파일별로 다를 수 있으므로 누적한다.
            for item in report.engines.failed:
                engine_failures.setdefault(item.name, item.reason)
            languages_seen.update(_scanned_languages(rel, inferred))
            # 인라인 무시 주석이 붙은 줄 수 — 승인자·사유 없이 검사를 끄는 경로이므로
            # 숨기지 않고 센다(보고서·포털 심사 화면이 이 값을 표시한다).
            from .scanners.regex_scanner import InlineIgnores, count_inline_ignores
            inline_ignored += count_inline_ignores(text, _language_of(rel))
            posture.observe(rel, text, runtime=path_class(rel) == "runtime")
            file_findings = report.findings
            for start,end,origin in project.origins.get(rel,()):
                for finding in file_findings:
                    if start <= (finding.location.line or 0) <= end and origin not in (finding.evidence or ""):
                        finding.evidence = ((finding.evidence or "")+" · 요청 전달 "+origin)[:512]
            # 37차: 확인된(confirmed) 발견은 인라인 주석으로 꺼지지 않는다 — 지시가 있었지만
            # 적용되지 않은 건수를 따로 센다(심사자가 "누가 끄려 했나"를 볼 수 있어야 한다).
            if file_findings:
                _ig = InlineIgnores(text, _language_of(rel))
                inline_overridden += sum(
                    1 for ff in file_findings
                    if ff.confidence == "confirmed" and _ig.directive_covers(ff.location.line, ff.rule_id)
                )
            # 룰 정의 문서·벤치마크 매니페스트는 탐지 예시를 담고 있다 — 제외가 아니라
            # 감쇄(비밀 자재 검사 결과는 그대로).
            if _looks_like_rule_definition(text, f.suffix.lower()):
                file_findings = attenuate_rule_definition_findings(file_findings)
            all_findings.extend(file_findings)
            # 이름이 비밀을 뜻하는 파일에 값처럼 보이는 내용이 있으면 별도 발행.
            # 파일명 + 내용을 함께 봐야 하는 판정이라 regex 룰로는 만들 수 없다.
            if _is_secret_filename(f.name):
                hit, evidence_no, evidence_line = _looks_like_secret_material(text)
                if hit:
                    keyfile_rule = lookup_rule("GOV-SECRET-KEYFILE-001")
                    if keyfile_rule is not None:
                        all_findings.extend(_path_level_policies([build_finding(
                            keyfile_rule, filename=rel, line_no=evidence_no,
                            # 여기 증거는 **맨 자격증명 값**이다. `_redact_evidence`
                            # 는 접두사·변수명을 단서로 삼아 이 모양을 못 가린다 —
                            # 실측에서 세션 서명키가 보고서에 통째로 실렸다.
                            evidence=_redact_secret_material(evidence_line),
                            engine="secret-file",
                        )], rel, profile_spec))
            scanned.append(rel)
            # 외부 연결 인벤토리: 코드의 외부 API 호출 + package.json 의 직접 의존성.
            # 업로드 데이터(사용자 제출 XML 등)의 URL 은 이 앱의 연결이 아니다 — 싣지 않는다.
            if path_class(rel) != "upload-data":
                external.extend(extract_api_connections(text, rel))
                external.extend(extract_static_resources(text, rel))
            if f.name.lower() == "package.json":
                external.extend(
                    inventory_packages(parse_manifest_packages(text, "npm"), rel)
                )

    for mpath, eco in manifest_files:
        try:
            mtext = mpath.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        external.extend(
            inventory_packages(parse_manifest_packages(mtext, eco), _rel(mpath, root, is_dir))
        )

    # 자동 실행 표면(37차) — `.vscode`·`.claude`·`.mcp.json`·`CLAUDE.md`·`*.pth` 처럼 일반 스캔이
    # 제외하거나 읽지 않는 자리를 **제외 규칙과 무관하게** 이름으로 찾아 파서로만 읽는다.
    # 2026-08 npm 웜·2026-10 PyPI 사고가 숨은 자리다. 어떤 설정도 실행하지 않는다.
    autoexec_entries: list[dict] = []
    runtime_pins: list[dict] = []
    unsupported_platforms: list[dict] = []
    if is_dir:
        # 프로젝트 범위 수집기 — 엔진 등록부 순서로(설계 21, 3단계). 37차 autoexec(.vscode·.claude·.mcp.json·CLAUDE.md·*.pth 처럼
        # 일반 스캔이 제외하는 자리를 이름으로 찾아 파서로만 읽음 — 2026-08 npm 웜·2026-10 PyPI 사고가 숨은 자리) →
        # 40차 ecosystem(Electron·VS Code 확장·Chrome 확장·MCP 서버, 의존성이 있을 때만) → 42차 authz-posture(P0-03).
        # 수집기 하나가 실패해도 엔진 실패로 남기고 검사는 계속한다. 어떤 설정도 실행하지 않는다.
        from .scanners.project_collector import CollectContext

        def _policy(fs, rel_path):
            return _path_level_policies(fs, rel_path, profile_spec)

        def _scan_code(text, rel_path):
            return _scan_with_profile(text, filename=rel_path, scenario=scenario, profile=profile, profile_spec=profile_spec).findings

        for spec, collect in _engines.collectors():
            ctx = CollectContext(policy=_policy, scan_code=_scan_code,
                                 already_scanned=frozenset(s.replace("\\", "/") for s in scanned))
            try:
                res = collect(root, ctx)
            except Exception as exc:  # noqa: BLE001 — 표면 검사 실패는 엔진 실패로 남기고 검사는 계속한다
                engine_failures.setdefault(spec.name, f"{type(exc).__name__}: {exc}")
                continue
            all_findings.extend(res.findings)
            skipped.extend(res.skipped)
            scanned.extend(res.scanned)
            autoexec_entries.extend(res.entries)
            runtime_pins.extend(res.pins)
            unsupported_platforms.extend(res.platforms)

    if environments:
        from collections import Counter
        counts = Counter(parent for name in scanned for parent in (root / name).parents if parent in environments)
        for env_path, ctx in environments.items():
            skipped.append(SkippedFile(
                path=_rel(env_path, root, is_dir).replace(chr(92), "/") + "/",
                reason=(f"가상환경 설치 경로 · 내용 일치 {ctx.matched}개, 환경 생성 파일 {ctx.generated}개 미검사"
                        f" · 일반 검사 대상 {ctx.unverified}개 · 환경 내 실제 검사 {counts[env_path]}개."
                        " 설치 기록 자체의 신뢰성은 별도 확인하세요."),
            ))

    # scan_code 를 거치지 않은 발견(비밀 파일·거대 줄·자동 실행 표면·인가 자세 등)에도 지문을 붙인다 — 파일을 다시 읽어
    # 같은 규칙으로 창을 만든다. 읽을 수 없는 자리(경로 단위 발견)는 줄 번호 표지로 대신한다.
    _attach_fingerprints_from_tree(all_findings, root, is_dir)

    # 승인된 예외(.gvskb-exceptions.yaml) — 발견을 숨기지 않고 표시만 하며,
    # 요약(건수·차단)과 exit code 는 비억제 발견 기준으로 계산한다.
    from .suppressions import apply_suppressions, load_exceptions
    sup = apply_suppressions(all_findings, load_exceptions(root), root=root if is_dir else root.parent)
    active = [f for f in all_findings if not f.suppressed]
    suppression_summary = None
    if sup.applied or sup.expired or sup.invalid or inline_ignored or inline_overridden:
        suppression_summary = {
            "applied": sup.applied,
            "expired": sup.expired,
            "invalid": sup.invalid,
            # 인라인 무시는 승인자·사유·만료가 **없이** 검사를 끄는 경로다.
            # 승인된 예외와 같은 칸에 넣지 않고 따로 센다 — 심사자가 둘을
            # 구분해서 봐야 한다.
            "inline_ignored": inline_ignored,
            # 37차 — 지시는 있었지만 confirmed 발견이라 적용되지 않은 건수.
            "inline_overridden": inline_overridden,
            # 37차 — 코드 지문(fingerprint) 없이 적용된 예외 수. 코드가 바뀌어도 계속 억제되는 예외다.
            "unbound": len(sup.unbound),
            "unbound_detail": sup.unbound[:20],
        }

    # 파일명·배너로만 확인한 모듈은 위협정보와 대조하되 신뢰 지문까지 검증해야 완료한다.
    verified = set()
    for bundle in vendor_bundles:
        fingerprint = bundle.get("sha256")
        if fingerprint:
            file_hashes[bundle["path"].replace(chr(92), "/")] = fingerprint
        identity = [bundle.get("name"), bundle.get("version")]
        if fingerprint and all(identity) and trusted.get(fingerprint) == identity:
            bundle["verified"] = True
            verified.add(bundle["path"])
    missing_sources = unsupported_files + [item.path for item in skipped
                       if Path(item.path).suffix.lower() in _SOURCE_CODE_SUFFIXES | TEMPLATES | HTML
                       and item.path not in verified]
    _eff_profile, _profile_fallback = _profile_resolution(profile, profile_spec)
    report = ScanReport(
        target=str(root),
        scenario=scenario,
        profile=_eff_profile,
        profile_digest=hashlib.sha256(profile_spec.model_dump_json().encode()).hexdigest(),
        profile_fallback=_profile_fallback,
        summary=_summary(active),
        findings=all_findings,
        scanned_files=scanned,
        skipped_files=skipped,
        # 범위 절단을 **값으로** 알린다. 예전에는 아래 skipped_files 의 한국어
        # 문장 안에만 있어서, 소비자가 문자열을 뒤져 판단해야 했다.
        coverage=ScanCoverage(
            truncated=bool(over_limit_count),
            over_limit_count=over_limit_count,
            max_files=max_files,
            scanned_count=len(scanned),
            skipped_count=len(skipped),
            max_file_bytes=max_file_bytes,
            oversized_source_count=len(oversized_source),
            oversized_source_files=oversized_source[:_OVERSIZED_LIST_MAX],
            oversized_data_count=oversized_data,
            asset_inventory_version=2,
            missing_source_count=len(missing_sources),
            missing_sources=missing_sources[:50],
            complete=not over_limit_count and not oversized_source and not flow_skips and not missing_sources and not (
                org_spec and (org_spec["invalid"] or org_spec["truncated_files"])),
        ),
        engines=engine_status(engine_failures, languages=languages_seen),
        source_snapshot=(
            source_snapshot_for(root, file_hashes=file_hashes) if root.is_dir() else None
        ),
        external_surface=dedupe_connections(external),
        scan_mode=_current_scan_mode(),
        intel_freshness=_intel_freshness(),
        suppression_summary=suppression_summary,
        vendor_bundles=vendor_bundles,
        posture_notes=[*_posture_notes(posture, skipped), *html_sink_omission_notes(html_omitted)],
        autoexec_surface=autoexec_entries,
        runtime_pins=runtime_pins,
        unsupported_platforms=unsupported_platforms,
        # 0.7.0 — 데이터 파일 검사·기관 패턴 적용 사실(보고서 「검토 범위」가 밝힌다)
        pii_data_files=({"scanned": data_files_scanned, "aggregated": data_files_aggregated,
                         "threshold": PII_DATAFILE_THRESHOLD, "extensions": sorted(_PII_DATA_EXTS)}
                        if data_files_scanned else None),
        network_approvals=_network_approvals(root),
        pii_patterns=({"source": org_spec["source"], "name": org_spec["name"], "count": len(org_spec["patterns"]),
                       "digest": org_spec["digest"], "truncated_files": org_spec["truncated_files"],
                       "hits": org_hits, "files": org_files, "invalid": list(org_spec["invalid"])}
                      if org_spec is not None else None),
        # 발견이 있는 파일 중 복제본만 기록한다(무관한 중복 파일은 소음).
        duplicate_files=[
            {"hash": h[:12], "paths": sorted(paths)}
            for h, paths in sorted(content_hashes.items())
            if len(paths) > 1 and any(f.location.file in paths for f in all_findings)
        ],
        **_provenance(),
    )
    # 감사로그(0.8 기본 켬 ~/.gvskb/audit, GVSKB_AUDIT_DIR=off 로 끔) — 공공 점검 이력 증빙. 실패해도 스캔은 계속.
    from .audit import record_scan
    if flow_skips:
        _attach_analysis_skips(report, flow_skips)
    inventory.apply(report, "directory" if is_dir else "file")
    if org_spec:
        # 다른 검출기(로그, URL, 흐름 등)가 같은 값을 다시 기록하는 경우에도 출력 전에 제거.
        def redact(value):
            if isinstance(value, str):
                for pat in org_spec["patterns"]:
                    value = pat["regex"].sub("[기관정보 삭제]", value)
            elif isinstance(value, list):
                return [redact(v) for v in value]
            elif isinstance(value, dict):
                return {k: redact(v) for k, v in value.items()}
            return value
        private_files = {x.location.file for x in report.findings if x.rule_id == PII_ORG_PATTERN_RULE_ID}
        for finding in report.findings:
            if finding.rule_id != PII_ORG_PATTERN_RULE_ID:
                finding.evidence = ("기관 패턴 검출 파일 · 원문 제외" if finding.location.file in private_files
                                    else redact(finding.evidence))
            for field in ("why_it_matters", "safe_fix", "suppress_reason", "adjustments", "severity_adjusted"):
                setattr(finding, field, redact(getattr(finding, field)))
        for connection in report.external_surface:
            for field in ("target", "model", "version", "data_summary", "operator"):
                setattr(connection, field, redact(getattr(connection, field)))
    record_scan(report, "scan_path", caller=caller)
    return report


def _network_approvals(root: Path) -> dict | None:
    """0.9 P2 — 스캔 루트의 `.gvskb-network.yaml`(사업별 승인 외부 목적지). 실패해도 검사는 계속."""
    try:
        from .network_approvals import load_network_approvals
        return load_network_approvals(Path(root))
    except Exception:  # noqa: BLE001
        return None


def detect_secrets_and_pii(code: str, *, filename: str = "<memory>") -> ScanReport:
    return scan_code(
        code,
        filename=filename,
        categories={"privacy-public-sector", "secret-scanning", "public-sector-internal"},
    )


def path_level_rule_ids() -> tuple[str, ...]:
    """``scan_path`` 가 직접 발행하는 룰 — 파일명·내용을 **함께** 봐야 하는 것들.

    어댑터(regex/AST)가 아니라 경로 순회 단계에서 판정하므로 여기에 선언한다.
    선언이 없으면 patterns 도 없고 발행 주체도 없는 '침묵하는 룰'이 된다.

    설계 21(2026-12-12): 목록의 정본은 ``gvskb.engines`` 등록부다 — 수집기마다 엔진 명세 하나(발행 룰·깊이·범위).
    여기서는 그것을 돌려주기만 한다(0.7.0 secret-file/pii-datafile · 37차 autoexec·hidden-text · 38차 ci/npm/runtime ·
    39차 agent-surface · 40차 ecosystem · 42차 authz-posture 가 모두 등록부로 옮겨 갔다).
    """
    from .engines import path_level_rule_ids as _registry_ids

    return _registry_ids()


def _looks_like_pyproject(text: str) -> bool:
    head = text[:20000]
    return bool(re.search(r"^\[project\]|^\[tool\.poetry", head, re.MULTILINE))


_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


# 0.7.1 — 개발 전용 의존성 표지. pyproject 그룹 이름(dev·test·docs·lint·typing·ci…)과 requirements 파일 이름
# (requirements-dev.txt·dev-requirements.txt·requirements/test.txt)으로 가른다. 운영 번들·서버에 설치되지 않는 패키지의
# KEV·CRITICAL 은 '배포 차단'이 아니라 '빌드 PC 위험(검토)'다 — 다만 악성은 scope 와 무관하게 차단한다(설치 훅은 빌드 PC 에서 돈다).
_DEV_GROUP_RE = re.compile(r"(?i)^(?:dev|develop|development|test|tests|testing|docs?|documentation|lint|linting|typing|types|ci|build|tooling)$")
_DEV_REQUIREMENTS_FILE_RE = re.compile(
    r"(?i)(?:^|/)(?:(?:dev|test|tests|docs?|lint|ci)[-_.]requirements(?:[-_.][\w.-]*)?\.txt"
    r"|requirements[-_.](?:dev|develop|development|test|tests|testing|docs?|lint|ci)(?:[-_.][\w.-]*)?\.txt"
    r"|requirements/(?:dev|develop|development|test|tests|testing|docs?|lint|ci)[\w.-]*\.txt)$"
)
_DEV_SCOPE_MARK = "  # gvskb-scope:dev"


def is_dev_requirements_file(filename: str) -> bool:
    return bool(filename) and _DEV_REQUIREMENTS_FILE_RE.search(str(filename).replace("\\", "/")) is not None


def _pyproject_requirement_lines(text: str) -> list[str]:
    """pyproject.toml → requirements 줄 목록.

    PEP 621 ``project.dependencies`` · ``project.optional-dependencies.*`` 와
    poetry ``tool.poetry.dependencies``(+ group) 를 읽는다. extras(``pkg[x]``)·
    환경 마커(``; python_version…``)는 떼고, 첫 제약만 남긴다(``>=2.0,<3`` → ``>=2.0``:
    경계값 검사는 '이 제약이 취약 버전을 허용한다'는 신호이지 설치 버전이 아니다).
    """
    import tomllib
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out: list[str] = []

    def _pep508(req: str) -> None:
        req = req.split(";", 1)[0].strip()
        req = re.sub(r"\[[^\]]*\]", "", req)          # extras
        m = _REQ_NAME_RE.match(req)
        if not m:
            return
        name = m.group(1)
        spec = req[m.end():].strip().strip("()")
        first = spec.split(",", 1)[0].strip() if spec else ""
        if first.startswith("@"):                     # URL 의존성 — 버전 없음
            first = ""
        out.append(f"{name}{first}")

    proj = data.get("project") or {}
    for req in proj.get("dependencies") or []:
        if isinstance(req, str):
            _pep508(req)
    for group_name, reqs in (proj.get("optional-dependencies") or {}).items():
        dev_group = _DEV_GROUP_RE.match(str(group_name)) is not None
        for req in reqs or []:
            if isinstance(req, str):
                before = len(out)
                _pep508(req)
                # 0.7.1 — dev·test·docs·lint 그룹은 개발 전용. 줄 꼬리의 표지는 parse_manifest_packages 가 scope 로 읽는다.
                if dev_group and len(out) > before:
                    out[-1] += _DEV_SCOPE_MARK

    poetry = (data.get("tool") or {}).get("poetry") or {}
    groups: list[tuple[dict, bool]] = [(poetry.get("dependencies") or {}, False),
                                       (poetry.get("dev-dependencies") or {}, True)]
    for group_name, g in (poetry.get("group") or {}).items():
        if isinstance(g, dict):
            groups.append((g.get("dependencies") or {}, _DEV_GROUP_RE.match(str(group_name)) is not None))
    for deps, dev_group in groups:
        for name, spec in deps.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict):
                spec = spec.get("version") or ""
            spec = str(spec or "").strip()
            if spec.startswith(("^", "~")):
                spec = ">=" + spec.lstrip("^~")
            elif spec == "*" or not spec:
                spec = ""
            elif spec[0].isdigit():
                spec = "==" + spec
            out.append(f"{name}{spec.split(',', 1)[0]}" + (_DEV_SCOPE_MARK if dev_group else ""))
    return out


def parse_manifest_packages(manifest_text: str, ecosystem: str) -> list[dict]:
    """Parse common dependency manifests without executing package managers.

    각 항목은 ``version_exact`` 를 함께 싣는다. ``requests>=2.28`` 은 "2.28 이상"이지
    "2.28"이 아니다 — 설치된 것은 2.31.0 일 수 있다. 예전에는 연산자를 버리고 경계값을
    구체 버전처럼 다뤄, 2.31.0 을 쓰는 프로젝트에 2.28 의 취약점을 보고할 수 있었고
    그 판정이 레지스트리에 "2.28 에 대한 사실"로 제출됐다.

    경계값 검사 자체는 남긴다 — "이 제약이 취약한 버전을 허용한다"는 것도 실제 신호다.
    다만 그것이 **관측이 아니라 가정**임을 값에 실어 뒤에서 구분할 수 있게 한다.
    """
    packages: list[dict] = []
    eco = ecosystem.lower()
    if eco == "pypi" and _looks_like_pyproject(manifest_text):
        manifest_text = "\n".join(_pyproject_requirement_lines(manifest_text))
    if eco == "pypi":
        for raw in manifest_text.splitlines():
            dev_marked = raw.rstrip().endswith(_DEV_SCOPE_MARK.strip())
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            m = re.match(r"([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*(===|==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.!*+-]+)?", line)
            if m:
                version, op = m.group(3), m.group(2)
                row: dict = {
                    "name": m.group(1),
                    "version": version,
                    # 와일드카드(``2.*``)는 고정이 아니다.
                    "version_exact": bool(version) and op in ("==", "===") and "*" not in version,
                }
                if dev_marked:
                    row["scope"] = "dev"
                packages.append(row)
    elif eco == "npm":
        try:
            data = json.loads(manifest_text)
        except json.JSONDecodeError:
            return packages
        deps: dict = {}
        scopes: dict[str, str] = {}
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            block = data.get(key, {}) or {}
            deps.update(block)
            for dep_name in block:
                # 0.7.1 — devDependencies 는 운영 번들·서버에 설치되지 않는다. 같은 이름이 dependencies 에도 있으면 운영.
                scopes[dep_name] = "dev" if key == "devDependencies" and scopes.get(dep_name) != "runtime" else "runtime"
        for name, spec in deps.items():
            dep_scope = scopes.get(name, "runtime")
            raw_spec = str(spec).strip() if spec else ""
            # 별칭은 실제로 설치되는 패키지로 본다 — `"x": "npm:axios@1.14.1"` 을 x 로 읽으면 악성 대조를 비껴간다.
            alias = re.fullmatch(r"npm:((?:@[^/@\s]+/)?[^/@\s]+)(?:@(.+))?", raw_spec)
            if alias:
                name, raw_spec = alias.group(1), alias.group(2) or ""
            raw_spec = re.sub(r"^(?:=\s*|v(?=\d))", "", raw_spec)   # `=1.2.3`·`v1.2.3` 도 고정 표기다
            version = raw_spec.lstrip("^~") if raw_spec else None
            # npm 은 접두사가 없고 세 마디가 모두 있어야 고정이다. ``4.17.0`` 은 고정, ``4.17``(>=4.17.0 <4.18.0)·
            # ``^4.17.0``·``>=4``·``*``·``latest``·git URL 은 아니다.
            exact = bool(version) and raw_spec == version and re.fullmatch(
                r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?", version,   # 4.17.0-beta.1 도 고정이다
            ) is not None
            packages.append({
                "name": name, "version": version, "version_exact": exact,
                **({"spec": raw_spec} if raw_spec[:1] in ("^", "~") else {}),
                **({"scope": "dev"} if dep_scope == "dev" else {}),
            })
    return packages


def suggest_fix(rule_id: str, unsafe_code: str | None = None) -> dict:
    matched = lookup_rule(rule_id)
    if not matched:
        return {
            "rule_id": rule_id,
            "can_suggest": False,
            "message": "알 수 없는 룰입니다. finding의 rule_id를 확인하세요.",
        }
    return {
        "rule_id": rule_id,
        "can_suggest": True,
        "plain_title": matched["plain_title"],
        "safe_fix": matched.get("fix"),
        "can_auto_fix": bool(matched.get("auto", False)),
        "unsafe_code_preview": _redact_evidence(unsafe_code or ""),
        "note": "자동 수정은 diff 미리보기 후 적용해야 하며, 업무 로직 변경은 담당자 확인이 필요합니다.",
    }

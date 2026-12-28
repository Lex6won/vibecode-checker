"""Append-only JSONL 감사로그 — 공공기관 점검 이력 증빙용.

**0.8 부터 기본 켬.** ``GVSKB_AUDIT_DIR`` 이 없으면 ``~/.gvskb/audit`` 에 쓴다(0.7 까지는 환경변수가 있어야만 썼다 — 운영 PC 에서
환경변수를 빠뜨리면 점검 이력이 통째로 비었고, 그 사실을 아무도 몰랐다). 끄려면 ``GVSKB_AUDIT_DIR=off``(``0``·``false`` 도 같다) —
끈 것은 doctor 가 WARN 으로 보여 준다. 기록은 ``AuditEvent`` 스키마(schema.py)를 그대로 따르며, 원칙은 hash-centric이다:

- 원본 코드·개인정보는 절대 저장하지 않는다. 파일은 경로+크기 해시로만 남기고,
  증거는 스캐너가 이미 마스킹한 ``redacted_evidence`` 240자 캡만 기록한다.
- append-only: 파일은 월 단위(``audit-YYYYMM.jsonl``)로 이어 쓰기만 한다.
- 감사 기록 실패가 스캔을 실패시키지 않는다(stderr 경고 1줄 후 계속).

활성화 예::

    $env:GVSKB_AUDIT_DIR = "D:\\gvskb-audit"   # PowerShell
    gvskb scan ./프로젝트                        # → audit-202607.jsonl 에 append
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from .schema import AuditEvent, Decision, ScanReport


#: 환경변수에 이 값이면 끈 것이다(대소문자 무관).
AUDIT_OFF_VALUES = frozenset({"off", "0", "false", "none", "disabled"})
#: 미설정 때의 기본 위치(0.8).
DEFAULT_AUDIT_DIR = Path.home() / ".gvskb" / "audit"
#: 자동 보존 기간(월). 설정하지 않으면 **지우지 않는다** — 감사 기록 삭제는 기관의 명시적 결정이어야 한다.
ENV_RETAIN_MONTHS = "GVSKB_AUDIT_RETAIN_MONTHS"
_CHAIN_GENESIS = "genesis"


def audit_disabled_explicitly() -> bool:
    return os.environ.get("GVSKB_AUDIT_DIR", "").strip().lower() in AUDIT_OFF_VALUES and bool(os.environ.get("GVSKB_AUDIT_DIR", "").strip())


def audit_dir() -> Path | None:
    """감사로그 디렉터리. 미설정 → ``~/.gvskb/audit``(0.8 기본 켬) · ``off`` 류 → None(비활성)."""
    raw = os.environ.get("GVSKB_AUDIT_DIR", "").strip()
    if not raw:
        return DEFAULT_AUDIT_DIR
    if raw.lower() in AUDIT_OFF_VALUES:
        return None
    return Path(raw)


def retain_months() -> int | None:
    """자동 보존 기간(월). 없거나 0 이하·숫자 아님 → None(지우지 않음)."""
    raw = os.environ.get(ENV_RETAIN_MONTHS, "").strip()
    if not raw:
        return None
    try:
        months = int(raw)
    except ValueError:
        return None
    return months if months > 0 else None


# ---------------------------------------------------------------------------
# caller 검증 — 개인 식별자가 감사 기록에 스며드는 것을 막는다
# ---------------------------------------------------------------------------
#
# 규칙은 연동합의 §3: ``<출처>:<모드>[:부서코드]`` (예 ``harness:auto``).
# 이 규칙을 제안한 것은 우리인데 정작 우리 쪽에 검증이 없었다 — caller 는
# 레지스트리 봉투뿐 아니라 **우리 감사로그에도 그대로 들어가므로**, 호출자가
# 사번·PC명·이메일을 넣으면 기관 감사 기록이 오염된다.
#
# 구조 검사만으로 현실적인 개인 식별자는 대부분 걸린다 — 이메일에는 ``@`` 와
# ``.`` 가, IP 에는 ``.`` 가, PC명·사번에는 ``:`` 가 없다.
_CALLER_BASE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,15}:[a-z][a-z0-9_-]{0,15}$")

# 부서코드는 **코드**이지 이름이 아니다. 숫자만 허용하면 ``cli:manual:홍길동``
# 같은 값이 걸린다. 영숫자 부서코드를 쓰는 기관에서는 이 슬롯만 조용히 아니라
# **경고와 함께** 떨어지고 앞의 ``<출처>:<모드>`` 는 살아남는다 — 규칙을 모르는
# 값 하나 때문에 감사 귀속 전체를 버리는 것이 더 큰 손실이기 때문이다.
_CALLER_DEPT_RE = re.compile(r"^[0-9]{1,16}$")

# 형식을 못 맞춘 값의 대체값. 빈 문자열로 두면 '신고하지 않음'과 구분되지 않아
# 규칙 위반이 감사 기록에서 사라진다.
CALLER_INVALID = "unknown:invalid"


def normalize_caller(raw: str) -> tuple[str, str]:
    """(기록할 caller, 문제 코드). 문제 없으면 코드는 ``""``.

    **순수 함수이며 원본 값을 절대 반환·출력하지 않는다** — 거부한 값을 경고에
    실어 내보내면 막으려던 개인 식별자를 stderr 와 로그로 다시 흘리게 된다.

    문제 코드: ``malformed``(형식 불일치 — 전량 대체) ·
    ``dept_dropped``(부서코드만 규칙 위반 — 그 슬롯만 제거).
    """
    value = (raw or "").strip()
    if not value:
        return "", ""  # 미신고는 위반이 아니다 — 기존 기본값 그대로
    parts = value.split(":")
    if len(parts) == 3:
        base = ":".join(parts[:2])
        if _CALLER_BASE_RE.match(base):
            if _CALLER_DEPT_RE.match(parts[2]):
                return value, ""
            return base, "dept_dropped"
        return CALLER_INVALID, "malformed"
    if len(parts) == 2 and _CALLER_BASE_RE.match(value):
        return value, ""
    return CALLER_INVALID, "malformed"


_CALLER_WARNED: set[str] = set()

_CALLER_WARNINGS = {
    "malformed": (
        "[gvskb] ⚠ caller 값이 형식(<출처>:<모드>[:부서코드])에 맞지 않아 "
        f"'{CALLER_INVALID}' 로 기록합니다. 개인 식별자(이름·사번·PC명·이메일·IP)는 "
        "감사 기록에 넣지 마세요 — 필요한 것은 '무엇이 호출했는가'입니다."
    ),
    "dept_dropped": (
        "[gvskb] ⚠ caller 의 부서코드가 숫자가 아니어서 제거하고 기록합니다"
        "(<출처>:<모드> 는 유지). 부서코드 자리에 이름·사번을 넣지 마세요."
    ),
}


def _warn_caller(code: str) -> None:
    """같은 위반은 프로세스당 한 번만 알린다.

    락파일 800건을 검사하면 같은 caller 로 이벤트가 수백 건 생긴다. 줄마다
    경고하면 담당자가 경고를 무시하게 되고, 그러면 그 사이의 진짜 위험도 함께
    묻힌다 — 조치 단위가 '호출자 설정 수정' 한 건이므로 알림도 한 건이다.
    """
    if not code or code in _CALLER_WARNED:
        return
    _CALLER_WARNED.add(code)
    print(_CALLER_WARNINGS[code], file=sys.stderr)


def safe_caller(raw: str) -> str:
    """검증 + 1회 경고를 묶은 것. 감사·제출 경로는 전부 이걸 거친다."""
    value, code = normalize_caller(raw)
    _warn_caller(code)
    return value


def _reset_caller_warnings_for_tests() -> None:
    _CALLER_WARNED.clear()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash(*parts: object) -> str:
    """경로·크기 등 식별자만 해시 — 내용은 절대 넣지 않는다."""
    blob = "|".join(str(p) for p in parts).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def _canonical(row: dict) -> str:
    """사슬 해시에 넣는 표준형 — chain 필드를 빼고 키 정렬."""
    return json.dumps({k: v for k, v in row.items() if k not in ("chain", "prev_chain")}, ensure_ascii=False, sort_keys=True)


def _chain_hash(prev: str, row: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canonical(row)).encode("utf-8")).hexdigest()[:24]


def _last_chain(path: Path) -> str:
    """파일의 마지막 줄 chain. 파일이 없거나 비었으면 genesis. 손상된 마지막 줄은 그 줄 원문 해시로 잇는다(끊지 않고 표시만)."""
    if not path.exists():
        return _CHAIN_GENESIS
    last = ""
    with path.open("rb") as fh:
        for raw in fh:
            if raw.strip():
                last = raw.decode("utf-8", errors="replace").strip()
    if not last:
        return _CHAIN_GENESIS
    try:
        row = json.loads(last)
    except json.JSONDecodeError:
        return hashlib.sha256(last.encode("utf-8")).hexdigest()[:24]
    if isinstance(row, dict) and row.get("chain"):
        return str(row["chain"])
    # 0.7 이전 줄(사슬 없음) — verify_chain 과 같은 규칙으로 그 줄 원문 해시에서 잇는다.
    return hashlib.sha256(last.encode("utf-8")).hexdigest()[:24]


def month_file(d: Path, now: datetime | None = None) -> Path:
    return d / f"audit-{(now or datetime.now(timezone.utc)):%Y%m}.jsonl"


def _append(events: list[AuditEvent]) -> None:
    d = audit_dir()
    if d is None or not events:
        return
    try:
        d.mkdir(parents=True, exist_ok=True)
        path = month_file(d)
        prev = _last_chain(path)
        with path.open("a", encoding="utf-8") as fh:
            for ev in events:
                row = ev.model_dump(mode="json")
                row["prev_chain"] = prev
                row["chain"] = _chain_hash(prev, row)
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                prev = row["chain"]
        months = retain_months()
        if months:
            prune(d, months)
    except OSError as exc:
        # 감사 실패는 스캔을 막지 않는다 — 단, 침묵하지도 않는다.
        print(f"[gvskb] ⚠ audit log write failed: {exc}", file=sys.stderr)


def _month_of(path: Path) -> tuple[int, int] | None:
    m = re.fullmatch(r"audit-(\d{4})(\d{2})\.jsonl", path.name)
    return (int(m.group(1)), int(m.group(2))) if m else None


def prune(d: Path, months: int, *, now: datetime | None = None, dry_run: bool = False) -> list[Path]:
    """보존 기간(월)을 넘은 월별 파일을 지운다(이번 달 포함 ``months`` 개 보존). 반환: 지운(또는 지울) 파일."""
    if months <= 0:
        return []
    now = now or datetime.now(timezone.utc)
    cutoff = (now.year * 12 + (now.month - 1)) - (months - 1)
    victims = []
    for p in sorted(d.glob("audit-*.jsonl")):
        ym = _month_of(p)
        if ym is None:
            continue
        if ym[0] * 12 + (ym[1] - 1) < cutoff:
            victims.append(p)
            if not dry_run:
                p.unlink()
    return victims


def verify_chain(path: Path) -> dict:
    """한 파일의 사슬 검증 — {ok, rows, broken_at(1-based line|None), reason}."""
    prev = _CHAIN_GENESIS
    rows = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return {"ok": False, "rows": 0, "broken_at": None, "reason": f"read failed: {exc}"}
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "rows": rows, "broken_at": i, "reason": "json"}
        rows += 1
        if "chain" not in row:
            # 0.7 이전 기록(사슬 없음) — 검증 대상이 아니라 '사슬 이전'이다. 이후 줄은 그 줄 원문 해시에서 잇는다.
            prev = hashlib.sha256(line.strip().encode("utf-8")).hexdigest()[:24]
            continue
        if row.get("prev_chain") != prev or row.get("chain") != _chain_hash(prev, row):
            return {"ok": False, "rows": rows, "broken_at": i, "reason": "chain"}
        prev = row["chain"]
    return {"ok": True, "rows": rows, "broken_at": None, "reason": ""}


def summary() -> dict:
    """doctor/status 용 한 묶음 — 네트워크·파일 본문 파싱 없이(크기·개수·최근 파일의 마지막 시각만)."""
    d = audit_dir()
    out: dict = {"enabled": d is not None, "dir": str(d) if d else None, "explicit_off": audit_disabled_explicitly(),
                 "files": 0, "bytes": 0, "last_event_at": None, "writable": None, "retain_months": retain_months(),
                 "default_dir": os.environ.get("GVSKB_AUDIT_DIR", "").strip() == ""}
    if d is None:
        return out
    files = sorted(d.glob("audit-*.jsonl")) if d.exists() else []
    out["files"] = len(files)
    out["bytes"] = sum(p.stat().st_size for p in files)
    if files:
        try:
            last = ""
            with files[-1].open("rb") as fh:
                for raw in fh:
                    if raw.strip():
                        last = raw.decode("utf-8", errors="replace")
            out["last_event_at"] = json.loads(last).get("timestamp") if last else None
        except (OSError, json.JSONDecodeError):
            out["last_event_at"] = None
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / ".write-probe"
        probe.write_text("", encoding="utf-8")
        probe.unlink()
        out["writable"] = True
    except OSError:
        out["writable"] = False
    return out


def tail(n: int = 20) -> list[dict]:
    """최근 이벤트 n 건(최신 파일부터 거꾸로)."""
    d = audit_dir()
    if d is None or not d.exists():
        return []
    rows: list[dict] = []
    for p in sorted(d.glob("audit-*.jsonl"), reverse=True):
        lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for ln in reversed(lines):
            try:
                rows.append(json.loads(ln))
            except json.JSONDecodeError:
                rows.append({"_corrupt": ln[:80]})
            if len(rows) >= n:
                return list(reversed(rows))
    return list(reversed(rows))


def record_scan(report: ScanReport, tool: str, caller: str = "") -> None:
    """스캔 1회를 감사로그에 남긴다: scan 이벤트 1건 + 발견별 block/warn 이벤트.

    allow 판정 발견은 기록하지 않는다(이벤트 타입에 없음 — 조치 대상이 아님).
    caller 는 호출 주체 자율 신고 값(예: 'harness:auto') — 레지스트리의
    request_type(AUTO/MANUAL) 구분 근거가 된다.
    """
    if audit_dir() is None:
        return
    caller = safe_caller(caller)
    ts = _now_iso()
    context = dict(inspection_id=report.inspection_id, checker_version=report.engine_version,
                   source_digest=getattr(report.source_snapshot, "content_tree_hash", None),
                   policy_digest=report.profile_digest, rules_digest=report.ruleset_digest,
                   input_scope=getattr(report.coverage, "input_scope", None))
    events = [AuditEvent(
        **context,
        event_type="scan",
        timestamp=ts,
        tool=tool,
        caller=caller,
        profile=report.profile,
        target_hash=_hash(report.target, len(report.scanned_files), report.summary.finding_count),
    )]
    for f in report.findings:
        if f.decision == Decision.allow:
            continue
        if f.suppressed:
            # 승인된 예외로 게이트를 통과한 발견 — 감사상 가장 중요한 이벤트다.
            event_type = "approve_bypass"
        elif f.decision == Decision.block:
            event_type = "block"
        else:
            event_type = "warn"
        events.append(AuditEvent(
            **context,
            event_type=event_type,
            timestamp=ts,
            tool=tool,
            caller=caller,
            profile=report.profile,
            rule_id=f.rule_id,
            decision=f.decision,
            finding_id=f.id,
            target_hash=_hash(f.location.file, f.location.line),
            redacted_evidence=(f.suppress_reason or f.evidence)[:240],  # 마스킹 증거/사유만
        ))
    _append(events)


def _purl(check: dict) -> str:
    """pkg:<eco>/<name>[@<version>] — 레지스트리·SBOM 과 대조 가능한 표준 형태."""
    eco = str(check.get("ecosystem") or "")
    name = str(check.get("name") or "")
    ver = check.get("version")
    return f"pkg:{eco}/{name}" + (f"@{ver}" if ver else "")


# 조치가 필요 없는 판정 — 대량 검사에서 이것까지 줄줄이 남기면 감사로그가
# 정상 통과 기록으로 뒤덮여 정작 봐야 할 줄이 묻힌다. record_scan 이 allow
# 판정을 남기지 않는 것과 같은 이유다.
_NO_ACTION_VERDICTS = frozenset({"checked_clean"})


def record_package_check(
    checks: list[dict],
    *,
    tool: str,
    caller: str = "",
    scope: str = "single",
    summary: dict | None = None,
) -> None:
    """패키지 판정을 감사로그에 남긴다.

    공공기관 감사에서 "언제 무엇을 허용·차단했는가"는 스캔 결과와 별개의
    질문이다. 그런데 record_scan 은 ScanReport 를 전제로 해 패키지 판정을
    담지 못했고, 그 결과 **패키지 계열 도구에는 감사 기록이 아예 없었다.**

    기록 단위는 규모에 따라 나눈다:

    - 단건(``scope="single"``): 판정이 무엇이든 1건 남긴다. 사람이 직접
      물어본 것이므로 '이상 없음'도 감사 대상이다.
    - 대량(매니페스트·설치본): 집계 1건 + **조치가 필요한 판정만** 개별 기록.
      락파일까지 들어오면 한 번에 수백~수천 건이라, 정상 통과를 전부 남기면
      감사로그가 노이즈가 된다.
    """
    if audit_dir() is None or not checks:
        return
    caller = safe_caller(caller)
    ts = _now_iso()
    events: list[AuditEvent] = []

    if scope != "single":
        s = summary or {}
        events.append(AuditEvent(
            event_type="package_check_batch",
            timestamp=ts,
            tool=tool,
            caller=caller,
            verdict=str(s.get("verdict") or ""),
            target_hash=_hash(scope, s.get("ecosystem"), len(checks)),
            redacted_evidence=(
                f"scope={scope} total={len(checks)} "
                f"checked={s.get('checked_count')} unchecked={s.get('unchecked_count')} "
                f"not_found={s.get('not_found_count')} hold={s.get('hold_count')}"
            )[:240],
        ))

    for c in checks:
        verdict = str(c.get("verdict") or "")
        if scope != "single" and verdict in _NO_ACTION_VERDICTS:
            continue
        events.append(AuditEvent(
            event_type="package_check",
            timestamp=ts,
            tool=tool,
            caller=caller,
            package=_purl(c),
            verdict=verdict,
            checked=bool(c.get("checked", False)),
            target_hash=_hash(_purl(c)),
        ))
    _append(events)


def record_update_intel(source_ids: list[str], *, tool: str = "update-intel") -> None:
    """인텔 캐시 갱신을 감사로그에 남긴다(어떤 피드를 언제 갱신했나)."""
    if audit_dir() is None:
        return
    _append([AuditEvent(
        event_type="update_intel",
        timestamp=_now_iso(),
        tool=tool,
        target_hash=_hash(",".join(sorted(source_ids))),
        redacted_evidence=",".join(sorted(source_ids))[:240],
    )])
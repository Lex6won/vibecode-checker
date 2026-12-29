"""게이트 판정 — "이 결과는 막아야 하는가"를 **한 곳에서만** 계산한다.

## 왜 필요한가 (실측 결함)

`ScanSummary.blocked` 은 **소스 발견만** 보고 정해진다. 의존성 감사는 스캔이
끝난 뒤에 `report.dependency_audit` 로 붙기 때문이다. 그래서 이런 일이 있었다:

    의존성 CRITICAL 취약 패키지 있음
      · 보고서 본문   → "배포 불가 — 차단 기준에 걸린 패키지가 있습니다"
      · summary.blocked → False
      · MCP render_report 의 `blocked` → False
      · CLI `--fail-on block` 종료코드 → 0 (통과)

**같은 문서가 사람에게는 막으라고 하고 기계에게는 통과라고 답했다.** 라운드 9의
*"게이트가 없는 필드를 읽음"* 과 같은 유형이 우리 쪽에 있었던 것이다.

## 판정은 세 단계다 (2026-08-09 개정)

예전 기준은 **취약점 하나라도 CVSS HIGH 면 차단**이었다. 실측 4개 저장소가
전부 차단됐고, 차단 근거는 **100% `high` 등급 하나**였다 — 악성 0건, KEV 0건,
CRITICAL 0건. 가장 강한 신호 셋은 한 번도 발동한 적이 없는데 가장 흔한 신호와
결과가 같았다.

    차단이 예외가 아니라 기본값이 되면, 그것은 더 이상 신호가 아니다.

게다가 `noti.kpetro` 의 `xlsx 0.18.5` 는 **수정본이 없다.** 담당자가 게이트를
만족시킬 방법이 없었다. 만족시킬 수 없는 게이트는 우회되거나 꺼진다.

그래서 셋으로 나눈다.

===========  =========================================================
판정          조건
===========  =========================================================
**차단**      악성 패키지 · 기관 레지스트리 거부 · 레지스트리에 없는 이름
              (슬롭스쿼팅 의심) · **CISA KEV 등재**(실제로 악용 중) ·
              **CVSS CRITICAL**
**조건부**    그 밖의 모든 발견 — CVSS HIGH 이하 · 쿨다운 · 판정 불가 ·
              **소스 발견 전부**(block 등급 포함)
**승인**      조치할 것이 없음
===========  =========================================================

## 왜 소스는 차단하지 않는가

라운드 13에서 위치를 정했다: **소스는 보조, 의존성은 게이트.** 의존성 판정은
*"이 버전에 이 CVE 가 있다"* 는 **사실 조회**라 오탐이 구조적으로 거의 없고,
소스 룰은 추론이라 맥락을 모르면 틀린다.

그런데 의존성 차단을 좁히면서 소스를 그대로 두면 **원칙이 뒤집힌다** — 오탐이
적은 쪽은 거의 안 막고 틀릴 수 있는 쪽이 막게 된다. 그래서 소스 발견은 전부
조건부로 둔다.

**대신 비밀값·개인정보 노출은 결론 박스에서 따로 세어 앞으로 끌어낸다.**
조건부라고 해서 조용히 넘어가면 안 되는 것이 있다 — 노출된 키는 코드에서
지우는 것만으로 끝나지 않고 **반드시 재발급**해야 한다.

## 필드 계약

`blocked` 의 뜻이 **좁아졌다.** 이 값만 읽어 온 소비자(연동 하네스·레지스트리)는
예전에 막던 것을 이제 통과시킨다. 조용히 느슨해지지 않도록 두 가지를 둔다.

- `verdict` — ``blocked`` | ``conditional`` | ``approved`` | ``undetermined``.
  새 소비자는 이쪽을 읽는다.
- `requires_action` — 차단·조건부·**판정 불가** 모두 **사람이 할 일이 남았는가**.
  예전 `blocked` 의 "뭔가 조치가 필요하다"는 뜻을 그대로 옮겨 담는다. 판정 불가도
  참이다(35차, 2026-10-15) — "왜 아무것도 검사되지 않았나"는 사람이 봐야 할 일이고,
  이 값만 읽는 소비자가 판정 불가를 '조치 불필요'로 읽던 틈을 막는다.
- `complete` — **소스 검사 범위와 필수 엔진**의 완전성(파일 수·크기 상한에 걸리지 않았고 필수
  엔진이 모두 돌았다는 기록이 있다). 거짓이면 다른 사유가 있어도 그 판정은 **본 범위 안의 판정**이다.
  의존성 미조회는 여기 들어가지 않는다(`dependency_unchecked`). 빈 폴더는 `complete=true` 이면서
  `undetermined` 다 — 이 값 하나로 통과를 정하지 말고 `verdict`·`requires_action` 과 함께 읽는다.

## 이 판정은 기술 판정이다

`approved`·`conditional` 은 **도구가 본 범위 안의 기술적 결론**이다. 기관 보안담당자의
사용 승인·조건부 사용 결정(가이드북 6.5)은 별도 절차이며, 이 도구는 그 결정의 근거를
제공할 뿐 발급하지 않는다. 보고서 결론 박스가 같은 문장을 싣는다.

CLI 기본값 ``--fail-on warn`` 은 그대로라 CI 는 여전히 발견이 있으면 실패한다.
느슨해지는 것은 ``--fail-on block`` 을 명시한 경우뿐이다.
"""
from __future__ import annotations

import re

from .contract import BLOCK_CRITERIA as _BLOCK_CRITERIA
from .contract import CONDITIONAL_CRITERIA as _CONDITIONAL_CRITERIA
from .contract import CONTRACT_VERSION, criteria_labels, verdict_badge, verdict_label
from .schema import Decision, ScanReport

#: Electron·확장은 기본 패키지(언어·런타임 기본 제공 + 보안담당자 안전 목록)만 쓸 때만 승인할 수 있다.
UNSUPPORTED_PLATFORM_ACTION = (
    "이 구성은 승인할 수 없습니다. 기본 패키지가 아니거나 외부 CDN 에 연결하면 폐쇄망에서 동작하지 않고 구성요소를 검증하기 어려워 위험할 수 있습니다. "
    "언어·런타임 기본 기능이나 보안담당자가 안전 목록으로 지정한 패키지로 교체하고, 외부 CDN 파일은 프로젝트 안에 포함한 뒤 다시 점검하세요."
)

#: 배포를 **막는** 사유 — 정본은 `contract.BLOCK_CRITERIA`(0.8). 여기서는 이름만 다시 내보낸다(기존 import 경로 유지).
BLOCK_CRITERIA: dict[str, str] = _BLOCK_CRITERIA

EXTERNAL_EGRESS_ACTION = (
    "실증 구역은 외부와 통신하지 않는 소프트웨어만 반입합니다. 외부 호출을 제거하거나 사내 대체 서비스로 바꾸고, "
    "실증 구역 안에서 허용된 호스트라면 보안담당자가 프로파일 network_policy.allowed_hosts 에 등록한 뒤 다시 검사하세요."
)
# 사설 대역·루프백·점 없는 사내 이름·사내 전용 접미사 — 외부 목적지가 아니다. 그 밖은 전부 외부로 본다(모르면 침묵이 아니라
# 모르면 **밖**이다 — 실증 구역에서 통신이 새는 쪽이 더 위험하다). 기관은 allowed_hosts 로 예외를 적는다.
_INTERNAL_DEST_RE = re.compile(
    r"^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|::1|\[::1\]"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}|[A-Za-z0-9-]+|[A-Za-z0-9.-]+\.(?:local|internal|lan|intra|intranet|corp|home\.arpa))(?::\d+)?$",
    re.IGNORECASE,
)

#: 악성 차단의 세 종류. 막는 것은 같아도 **사람이 할 일이 다르다** — 패키지 이름이 악성으로 확정된 사람에게 할 말과,
#: 버전을 몰라 막힌 정상 패키지 사용자에게 할 말을 하나로 쓰면 뒤쪽은 PC 가 감염된 줄 알게 된다.
MAL_CONFIRMED_ACTION = (
    "패키지를 제거하고, 설치한 적이 있는 PC 는 점검(비밀값 재발급 포함)한 뒤 보안담당자에게 알리고 대체 패키지를 쓰세요."
)
MAL_UNVERIFIED_ACTION = (
    "① 공식 저장소에서 이 이름이 의도한 패키지인지 확인합니다(오타나 AI 가 지어낸 이름일 수 있습니다). "
    "② 아니면 제거하고 올바른 패키지로 바꿉니다. "
    "③ 맞으면 실제 쓸 버전을 고정(==·락파일)해 다시 점검합니다 — 지목된 버전은 쓰지 않습니다. "
    "④ 이미 설치했다면 설치된 버전을 확인하고, 지목된 버전이면 PC 를 점검합니다. "
    "판단이 어려우면 보안담당자에게 문의하세요. 정상 패키지로 확인되면 보안담당자가 안전 목록으로 지정할 수 있습니다."
)
MAL_OLD_FORMAT_ACTION = (
    "위협정보에 영향 버전이 없는 구형식이라 패키지 전체를 막았습니다. 위협정보를 다시 받은 뒤"
    "(인터넷망 `gvskb update-intel` · 폐쇄망 새 번들 반입) 다시 점검하세요."
)
_MAL_LABELS = {"unverified": "악성 권고 — 버전 미확인", "old_format": "악성 권고 — 구형식 위협정보"}
_MAL_ACTIONS = {"confirmed": MAL_CONFIRMED_ACTION, "unverified": MAL_UNVERIFIED_ACTION, "old_format": MAL_OLD_FORMAT_ACTION}


def malicious_kind(check: dict) -> str | None:
    """악성 차단의 종류 — ``confirmed`` | ``unverified`` | ``old_format``. 악성이 아니면 None.

    권고 행의 ``reason`` 은 '확정하지 못한 채 막았다'는 표시다. 하나라도 사유 없는 권고가 있으면 확정이다.
    """
    if not check.get("is_malicious_package"):
        return None
    rows = [a for a in check.get("advisories") or [] if isinstance(a, dict) and str(a.get("id") or "").startswith("MAL-")]
    if not rows or not all(a.get("reason") for a in rows):
        return "confirmed"
    return "old_format" if any(a.get("reason") == "advisory_without_versions" for a in rows) else "unverified"


def malicious_action(check: dict) -> str | None:
    """이 차단에서 사람이 할 일. 악성이 아니면 None."""
    kind = malicious_kind(check)
    return _MAL_ACTIONS[kind] if kind else None


#: 사람이 확인해야 하지만 배포를 막지는 않는 사유 — 정본은 `contract.CONDITIONAL_CRITERIA`(0.8).
CONDITIONAL_CRITERIA: dict[str, str] = _CONDITIONAL_CRITERIA


def _severities(check: dict) -> set[str]:
    """이 패키지에 붙은 취약점 등급 전부.

    ``advisories[].severity`` 와 ``max_cve`` 를 **둘 다** 본다. 실측 데이터에서는
    두 값이 일치했지만, advisory 목록이 비거나 잘린 경로에서 ``max_cve`` 에만
    등급이 남을 수 있다. 차단 판정을 한쪽 필드에만 걸면 그 경로에서 CRITICAL 이
    조용히 통과한다 — 게이트에서 가장 비싼 실패다.
    """
    out = {
        str(a.get("severity") or "").upper()
        for a in (check.get("advisories") or [])
        if isinstance(a, dict)
    }
    top = str(check.get("max_cve") or "").upper()
    if top:
        out.add(top)
    return out


def _dependency_block_reasons(report: ScanReport) -> list[dict]:
    """차단 사유를 **패키지 단위로, 근거와 함께** 모은다.

    이유를 함께 담는 것이 핵심이다. 예전 결론 박스는 *"차단 기준에 걸린 패키지가
    있습니다"* 라고만 적어, 읽는 사람이 **어떤 기준인지 알 수 없었다.**
    """
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []

    reasons: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        hits: list[str] = []
        if check.get("is_malicious_package"):
            hits.append("malicious")
        if check.get("verdict") == "registry_rejected":
            hits.append("registry_rejected")
        if check.get("verdict") == "not_found":
            hits.append("not_found")
        if check.get("in_kev"):
            hits.append("kev")
        if "CRITICAL" in _severities(check):
            hits.append("critical")
        if not hits:
            continue
        # 0.7.1 — 개발 전용 의존성(devDependencies·dev:true·dev/test 그룹·requirements-dev.txt)의 KEV·CRITICAL 은 운영 번들·서버에
        # 깔리지 않으니 배포 차단이 아니라 '빌드 PC 위험(검토)'다(조건부 dev_dependency_risk). 악성·레지스트리 거부·미존재는
        # scope 와 무관하게 차단 — 설치 훅은 빌드 PC 에서 돈다. 실측: 테스트 러너의 전이 의존성 CRITICAL 이 배포를 막았다(2026-12-05).
        if check.get("scope") == "dev" and set(hits) <= {"kev", "critical"}:
            continue
        # 36차: 미고정 패키지는 **가정한 최신판** 기준으로 판정한 것이다 — 차단은 유지하되(배포 시점에
        # 그 최신판이 설치된다) 근거를 사유에 적는다. 그래야 담당자가 "안전한 버전으로 고정"으로 풀 수 있다.
        assumed = check.get("version_resolution") == "latest-assumed"
        basis = f"(미고정 — 가정 최신판 {check.get('resolved_version') or '?'} 기준)" if assumed else ""
        kind = malicious_kind(check)
        reasons.append({
            "package": check.get("name"),
            "version": check.get("version"),
            "resolved_version": check.get("resolved_version"),
            "version_resolution": check.get("version_resolution") or ("pinned" if check.get("version") else None),
            "criteria": hits,
            "labels": [(_MAL_LABELS.get(kind, BLOCK_CRITERIA[h]) if h == "malicious" else BLOCK_CRITERIA[h]) + basis for h in hits],
            "malicious_kind": kind,
            "action": _MAL_ACTIONS.get(kind),
            "versions": sorted({str(v) for a in check.get("advisories") or [] if isinstance(a, dict) for v in a.get("versions") or []})[:6] if kind == "unverified" else [],
            "recommended_version": check.get("recommended_version"),
            "upgrade_plan": check.get("upgrade_plan"),
            "latest_version": (check.get("registry_metadata") or {}).get("latest_version"),
        })
    return reasons


def _eol_components(report: ScanReport) -> list[dict]:
    """보안지원이 끝난 운영 의존성 ``[{name, version, product, cycle, eol_date}]`` — 조건부 사유 `eol_component` 의 근거."""
    from .report import _dep_audits, _dep_merged_components

    rows: list[dict] = []
    for comp in _dep_merged_components(_dep_audits(report)):
        check = comp.get("check") or {}
        info = check.get("eol") or {}
        if info.get("status") != "ended" or check.get("scope") == "dev":
            continue
        rows.append({"name": check.get("name"), "version": check.get("version") or check.get("resolved_version"),
                     "product": info.get("product"), "cycle": info.get("cycle"), "eol_date": info.get("eol_date"),
                     "latest": info.get("latest")})
    return rows


def _dev_dependency_risks(report: ScanReport) -> list[dict]:
    """개발 전용 의존성 중 KEV·CRITICAL 에 걸린 컴포넌트 — 차단이 아니라 조건부 사유 `dev_dependency_risk` 의 근거."""
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []
    rows: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        if check.get("scope") != "dev":
            continue
        if check.get("is_malicious_package") or check.get("verdict") in ("registry_rejected", "not_found"):
            continue                                   # 이쪽은 차단 사유로 그대로 간다
        labels = []
        if check.get("in_kev"):
            labels.append(BLOCK_CRITERIA["kev"])
        if "CRITICAL" in _severities(check):
            labels.append(BLOCK_CRITERIA["critical"])
        if not labels:
            continue
        rows.append({"name": check.get("name"), "version": check.get("version"), "labels": labels,
                     "recommended_version": check.get("recommended_version"),
                     "latest_version": (check.get("registry_metadata") or {}).get("latest_version")})
    return rows


def _platform_block_reasons(report: ScanReport) -> list[dict]:
    """Electron·브라우저 확장·VS Code 확장 중 기본 패키지 밖을 쓰거나 외부 CDN 에 연결하는 것.

    기본 패키지만 쓰면 형태만으로 막지 않는다. 안전 목록에 지정된 패키지는 기본 패키지로 본다.
    """
    from .tools.check_package import _approved_packages, _mal_name_key

    approved = _approved_packages()
    cdn = sorted({str(c.target) for c in getattr(report, "external_surface", None) or []
                  if getattr(c, "category", "") == "cdn" and getattr(c, "context", "runtime") == "runtime"})
    seen: dict[str, dict] = {}
    for item in getattr(report, "unsupported_platforms", None) or []:
        packages = [p for p in item.get("packages") or [] if _mal_name_key(str(p), "npm") not in approved]
        if not packages and not cdn:
            continue
        label = str(item.get("label") or item.get("kind") or "")
        row = seen.setdefault(label, {
            "package": label, "version": None, "resolved_version": None, "version_resolution": None,
            "criteria": ["unsupported_platform"], "labels": [BLOCK_CRITERIA["unsupported_platform"]],
            "malicious_kind": None, "action": UNSUPPORTED_PLATFORM_ACTION, "versions": [],
            "recommended_version": None, "latest_version": None, "files": [], "packages": [], "cdn": cdn,
        })
        row["packages"] = sorted({*row["packages"], *packages})
        if item.get("file") and item["file"] not in row["files"]:
            row["files"].append(item["file"])
    return list(seen.values())


def _network_deny_policy(report: ScanReport) -> dict | None:
    """적용된 프로파일의 network_policy 가 외부 목적지를 거부(deny)하는가 — 그렇다면 그 정책 dict, 아니면 None.

    프로파일을 못 찾았으면(resolved=False) 정책도 없다 — 요청한 이름만 보고 차단하지 않는다(판정 근거를 틀리게 말하지 않는다).
    """
    from .profiles import load_profile

    pid = str(getattr(report, "profile", "") or "")
    if not pid:
        return None
    spec = load_profile(pid)
    if not spec.resolved:
        return None
    policy = spec.network_policy or {}
    if str(policy.get("external_destinations") or "").strip().lower() != "deny":
        return None
    return policy


def is_internal_destination(host: str, allowed_hosts: set[str] | None = None) -> bool:
    """실증 구역 안의 목적지인가 — 사설 대역·루프백·점 없는 사내 이름·사내 접미사·기관 허용 호스트."""
    h = str(host or "").strip().lower()
    if not h:
        return True
    if allowed_hosts and (h in allowed_hosts or h.split(":")[0] in allowed_hosts):
        return True
    return bool(_INTERNAL_DEST_RE.match(h))


def _egress_destinations(report: ScanReport) -> tuple[list[dict], list[dict], dict | None]:
    """(실행 중 외부 목적지, 빌드·설치 시점 외부 목적지, 정책). 정책이 deny 가 아니면 ([], [], None).

    api·resource 만 본다(package 는 설치된 플러그인 이름이라 통신 목적지가 아니다). test·comment·data-table 문맥은
    실행 중 통신이 아니라 세지 않는다.
    """
    policy = _network_deny_policy(report)
    if policy is None:
        return [], [], None
    allowed = {str(h).strip().lower() for h in (policy.get("allowed_hosts") or []) if str(h).strip()}
    ai_judged = _ai_deny_policy(report) is not None
    runtime: dict[str, dict] = {}
    build: dict[str, dict] = {}
    for c in getattr(report, "external_surface", None) or []:
        if getattr(c, "kind", "") == "package":
            continue
        # 0.9 — SDK 호출 모양으로 **추정**한 AI 목적지는 주소가 아니다. 같은 파일에 내부 base_url 이 있으면 자체 구축 AI 라
        # 외부 통신으로 분류하지 않는다. 실증에서 내부 AI 서버가 차단됐던 사례다. 내부 base_url 이
        # 없어도 외부 AI 정책(ai_policy deny)이 있으면 그쪽이 '목적지 미확인(조건부)'으로 판단한다 — 같은 추정으로 두 번 막지 않는다.
        if getattr(c, "inferred", False) and not getattr(c, "sdk_default_endpoint", False) and (
                getattr(c, "internal_base_url", False) or (ai_judged and getattr(c, "category", "") == "ai")):
            continue
        target = str(getattr(c, "target", "") or "")
        if is_internal_destination(target, allowed):
            continue
        ctx = getattr(c, "context", "runtime")
        bucket = runtime if ctx == "runtime" else (build if ctx == "doc-or-installer" else None)
        if bucket is None:
            continue
        row = bucket.setdefault(target.lower(), {
            "target": target, "category": getattr(c, "category", "other"), "region": getattr(c, "region", None),
            "operator": getattr(c, "operator", None), "locations": [], "call_count": 0, "data_summary": getattr(c, "data_summary", ""),
        })
        loc = getattr(c, "location", "")
        if loc and loc not in row["locations"] and len(row["locations"]) < 5:
            row["locations"].append(loc)
        row["call_count"] += int(getattr(c, "call_count", 1) or 1)
    return list(runtime.values()), list(build.values()), policy


EXTERNAL_AI_ACTION = (
    "행정망(내부망)에서는 외부 생성형 AI 서비스·API 를 호출할 수 없습니다(보안성검토 결과 — 외부 AI 연계 제한). "
    "기관 자체 구축 AI 로 바꾸거나(내부 주소 base_url), 그 호스트를 보안담당자가 프로파일 ai_policy.allowed_hosts 에 등록한 뒤 다시 검사하세요."
)


def _ai_deny_policy(report: ScanReport) -> dict | None:
    """프로파일이 ``ai_policy.external_ai: deny`` 면 그 정책(dict), 아니면 None. 프로파일을 못 찾았으면 None."""
    from .profiles import load_profile

    pid = str(getattr(report, "profile", "") or "")
    if not pid:
        return None
    spec = load_profile(pid)
    if not spec.resolved:
        return None
    policy = getattr(spec, "ai_policy", None) or {}
    if str(policy.get("external_ai") or "").strip().lower() != "deny":
        return None
    allowed = {str(h).strip().lower() for h in (policy.get("allowed_hosts") or []) if str(h).strip()}
    allowed |= {str(h).strip().lower() for h in ((spec.network_policy or {}).get("allowed_hosts") or []) if str(h).strip()}
    return {"external_ai": "deny", "allowed_hosts": sorted(allowed)}


def external_ai_destinations(report: ScanReport, allowed_hosts: set[str] | None = None) -> dict:
    """실행 중 외부 AI 목적지를 근거 세기별로 가른다 — 정책과 무관한 **사실**(보안성검토 결과표도 이것을 쓴다).

    ``external``: 주소 리터럴로 확인한 외부 AI 호스트 · ``unverified``: 주소 없이 SDK 호출 모양으로 추정(내부 base_url 없음) ·
    ``self_hosted``: SDK 추정이지만 같은 파일에 내부 base_url(자체 구축 AI) · ``sdk_packages``: AI SDK 의존성 이름.
    """
    allowed = allowed_hosts or set()
    external: dict[str, dict] = {}
    unverified: dict[str, dict] = {}
    self_hosted: dict[str, dict] = {}
    for c in getattr(report, "external_surface", None) or []:
        if getattr(c, "category", "") != "ai" or getattr(c, "kind", "") == "package":
            continue
        if getattr(c, "context", "runtime") != "runtime":
            continue
        target = str(getattr(c, "target", "") or "")
        if is_internal_destination(target, allowed):
            continue
        if getattr(c, "inferred", False) and not getattr(c, "sdk_default_endpoint", False):
            bucket = self_hosted if getattr(c, "internal_base_url", False) else unverified
        else:
            # 주소 리터럴, 또는 SDK 기본 목적지(Google GenAI·Cohere SDK import + 주소 변경 설정 없음) — 외부로 본다.
            bucket = external
        row = bucket.setdefault(target.lower(), {"target": target, "region": getattr(c, "region", None),
                                                 "operator": getattr(c, "operator", None), "locations": []})
        loc = getattr(c, "location", "")
        if loc and loc not in row["locations"] and len(row["locations"]) < 5:
            row["locations"].append(loc)
    packages = sorted({str(getattr(c, "target", "")) for c in (getattr(report, "external_surface", None) or [])
                       if getattr(c, "kind", "") == "package" and getattr(c, "category", "") == "ai"})
    return {"external": list(external.values()), "unverified": list(unverified.values()),
            "self_hosted": list(self_hosted.values()), "sdk_packages": packages}


def _external_ai(report: ScanReport) -> tuple[list[dict], bool, dict | None]:
    """(차단 사유 행, 조건부 external_ai_unverified 여부, 게이트에 싣는 요약). 정책이 deny 가 아니면 ([], False, None)."""
    policy = _ai_deny_policy(report)
    if policy is None:
        return [], False, None
    dest = external_ai_destinations(report, set(policy["allowed_hosts"]))
    unverified = bool(dest["unverified"]) or (bool(dest["sdk_packages"]) and not dest["external"] and not dest["self_hosted"])
    info = {"policy": "deny", **dest}
    if not dest["external"]:
        return [], unverified, info
    foreign = sum(1 for d in dest["external"] if d.get("region") == "국외")
    label = f"외부 생성형 AI 연계 — 목적지 {len(dest['external'])}개(국외 {foreign})"
    row = {
        "package": "외부 생성형 AI 연계", "version": None, "resolved_version": None, "version_resolution": None,
        "criteria": ["external_ai"], "labels": [label], "malicious_kind": None,
        "action": EXTERNAL_AI_ACTION, "versions": [], "recommended_version": None, "latest_version": None,
        "destinations": dest["external"], "foreign_count": foreign,
        "profile": str(getattr(report, "profile", "") or ""),
    }
    return [row], unverified, info


def _egress_block_reasons(report: ScanReport) -> list[dict]:
    """실증 진입 프로파일에서 실행 중 외부 목적지가 있으면 차단 사유 한 줄(목적지 표 포함)."""
    runtime, _build, policy = _egress_destinations(report)
    if not runtime:
        return []
    foreign = sum(1 for d in runtime if d.get("region") == "국외")
    label = f"실증 진입 불가 — 외부 통신 목적지 {len(runtime)}개(국외 {foreign})"
    return [{
        "package": "외부 통신 목적지", "version": None, "resolved_version": None, "version_resolution": None,
        "criteria": ["external_egress"], "labels": [label], "malicious_kind": None,
        "action": EXTERNAL_EGRESS_ACTION, "versions": [], "recommended_version": None, "latest_version": None,
        "destinations": runtime, "foreign_count": foreign,
        "profile": str(getattr(report, "profile", "") or ""),
    }]


def _trust_signal_packages(report: ScanReport) -> list[dict]:
    """41차 — 신뢰 신호가 붙은 패키지 ``[{name, version, signals:[key]}]``. 조건부 사유 ``trust`` 의 근거."""
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []
    out: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        signals = (check.get("registry_metadata") or {}).get("trust_signals") or []
        keys = [str(s.get("key")) for s in signals if isinstance(s, dict) and s.get("key")]
        if keys:
            out.append({"name": check.get("name"), "version": check.get("version"), "signals": keys,
                        "provenance": (check.get("registry_metadata") or {}).get("provenance")})
    return out


def _has_dep_verdict(report: ScanReport, verdict: str) -> bool:
    """의존성 컴포넌트 중 해당 판정이 하나라도 있는가."""
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return False
    return any(
        (comp.get("check") or {}).get("verdict") == verdict
        for comp in _dep_merged_components(audits)
    )


def _has_cooldown_hold(report: ScanReport) -> bool:
    """발행 직후 버전 보류가 있는가.

    `CONDITIONAL_CRITERIA` 에 이름만 올려 두고 아무도 계산하지 않으면 **죽은
    기준**이 된다 — 이 프로젝트가 죽은 검증기로 한 번 겪은 일이다.
    """
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return False
    return any(
        (comp.get("check") or {}).get("verdict") == "cooldown_hold"
        for comp in _dep_merged_components(audits)
    )


def _license_review_packages(report: ScanReport) -> list[dict]:
    """라이선스 검토가 필요한 컴포넌트 — [{'name','version','license'}].

    실측(2026-10-13 실측 사례): ultralytics AGPL-3.0 이 `license_verdict=review_required` 로
    표에는 ⚠ 로 찍히는데 **종합 판정 사유에는 없어**, 취약 패키지와 소스 발견만 해소하면
    '승인'이 났다. 배포 뒤 라이선스 문제는 보안 사고만큼 되돌리기 어렵다.
    """
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []
    out: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        if check.get("license_verdict") != "review_required":
            continue
        out.append({
            "name": check.get("name"), "version": check.get("version"),
            "license": (check.get("registry_metadata") or {}).get("license"),
        })
    return out


def _malicious_possible_packages(report: ScanReport) -> list[dict]:
    """악성 권고가 있으나 설치본 해당 여부를 판정하지 못한 컴포넌트 — [{'name','version','advisories','versions'}]."""
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []
    out: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        rows = check.get("malicious_possible") or []
        if not rows or check.get("is_malicious_package"):
            continue
        out.append({
            "name": check.get("name"), "version": check.get("version"),
            "advisories": [r.get("id") for r in rows],
            "versions": sorted({v for r in rows for v in r.get("versions") or []})[:10],
        })
    return out


def _dependency_truncated(report: ScanReport) -> int:
    """상한에 걸려 **아예 보지 않은** 패키지 수 — 보지 않은 것은 승인 근거가 아니다."""
    from .report import _dep_audits

    return sum(int(a.get("truncated_count") or 0) for a in _dep_audits(report))


def _unpinned_packages(report: ScanReport) -> list[dict]:
    """버전 미고정으로 **최신판을 가정해** 조회한 컴포넌트 — [{'name','resolved_version'}].

    `version_resolution == "latest-assumed"` 는 "requirements 에 버전이 없어 최신판 X 로 조회했다"는
    뜻이다. 실측(2026-10-15 챗봇 requirements.txt 18개 전부 미고정): 최신판에 취약점이 없으면
    게이트가 '승인'을 냈다. 설치 시점에 다른 버전이 들어올 수 있으니 사람이 봐야 한다.
    """
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return []
    out: list[dict] = []
    for comp in _dep_merged_components(audits):
        check = comp.get("check") or {}
        if check.get("version_resolution") not in ("latest-assumed", "unresolved"):
            continue
        out.append({
            "name": check.get("name"),
            "resolved_version": check.get("resolved_version"),
            "version_resolution": check.get("version_resolution"),
        })
    return out


def _assumed_vulnerable_count(report: ScanReport) -> int:
    """취약·악성으로 집계된 컴포넌트 중 **가정 최신판** 기준인 것의 수."""
    from .report import _dep_audits, _dep_merged_components

    audits = _dep_audits(report)
    if not audits:
        return 0
    return sum(
        1 for comp in _dep_merged_components(audits)
        if (c := comp.get("check") or {}).get("version_resolution") == "latest-assumed"
        and (c.get("is_malicious_package") or c.get("vulnerability_count"))
    )


def _exposure_counts(report: ScanReport) -> dict:
    """조건부라도 **조용히 넘어가면 안 되는 것**을 따로 센다.

    노출된 키는 코드에서 지우는 것만으로 끝나지 않는다 — Git 이력에 남으므로
    **반드시 재발급**해야 한다. 개인정보는 제거와 유출 신고가 따른다.
    조치의 종류가 다르므로 두 값을 나눠 센다.
    """
    secret = pii = secret_att = pii_att = 0
    for f in report.findings:
        if f.suppressed:
            continue
        # 도구가 스스로 낮춘 것(테스트 경로·안내문·문자열·룰 문서)은 "재발급하라"고
        # 말할 근거가 약하다 — "비밀값 129건 재발급" 중 98건이 그랬다(실측 2026-08-29).
        # 총량은 그대로 두고 살아 있는 것과 낮춘 것을 갈라 센다.
        attenuated = bool(f.severity_adjusted)
        if f.category == "secret-scanning":
            secret += 1
            secret_att += attenuated
        elif f.category == "privacy-public-sector":
            pii += 1
            pii_att += attenuated
    return {
        "secret": secret, "pii": pii,
        "secret_live": secret - secret_att, "secret_attenuated": secret_att,
        "pii_live": pii - pii_att, "pii_attenuated": pii_att,
    }


def attach_gate(report: ScanReport) -> ScanReport:
    """저장·반환 직전에 게이트 판정을 보고서 안에 새긴다.

    의존성 감사는 스캔이 끝난 뒤 붙으므로 **가장 마지막**에 불러야 한다. JSON 을
    읽는 쪽이 ``summary.blocked``(소스 기준)가 아니라 이 값을 보게 하기 위한 것.
    """
    report.gate = gate_status(report)
    if report.coverage and "source_missing" in report.gate["conditional_criteria"] and report.coverage.complete:
        report.coverage.complete = False
        report.coverage.issues.append(dict(kind="no_source", file="점검 범위",
                                           message=report.gate["coverage_gap"]))
        report.coverage.issue_count += 1
        report.gate = gate_status(report)
    # 서식 v1.2 8개 항목 결과표도 같은 시점(의존성 감사·게이트가 붙은 뒤)에 새긴다 — CLI·MCP 모든 경로가 여기를 지난다.
    from .form_v12 import attach_form_v12
    attach_form_v12(report)
    # 0.9 — 보안성검토 결과 필수 준수사항 8개 결과표. 서식 결과표(form_v12)를 재료로 쓰므로 그 뒤에 붙인다.
    from .nis_items import attach_nis_items
    attach_nis_items(report)
    return report


_REVIEW_PREFIX = " 검토 이유 — "


def action_message(gate: dict) -> str:
    """Render shared policy and review details once, keeping both contract fields intact."""
    reason = gate["reason"]
    action, marker, detail = gate["deployment_reason"].partition(_REVIEW_PREFIX)
    parts = [reason]
    if action and action not in reason:
        parts.append(action)
    if marker and marker + detail not in reason:
        parts.append(marker.lstrip() + detail)
    return " ".join(parts)


def gate_status(report: ScanReport) -> dict:
    """이 결과의 게이트 판정 — 차단 / 조건부 승인 / 승인.

    반환::

        {
          "verdict": "blocked" | "conditional" | "approved" | "undetermined",
          "blocked": bool,                 # verdict == "blocked"
          "conditional": bool,             # verdict == "conditional"
          "requires_action": bool,         # 차단·조건부·판정 불가 — 할 일이 남았는가
          "complete": bool,                # 검사 범위 온전(상한 결손·필수 엔진 미가동 없음)
          "block_reasons": [ {package, version, criteria, labels, ...} ],
          "conditional_criteria": [str],   # 왜 조건부인가
          "criteria_labels": {str: str},   # 0.8 — 사유 키 → 문구(contract.CONDITIONAL_CRITERIA)
          "verdict_label": str, "verdict_badge": str, "contract_version": str,  # 0.8 — 판정 문구 정본
          "exposure": {"secret": int, "pii": int},
          "blocked_source": bool,          # 소스에 block 등급 발견이 있는가(사실)
          "blocked_dependency": bool,      # 의존성이 차단 기준에 걸렸는가
          "source_block_count": int,
          "dependency_vulnerable": int,
          "dependency_unchecked": int,
          "unpinned": [ {name, resolved_version, version_resolution} ],  # 미고정(latest-assumed·unresolved)
          "dependency_vulnerable_assumed": int,   # 취약 집계 중 가정 최신판 기준인 수
          "reason": str,                   # 사람이 읽는 한 줄
        }
    """
    from .inspection_scope import project_scope
    from .report import _dep_risk       # 순환 import 회피 — 표시 계층의 집계를 재사용

    block_count = sum(
        1 for f in report.findings
        if f.decision == Decision.block and not f.suppressed
    )
    has_source_block = bool(block_count) or bool(report.summary.blocked)
    vuln, unchecked, not_found, _audit_flag = _dep_risk(report)

    dependency_block_reasons = _dependency_block_reasons(report)
    egress_block_reasons = _egress_block_reasons(report)
    ai_block_reasons, ai_unverified, ai_info = _external_ai(report)
    block_reasons = dependency_block_reasons + _platform_block_reasons(report) + egress_block_reasons + ai_block_reasons
    blocked = bool(block_reasons)

    conditional_criteria: list[str] = []
    # 0.7.0 — 실증 진입 프로파일: 빌드·설치 시점 외부 주소는 조건부(폐쇄망 빌드 가능 여부 확인).
    _runtime_egress, build_egress, _egress_policy = _egress_destinations(report)
    if build_egress:
        conditional_criteria.append("external_egress_build")
    # 0.9 — 행정망 프로파일: 외부 AI 를 SDK 모양으로만 확인(주소 없음)했거나 AI SDK 의존성만 있음 → 사람이 base_url 을 본다.
    if ai_unverified:
        conditional_criteria.append("external_ai_unverified")
    if vuln:
        conditional_criteria.append("vulnerable")
    if _has_cooldown_hold(report):
        conditional_criteria.append("cooldown")
    if unchecked:
        conditional_criteria.append("unchecked")
    if _has_dep_verdict(report, "suspicious_name"):
        conditional_criteria.append("suspicious_name")
    if _has_dep_verdict(report, "version_not_found"):
        conditional_criteria.append("version_not_found")
    if report.summary.finding_count:
        conditional_criteria.append("source")
    exceptions = report.suppression_summary or {}
    if any(exceptions.get(k) for k in ("applied", "inline_ignored", "invalid", "unbound")) or any(
        finding.suppressed for finding in report.findings
    ):
        conditional_criteria.append("exceptions_review")
    license_review = _license_review_packages(report)
    if license_review:
        conditional_criteria.append("license")
    unpinned = _unpinned_packages(report)
    if unpinned:
        conditional_criteria.append("unpinned")
    malicious_possible = _malicious_possible_packages(report)
    if malicious_possible:
        conditional_criteria.append("malicious_possible")
    dependency_truncated = _dependency_truncated(report)
    if dependency_truncated:
        conditional_criteria.append("dependency_truncated")
    trust_signals = _trust_signal_packages(report)
    if trust_signals:
        conditional_criteria.append("trust")
    dev_dependency_risks = _dev_dependency_risks(report)
    if dev_dependency_risks:
        conditional_criteria.append("dev_dependency_risk")
    # 0.9 P3 — 보안지원이 끝난 프레임워크·라이브러리(운영 의존성). 개발 전용은 빌드 PC 몫이라 세지 않는다.
    eol_components = _eol_components(report)
    if eol_components:
        conditional_criteria.append("eol_component")

    exposure = _exposure_counts(report)
    # 검사 범위 결손 — 실행 소스가 크기·수 상한에 걸려 빠졌다. 실측(2026-09-16):
    # 유일한 서버 파일 `server.js` 가 빠졌는데 판정은 '조건부'였고 아무도 몰랐다.
    # 빠진 채로는 **승인을 내리지 않는다**: 다른 사유가 없으면 판정 불가, 있으면
    # 조건부에 `coverage` 사유를 더한다. 차단은 차단이다.
    from .project_policy import deployment, scope_basis
    coverage_gap = _coverage_gap(report)
    required_gap = _coverage_gap(report, mandatory=True)
    partial, no_source, restriction = deployment(report, _dependency_audited(report), required_gap)
    if no_source:
        if not any(i.get("kind") == "no_source" for i in report.coverage.issues):
            coverage_gap = " · ".join(x for x in (no_source, coverage_gap) if x)
        conditional_criteria.append("source_missing")
    if partial:
        conditional_criteria.append("unsupported_scope")
    if restriction:
        conditional_criteria.append("language_policy")
    if coverage_gap and (not partial or required_gap):
        conditional_criteria.append("coverage")
    # 46차 — 위협정보(인텔) 상태. 패키지 검사가 기본이 되면서 게이트는 "캐시가 없어 못 봤다"와
    # "봤는데 깨끗하다"를 구분해야 한다. 로컬 모드에서만 판정에 올린다 — 온라인 모드는 OSV
    # 실시간 조회가 1차 근거라 캐시 상태는 보조(배너)다. 오래됨은 조건부, 없음은 판정 불가.
    intel_gap, intel = _intel_gap(report)
    if intel_gap == "stale":
        conditional_criteria.append("intel_stale")
    # 0.7.0 — 서명 없는 번들에서(명시 예외로) 받은 위협정보로 패키지를 판정했다. 출처가 증명되지 않은 목록으로
    # '깨끗하다'를 말할 수 없으니 조건부다(독 넣기 — 항목을 지운 번들은 해시가 맞아도 서명만이 잡는다).
    intel_unsigned = _intel_unsigned(report, intel)
    if intel_unsigned:
        conditional_criteria.append("intel_unsigned")
    intel_old_format = bool(
        (getattr(report, "dependency_check", None) or {}).get("packages_parsed") and intel.get("mal_old_format"))
    if intel_old_format:
        conditional_criteria.append("intel_old_format")
    # 소스를 한 건도 보지 못했으면 '안전'이 아니라 '판정 불가'다. 다만 의존성 파일만 든 폴더(하네스가
    # 설치 전에 `requirements.txt` 하나만 두고 검사한다)는 의존성 감사가 패키지를 실제로 대조했으면 그 결과로
    # 판정한다 — 실측(2026-11-29): `package-lock.json` 은 JSON 이라 소스 검사 대상에 들어가 판정이 났지만,
    # 같은 깨끗한 목록을 `requirements.txt` 로 주면 소스 0개라 판정 불가였다.
    undetermined = (
        not blocked
        and not report.scanned_files
        and not _dependency_audited(report)
        and report.summary.finding_count == 0
        and not vuln
        and not unchecked
    ) or (
        not blocked
        and coverage_gap
        and conditional_criteria == ["coverage"]
    ) or (
        # 위협정보가 없으면 패키지 검사 전체가 수행되지 않은 것이다 — 소스가 깨끗해도
        # 이 결과로 '통과'를 말할 수 없다(사용자 결정 2026-11-02).
        not blocked
        and intel_gap == "missing"
    )

    if blocked:
        verdict = "blocked"
    elif undetermined or (coverage_gap and not partial):
        verdict = "undetermined"
    elif conditional_criteria:
        verdict = "conditional"
    else:
        verdict = "approved"

    hold = bool(coverage_gap or restriction or verdict in {"blocked", "undetermined"})
    if restriction:
        deploy_reason = restriction
    elif coverage_gap:
        deploy_reason = "배포 보류 · 검사 누락과 별도 확인 사항을 해소한 뒤 재점검하세요."
    elif verdict == "blocked":
        deploy_reason = "차단 사유를 해소하세요."
    elif verdict == "conditional":
        deploy_reason = "담당자 검토와 조치 근거 확인이 필요합니다."
    else:
        deploy_reason = "점검 범위에 한정된 결과입니다. 기관 승인 절차를 따르세요."
    if not hold and not conditional_criteria and project_scope(report) != "project":
        deploy_reason = "사업 전체의 배포 판단은 보류합니다. 실행 소스와 배포 설정을 포함한 프로젝트 폴더를 점검하세요."
    detail = ""
    if verdict == "conditional":
        reasons = list(dict.fromkeys(criteria_labels(conditional_criteria).values()))
        if reasons:
            detail = _REVIEW_PREFIX + " · ".join(reasons)
    return {
        "deployment_hold": hold or verdict == "conditional" or project_scope(report) != "project",
        "deployment_reason": deploy_reason + detail + ((" " + no_source) if no_source else ""),
        "verdict": verdict,
        # 0.8 — 판정 문구는 체커가 낸다(contract.VERDICTS). 포털·하네스는 이 값을 쓰고 자기 표를 두지 않는다.
        "verdict_label": verdict_label(verdict),
        "verdict_badge": verdict_badge(verdict),
        "contract_version": CONTRACT_VERSION,
        "blocked": verdict == "blocked",
        "conditional": verdict == "conditional",
        # 판정 불가도 '할 일이 남았다' — 검사되지 않은 것은 안전한 것이 아니다(35차).
        "requires_action": verdict in ("blocked", "conditional", "undetermined"),
        # 검사 범위가 온전했는가 — 상한 결손도, 필수 엔진 미가동도 없었다.
        "complete": not coverage_gap and verdict != "undetermined",
        "scope": project_scope(report),
        "block_reasons": block_reasons,
        "conditional_criteria": conditional_criteria,
        # 0.8 — 조건부 사유 키 → 문구(모르는 키는 키 그대로). 소비자가 사유 문구를 자기 코드에 적지 않게 한다.
        "criteria_labels": criteria_labels(conditional_criteria),
        "exposure": exposure,
        # 아래 둘은 **사실 보고**다. `blocked_source` 는 더 이상 배포를 막지
        # 않지만(소스는 보조), 자기 정책으로 막고 싶은 소비자를 위해 남긴다.
        "blocked_source": has_source_block,
        "blocked_dependency": bool(dependency_block_reasons),
        "source_block_count": block_count,
        "confirmed_review_count": sum(1 for f in report.findings if
                                      f.confidence == "confirmed" and f.decision == Decision.block),
        "dependency_vulnerable": vuln,
        "dependency_unchecked": unchecked,
        "dependency_not_found": not_found,
        "coverage_gap": coverage_gap,
        # 46차 — 패키지 검사 모드와 위협정보 공백("" | "stale" | "missing"). 포털·하네스가
        # "판정 불가가 왜 났는지"를 키로 읽을 수 있게 한다.
        "dependency_check_mode": ((getattr(report, "dependency_check", None) or {}).get("mode")),
        "intel_gap": intel_gap,
        "license_review": license_review,
        "unpinned": unpinned,
        "malicious_possible": malicious_possible,
        "dependency_truncated": dependency_truncated,
        # 41차 — 신뢰 신호가 붙은 패키지(조건부 사유 `trust` 의 근거). 포털은 키를 모르면 표시만 한다.
        "trust_signals": trust_signals,
        # 0.7.1 — 개발 전용 의존성의 KEV·CRITICAL(조건부 사유 `dev_dependency_risk` 의 근거) — 빌드 PC 위험, 배포 차단 아님.
        "dev_dependency_risks": dev_dependency_risks,
        # 0.9 P3 — 보안지원이 끝난 운영 의존성(조건부 사유 `eol_component` 의 근거).
        "eol_components": eol_components,
        # 가정 최신판 기준으로 취약 판정된 미고정 컴포넌트 수 — `dependency_vulnerable` 에 포함돼 있다.
        "dependency_vulnerable_assumed": _assumed_vulnerable_count(report),
        # 0.7.0 — 실증 진입 프로파일의 외부 목적지(정책이 deny 일 때만 채워진다). runtime 은 차단 사유, build 는 조건부.
        "external_egress": ({"policy": "deny", "runtime": _runtime_egress, "build": build_egress}
                            if _egress_policy is not None else None),
        # 0.9 — 행정망 프로파일의 외부 AI 목적지(정책이 deny 일 때만). external=차단 근거, unverified=조건부, self_hosted=허용.
        "external_ai": ai_info,
        "reason": _reason(verdict, block_reasons, conditional_criteria, exposure,
                          block_count, vuln, unchecked,
                          scope_basis(report) if partial and verdict=="conditional" else coverage_gap,
                          license_review=len(license_review), unpinned=len(unpinned),
                          malicious_possible=len(malicious_possible),
                          trust=len(trust_signals), intel_gap=intel_gap, intel=intel,
                          dependency_truncated=dependency_truncated, intel_old_format=intel_old_format,
                          intel_unsigned=intel_unsigned, egress_build=len(build_egress),
                          ai_unverified=ai_unverified, eol_component=len(eol_components),
                          dev_dependency_risk=len(dev_dependency_risks),
                          review_scope=partial, source_missing=bool(no_source),
                          syntax=bool(report.coverage and any(i.get("kind") in ("syntax","parse","parser","version")
                                                              for i in report.coverage.issues)))
                  + ("" if partial else detail) + (" " + restriction if restriction else ""),
    }


def _dependency_audited(report: ScanReport) -> bool:
    """의존성 감사가 패키지를 하나 이상 실제로 대조했는가 — 감사 항목이 있고 그중 대조한 패키지가 있다.

    매니페스트가 비었거나(파싱 0) 감사가 붙지 않았으면 False — 그때는 소스 0개 규칙대로 판정 불가다.
    대조하지 못한 패키지(unchecked)·잘림·위협정보 공백은 이 함수가 아니라 각자의 조건부·판정 불가 사유가 맡는다.
    """
    da = getattr(report, "dependency_audit", None)
    if not isinstance(da, dict):
        return False
    audits = da.get("audits") if isinstance(da.get("audits"), list) else [da]
    for a in audits:
        if not isinstance(a, dict):
            continue
        checked = a.get("checked_count")
        if isinstance(checked, int) and checked > 0:
            return True
        if any(isinstance(c, dict) and c.get("checked") for c in (a.get("checks") or [])):
            return True
    return False


def _intel_gap(report: ScanReport) -> tuple[str, dict]:
    """(위협정보 공백, 상태 dict) — 공백은 "" | "stale" | "missing".

    로컬 모드이고 **실제로 파싱된 패키지가 있을 때만** 공백이다. 매니페스트가 없는 정적
    페이지 프로젝트는 위협정보가 없어도 잃은 것이 없다. 구버전 JSON(``dependency_check``
    없음)은 공백 없음 — 예전 판정을 지금 기준으로 뒤집지 않는다.
    """
    dc = getattr(report, "dependency_check", None) or {}
    intel = dict(dc.get("intel") or {})
    if dc.get("mode") != "local" or not dc.get("packages_parsed"):
        return "", intel
    state = str(intel.get("state") or "")
    return (state if state in ("stale", "missing") else ""), intel


def _intel_unsigned(report: ScanReport, intel: dict) -> list[str]:
    """서명 없는 번들에서 받은 필수 위협정보 소스 — 로컬 모드이고 패키지를 실제로 봤을 때만. 없으면 [].

    구버전 JSON(``unsigned`` 키 없음)은 빈 목록 — 예전 판정을 지금 기준으로 뒤집지 않는다.
    """
    dc = getattr(report, "dependency_check", None) or {}
    if dc.get("mode") != "local" or not dc.get("packages_parsed"):
        return []
    raw = intel.get("unsigned")
    if not isinstance(raw, list):
        return []
    return [str(s) for s in raw if s]


def _engine_gap(report: ScanReport) -> str:
    """필수 엔진 중 돌지 못한 것 — "python-ast 미가동(사유)". 없으면 빈 문자열.

    `ScanEngines.required` 의 주석은 "required 에 있는 엔진이 failed·unavailable 이면 소비자는
    통과로 읽으면 안 된다"고 적었는데, 정작 이 게이트가 그 값을 읽지 않았다(실측 2026-10-15:
    python-ast 가 중단된 Python 프로젝트가 regex 만 돌고 '승인'). 포털은 자체로 incomplete 를
    냈지만 CLI·MCP·JSON 소비자는 승인으로 읽었다. 체커 자신의 판정이 그 규칙을 지킨다.
    """
    eng = getattr(report, "engines", None)
    if eng is None:
        return ""
    required = set(getattr(eng, "required", None) or [])
    if not required:
        return ""
    down: dict[str, str] = {}
    for item in list(getattr(eng, "failed", None) or []) + list(getattr(eng, "unavailable", None) or []):
        name = getattr(item, "name", None) or (item.get("name") if isinstance(item, dict) else None)
        if name in required and name not in down:
            reason = getattr(item, "reason", None) or (item.get("reason") if isinstance(item, dict) else "") or ""
            down[name] = reason
    # 필수인데 used·failed·unavailable 어디에도 없다 — 돌았다는 증거가 없는 것은 돌지 않은 것으로 본다(36차).
    used = set(getattr(eng, "used", None) or [])
    for name in sorted(required - used - set(down)):
        down[name] = "상태 미기록"
    if not down:
        return ""
    return "필수 엔진 미가동 — " + ", ".join(
        f"{n}({r})" if r else n for n, r in sorted(down.items())
    )


def _coverage_gap(report: ScanReport, *, mandatory=False) -> str:
    """검사 범위 결손을 사람이 읽는 한 문장으로. 없으면 빈 문자열.

    상한 결손(파일 수·크기)과 **필수 엔진 미가동**을 함께 본다 — 둘 다 "그 범위는 판정 밖"이다.
    """
    parts: list[str] = []
    cov = getattr(report, "coverage", None)
    if cov is not None:
        oversized = getattr(cov, "oversized_source_count", 0) or 0
        if oversized:
            names = ", ".join((getattr(cov, "oversized_source_files", None) or [])[:3])
            more = f" 외 {oversized - 3}개" if oversized > 3 else ""
            parts.append(f"실행 소스 {oversized}개가 크기 상한을 넘어 검사되지 않음({names}{more})")
        if getattr(cov, "truncated", False):
            parts.append(f"파일 수 상한으로 {cov.over_limit_count}개가 검사되지 않음")
    assets = [b for b in report.vendor_bundles if b.get("external") or b.get("verified")]
    if assets:
        audit = report.dependency_audit or {}
        checked = {(c.get("vendor_bundle_path"), c.get("name"), c.get("version"))
                   for a in audit.get("audits", [audit]) for c in a.get("checks", [])
                   if c.get("checked") and c.get("vendor_bundle_path")}
        if any((b["path"], b["name"], b["version"]) not in checked for b in assets):
            parts.append("배포 라이브러리 또는 외부 스크립트 대조 미완료")
        unknown = [b for b in assets if b.get("external") and not b.get("version")]
        if unknown:
            paths = ", ".join(str(b["path"]).replace(chr(92), "/") for b in unknown[:3])
            parts.append(f"외부 스크립트 {len(unknown)}건의 패키지·버전을 확인하세요 ({paths})")
    if getattr(cov, "missing_source_count", 0) and not (
        mandatory and cov.missing_source_count == len(cov.missing_sources)
        and set(cov.missing_sources) <= {i["file"] for i in cov.issues if i["kind"] in ("restricted","partial")}
    ):
        parts.append(f"실행 파일 확인 필요 {cov.missing_source_count}개 · " + ", ".join(cov.missing_sources[:3]))
    if (report.dependency_check or {}).get("failed"):
        parts.append("패키지 검사 오류 · 검사 환경을 확인하고 다시 시도하세요")
    soft = {"partial","pending","restricted","test_syntax","dependency_review","flow_review"}
    if getattr(cov, "issues", None):
        from .project_policy import describe
        relevant = [i for i in cov.issues if i.get("kind") not in soft]
        if relevant:
            parts.extend(describe(i) for i in relevant[:5])
        if not mandatory:
            parts.extend(describe(i) for i in cov.issues[:3] if i.get("kind") in soft)
    if not mandatory and (getattr(cov, "unsupported_manifest_count", 0) or getattr(cov, "unsupported_manifests", [])):
        names = ", ".join(f"{item.get('ecosystem')} {item.get('file')}" for item in cov.unsupported_manifests[:3])
        parts.append(f"미지원 패키지 목록 {cov.unsupported_manifest_count}개 ({names})")
    for skipped in getattr(report.engines, "analysis_skips", []) or []:
        from .scanners.flow_skips import REVIEW_BOUNDARIES, review_boundary
        if review_boundary(skipped):
            if not mandatory:
                parts.append(REVIEW_BOUNDARIES[skipped.engine] + " · " + ", ".join(skipped.files[:3]))
            continue
        if skipped.reason=="parse_error" and cov and skipped.file_count==len(skipped.files) and set(
                x.replace(chr(92),"/") for x in skipped.files) <= {
                i["file"].replace(chr(92),"/") for i in cov.issues if i["kind"] in ("test_syntax","syntax","version")}:
            continue
        if skipped.engine in ("language-coverage", "configuration-coverage"):
            if cov and cov.issues and all(any(i["file"].replace(chr(92),"/")==p for i in cov.issues) for p in skipped.files):
                continue
            if mandatory:
                continue
            kind = "언어·템플릿" if skipped.engine == "language-coverage" else "배포 설정"
            parts.append(f"미지원 {kind} {skipped.file_count}개 (" + ", ".join(skipped.files[:3]) + ")")
        else:
            where = ", ".join(skipped.files[:3])
            parts.append(f"{skipped.engine} 분석 미완료 {skipped.file_count}개 ({skipped.reason}) · {where}")
    patterns = getattr(report, "pii_patterns", None) or {}
    if patterns.get("invalid") or patterns.get("truncated_files"):
        parts.append("기관 패턴 오류 또는 파일별 기록 상한 초과")
    engine_gap = _engine_gap(report)
    if engine_gap:
        parts.append(engine_gap)
    # 구조화 카운터가 비어 있어도 `coverage.complete=false` 라고 적혀 있으면 믿는다 — 계약 방어(36차).
    if not mandatory and not parts and cov is not None and getattr(cov, "complete", True) is False:
        parts.append("검사 범위 불완전(사유 미기록 — coverage.complete=false)")
    return " · ".join(parts)


def _reason(
    verdict: str,
    block_reasons: list[dict],
    conditional: list[str],
    exposure: dict,
    block_count: int,
    vuln: int,
    unchecked: int,
    coverage_gap: str = "",
    license_review: int = 0,
    unpinned: int = 0,
    malicious_possible: int = 0,
    trust: int = 0,
    intel_gap: str = "",
    intel: dict | None = None,
    dependency_truncated: int = 0,
    intel_old_format: bool = False,
    intel_unsigned: list[str] | None = None,
    egress_build: int = 0,
    dev_dependency_risk: int = 0,
    ai_unverified: bool = False,
    eol_component: int = 0,
    review_scope=False, source_missing=False, syntax=False,
) -> str:
    if verdict == "undetermined":
        if intel_gap == "missing":
            return (
                "판정 불가 — **패키지 검사를 하지 못했습니다.** 위협정보가 이 PC에 없습니다. "
                "소스 코드 검사는 끝났지만, 사용 중인 패키지가 안전한지는 확인되지 않았습니다. "
                "**이 결과를 '통과'로 쓰지 마세요.** 조치: (인터넷망) `gvskb update-intel` 실행 후 다시 검사 · "
                "(폐쇄망) 관리자가 배포한 위협정보 폴더를 `GVSKB_INTEL_DIR` 로 지정하세요."
            )
        if coverage_gap:
            how = (
                "입력 파일과 해당 위치를 수정한 뒤 다시 검사하세요." if syntax else
                "점검 대상을 확인하세요." if source_missing else
                "해당 기술을 지원하는 도구로 별도 점검한 뒤 보안담당자에게 결과를 제출하세요."
                if "미지원" in coverage_gap else
                "`gvskb doctor` 로 엔진 설치·환경을 확인하고 다시 검사하세요."
                if "필수 엔진 미가동" in coverage_gap and "상한" not in coverage_gap
                else "파일을 나누거나 `--max-file-bytes`/`--max-files` 를 올려(엔진 문제면 `gvskb doctor`) 다시 검사하세요."
            )
            return (
                f"판정 불가 — {coverage_gap.rstrip('.')}. **검사되지 않은 범위가 안전하다는 뜻이 아닙니다.** {how}"
            )
        return "판정 불가 — 검사된 파일이 0개입니다. 경로·확장자를 확인하세요."
    if verdict == "blocked":
        def _name(r: dict) -> str:
            if r.get("version"):
                return f"{r['package']} {r['version']}"
            if r.get("version_resolution") == "latest-assumed":
                return f"{r['package']}(미고정·가정 최신판 {r.get('resolved_version') or '?'})"
            return str(r["package"])
        # 0.7.0 — 실증 진입 프로파일의 외부 목적지 사유는 패키지 문장과 따로 적는다(패키지가 아니다).
        egress_rows = [r for r in block_reasons if "external_egress" in r["criteria"]]
        ai_rows = [r for r in block_reasons if "external_ai" in r["criteria"]]
        pkg_rows = [r for r in block_reasons if not {"external_egress", "external_ai"} & set(r["criteria"])]
        head = ""
        for row in ai_rows:
            dests = row.get("destinations") or []
            hosts = ", ".join(str(d.get("target")) for d in dests[:5]) + (f" 외 {len(dests) - 5}개" if len(dests) > 5 else "")
            head += f"**{row['labels'][0]} — {hosts}.** {EXTERNAL_AI_ACTION} "
        for row in egress_rows:
            dests = row.get("destinations") or []
            hosts = ", ".join(str(d.get("target")) for d in dests[:5]) + (f" 외 {len(dests) - 5}개" if len(dests) > 5 else "")
            head += (
                f"**{row['labels'][0]} — {hosts}.** 실증 구역은 실행 중 외부와 통신하지 않는 소프트웨어만 반입합니다. "
                f"{EXTERNAL_EGRESS_ACTION} "
            )
        if pkg_rows:
            names = ", ".join(_name(r) for r in pkg_rows[:3])
            labels = sorted({lab for r in pkg_rows for lab in r["labels"]})
            more = f" 외 {len(pkg_rows) - 3}종" if len(pkg_rows) > 3 else ""
            head += (
                f"배포 불가 — {' · '.join(labels)}에 해당하는 패키지가 있습니다"
                f"({names}{more}). 사유 기록으로 넘길 수 없는 등급입니다."
            )
        head = head.strip()
        for row in (r for r in block_reasons if "unsupported_platform" in r["criteria"]):
            parts = []
            if row["packages"]:
                parts.append(f"기본 패키지가 아닌 {', '.join(row['packages'][:5])}" + (f" 외 {len(row['packages']) - 5}개" if len(row["packages"]) > 5 else ""))
            if row["cdn"]:
                parts.append(f"외부 CDN {', '.join(row['cdn'][:3])}")
            head += f" **{row['package']}: {' · '.join(parts)}.**"
        if any("unsupported_platform" in r["criteria"] for r in block_reasons):
            head += f" {UNSUPPORTED_PLATFORM_ACTION}"
        # 어떻게 해야 풀리는가 — 판정과 함께 간다. 포털·CLI 가 이 문장을 그대로 보여 준다.
        for kind in ("confirmed", "unverified", "old_format"):
            rows = [r for r in block_reasons if r.get("malicious_kind") == kind]
            if not rows:
                continue
            who = ", ".join(str(r["package"]) for r in rows[:3])
            if kind == "confirmed":
                head += f" **{who}: 악성으로 확인됐습니다.** {MAL_CONFIRMED_ACTION}"
            else:
                listed = sorted({v for r in rows for v in r.get("versions") or []})
                target = f" 지목된 버전: {', '.join(listed)}." if listed else ""
                head += (f" **{who}: 악성으로 확정된 것은 아닙니다 — 설치될 버전과 정상 패키지 여부를 확인하지 못해 막았습니다.**"
                         f"{target} {_MAL_ACTIONS[kind]}")
        if any(r.get("version_resolution") == "latest-assumed" for r in block_reasons):
            head += (
                " 버전이 고정되지 않은 패키지는 **설치 시점에 들어올 최신판**을 기준으로 판정했습니다 — "
                "안전한 버전으로 고정(==)하면 해소됩니다."
            )
        if block_count:
            head += (
                f" **소스만 고치면 차단이 풀리지 않습니다** — 소스 {block_count}건과 "
                "패키지를 함께 해소하세요."
            )
        if unchecked:
            head += (
                f" 더불어 패키지 {unchecked}종은 **판정 불가**입니다 — "
                "'안전'이라는 뜻이 아닙니다."
            )
        if coverage_gap:
            head += f" 검사 범위 결손도 있습니다({coverage_gap})."
        return head
    if verdict == "approved":
        return "조치할 항목이 없습니다."

    parts: list[str] = []
    if vuln:
        parts.append(f"취약 패키지 {vuln}종")
    if unchecked:
        parts.append(f"판정 불가 {unchecked}종")
    if "exceptions_review" in conditional:
        parts.append("예외 근거와 승인 권한 확인 필요")
    if block_count:
        parts.append(f"소스 높은 위험 {block_count}건")
    if coverage_gap:
        parts.append(coverage_gap if review_scope else f"검사 범위 결손({coverage_gap})")
    if license_review:
        parts.append(f"라이선스 검토 {license_review}종")
    if unpinned:
        parts.append(f"버전 미고정 {unpinned}종")
    if malicious_possible:
        parts.append(f"특정 버전 악성 권고 {malicious_possible}종")
    if dependency_truncated:
        parts.append(f"미검사 패키지 {dependency_truncated}종")
    if egress_build:
        parts.append(f"빌드·설치 시점 외부 목적지 {egress_build}개")
    if ai_unverified:
        parts.append("외부 AI SDK 호출(목적지 미확인)")
    if eol_component:
        parts.append(f"보안지원 종료 라이브러리 {eol_component}종")
    if dev_dependency_risk:
        parts.append(f"개발 전용 의존성 빌드 PC 위험 {dev_dependency_risk}종")
    if intel_old_format:
        parts.append("구형식 위협정보")
    if trust:
        parts.append(f"패키지 신뢰 신호 {trust}종")
    if intel_gap == "stale":
        parts.append("위협정보 오래됨")
    if intel_unsigned:
        parts.append("서명 없는 위협정보")
    body = " · ".join(parts).rstrip(".") or "확인할 항목"
    tail = ""
    if dev_dependency_risk:
        tail += (
            f" **개발 전용 의존성 {dev_dependency_risk}종이 KEV·CRITICAL 에 걸렸습니다** — 운영 번들·서버에는 깔리지 않아 배포를 막지 않지만, "
            "빌드·테스트 PC 에서는 실행됩니다. 그 PC 의 위험으로 보고 버전을 올리거나 쓰지 않는 도구면 제거하세요."
        )
    if eol_component:
        tail += (
            f" **보안지원이 끝난 프레임워크·라이브러리 {eol_component}종을 씁니다** — 새 취약점이 나와도 패치가 나오지 않습니다"
            "(보안성검토 결과: 보안지원 종료(EOS·EOL) 소프트웨어 사용 금지). 지원 중인 주기로 올리세요."
        )
    if ai_unverified:
        tail += (
            " **외부 AI SDK 를 쓰는 코드가 있는데 접속 주소를 확인하지 못했습니다** — 행정망에서는 외부 생성형 AI 를 호출할 수 없습니다. "
            "base_url 이 기관 자체 구축 AI(내부 주소)를 가리키는지 확인하세요."
        )
    if egress_build:
        tail += (
            " **설치 안내·설치 스크립트에 외부 다운로드 주소가 있습니다** — 실행 중 통신은 아니지만 폐쇄망(실증 구역)에서 "
            "빌드·설치가 되는지, 반입 매체로 대신할 수 있는지 확인하세요."
        )
    if intel_unsigned:
        tail += (
            f" **서명 없는 번들에서 받은 위협정보({', '.join(intel_unsigned)})로 패키지를 판정했습니다** — 출처가 증명되지 "
            "않아 목록이 줄어들거나 바뀌었어도 알 수 없습니다. 서명된 공식 번들(intel-latest)을 반입한 뒤 다시 검사하세요."
        )
    if intel_gap == "stale":
        age = (intel or {}).get("age_days")
        when = f"{age}일 전" if age is not None else "오래된"
        tail += (
            f" **위협정보가 {when} 것입니다** — 그 사이 새로 알려진 취약점은 이 검사에 반영되지 않았습니다. "
            "(인터넷망) `gvskb update-intel` 후 다시 검사 · (폐쇄망) 전산 담당자에게 위협정보 갱신을 요청하세요."
        )
    if (review_scope and not tail and not exposure.get("secret") and not exposure.get("pii")
            and set(conditional) <= {"unsupported_scope","language_policy","source"}):
        return f"검토 필요 — {body}. 조치 전까지 배포를 보류하세요."
    if review_scope:
        tail += " **별도 점검 결과를 확인할 때까지 배포를 보류하세요.**"
    elif coverage_gap:
        tail += (
            " **필수 엔진이 돌지 않아 실행 소스가 온전히 검사되지 않았습니다 — 그 범위는 판정 밖입니다.**"
            if "필수 엔진 미가동" in coverage_gap and "상한" not in coverage_gap
            else " **검사되지 않은 실행 소스가 있습니다 — 그 파일은 판정 밖입니다.**"
        )
    if malicious_possible:
        tail += " 특정 버전이 악성으로 보고된 패키지는 **버전을 고정하거나 정상 패키지인지 확인해야** 해당 여부를 판정할 수 있습니다."
    if dependency_truncated:
        tail += f" **패키지 {dependency_truncated}종은 상한에 걸려 검사하지 못했습니다 — 그 패키지는 판정 밖입니다.**"
    if intel_old_format:
        tail += " **위협정보가 구형식입니다** — (인터넷망) `gvskb update-intel` · (폐쇄망) 새 위협정보 번들을 반입한 뒤 다시 검사하세요."
    if unpinned:
        tail += (
            " 버전 미고정 패키지는 **최신판 기준으로 조회했을 뿐** 설치본이 안전하다는 근거가 아닙니다 — "
            "버전을 고정(==)하고 다시 검사하세요."
        )
    if unchecked:
        # 판정 불가를 세기만 하고 뜻을 안 적으면, 담당자는 '차단 없음'만 읽고
        # 넘어간다. **확인하지 못한 것은 안전한 것이 아니다.**
        tail += " 판정 불가는 **'안전'이라는 뜻이 아닙니다** — 온라인 환경에서 다시 검사하세요."
    s_live, s_att = exposure.get("secret_live", exposure["secret"]), exposure.get("secret_attenuated", 0)
    p_live, p_att = exposure.get("pii_live", exposure["pii"]), exposure.get("pii_attenuated", 0)
    if s_live:
        tail = (
            f" **비밀값 노출 {s_live}건이 포함돼 있습니다 — "
            "코드에서 지우는 것만으로는 끝나지 않습니다. 해당 값을 반드시 "
            "재발급(폐기)하세요.**"
            + (f" (테스트·문서로 추정돼 낮춘 {s_att}건은 별도 — 진짜 값이 아닌지 확인하세요.)" if s_att else "")
        )
    elif p_live:
        tail = (
            f" **개인정보 {p_live}건이 포함돼 있습니다 — 제거 후 "
            "유출 여부를 기관 지침에 따라 확인하세요.**"
            + (f" (테스트·문서로 추정돼 낮춘 {p_att}건은 별도.)" if p_att else "")
        )
    elif s_att or p_att:
        tail = (
            f" 비밀값·개인정보 모양 {s_att + p_att}건이 있으나 테스트·문서로 추정돼 낮췄습니다 — "
            "진짜 값이 섞여 있지 않은지만 확인하세요."
        )
    return (
        f"배포 보류 · {body or '검토 필요'}. "
        f"조치 후 재점검하거나 보안담당자에게 소명을 요청하세요.{tail}"
    )


#: `--fail-on` 이 받는 값과 그 뜻. CLI 도움말·MCP 문서가 같은 표를 쓴다.
FAIL_ON_CHOICES: dict[str, str] = {
    "never": "언제나 0 — 검사만 하고 파이프라인은 막지 않습니다",
    "warn": (
        "사람이 할 일이 남았으면 실패 (기본) — 검토 필요(소스 발견·취약 패키지·버전 미고정·"
        "라이선스 검토·검사 범위 결손)은 1, 판정 불가는 3"
    ),
    "block": (
        "**차단**일 때만 실패(2) — 악성 · 기관 거부 · 미존재 · CISA KEV · CVSS CRITICAL. "
        "검토 필요는 통과하지만 **판정 불가(검사가 안 됨)는 3 으로 실패**합니다"
    ),
    "dependency": (
        "의존성 차단만 실패(2) — 소스·판정 불가·검사 불완전은 통과합니다(임계값 정책). "
        "'소스는 보조, 의존성은 게이트' 를 그대로 옮긴 설정입니다"
    ),
}


def should_fail(report: ScanReport, fail_on: str) -> bool:
    """`--fail-on` 정책에 따라 이 결과가 파이프라인을 막아야 하는가.

    **게이트 결론 한 곳에서만** 읽는다(36차, 2026-10-15). 예전에는 차단이 아니면 `소스 finding_count > 0`
    만 봤다 — 그래서 취약 패키지만 있는 조건부, 버전 미고정, 필수 엔진 실패, 검사 0개가 전부 종료코드
    0(통과)이었다. 보고서는 "조건부·판정 불가"라고 쓰는데 CI 는 초록불을 받던 틈이다.

    - ``never``      : 언제나 통과.
    - ``dependency`` : 의존성 차단만(임계값 정책). **검사 불완전·판정 불가는 통과시킨다** — 명시적 선택.
    - ``block``      : 차단 **또는 판정 불가**. "차단만 막겠다"는 사용자도 검사가 안 된 결과를 통과시키려는
                       뜻은 아니다. 판정 불가는 종료코드 3 으로 구분된다.
    - ``warn``(기본) : 사람이 할 일이 남았으면(`requires_action`) 실패 — 조건부(취약 패키지·미고정·라이선스·
                       범위 결손 포함)와 판정 불가 모두.
    """
    if fail_on == "never":
        return False
    status = gate_status(report)
    if fail_on == "dependency":
        return status["blocked_dependency"]
    if status["blocked"] or status["verdict"] == "undetermined" or status.get("complete") is False:
        return True
    return fail_on == "warn" and status["requires_action"]

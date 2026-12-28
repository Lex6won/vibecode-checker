"""보안성검토 결과 「AI활용 프로그램 개발시 필수 준수사항」 8개 결과표 + 사람 점검 체크리스트(0.9, 2026-12-10).

왜. 기관 보안성검토 결과(AI활용 프로그램 개발)는 필수 준수사항 8개를 묻고, 사업 종료 뒤 「보안성검토 결과의 이행여부 확인」을
제출하게 한다. 보고서에는 행안부 49개 표와 서식 v1.2 의 「AI체커 점검 항목」 8개(민감정보·인증정보·악성코드·공개 취약…)가 있지만
**축이 다르다**(이쪽은 연계·전송·통신·악성기능·인증정보·접근권한·구성요소·배포 전 확인). 담당자가 손으로 옮겨 적던 것을 이 표가 한다.

원칙(서식 v1.2 결과표와 같다). **새 탐지는 하지 않는다** — 보고서에 이미 있는 사실(발견·외부 연결·의존성·게이트·서식 결과표)을 옮긴다.
- ``적합``: 그 항목의 자동 점검을 했고 해당 사실이 없다. **안전 보증이 아니라 탐지 룰 기준의 결과**다.
- ``부적합``: 금지된 것이 나왔다(차단 등급 발견, 행정망 프로파일의 외부 AI 목적지, 악성 패키지 등).
- ``확인 필요``: 사람이 봐야 결론이 나는 신호가 있다.
- ``판정 불가``: 그 항목을 검사하지 못했다(소스 0개·범위 결손·위협정보 없음).
- ``사람 점검``: 자동 점검이 일부만 닿는다 — 탐지된 것은 없지만 설계(권한 구분 등)는 사람이 확인해야 한다. '적합'이 아니다.
게이트 판정(verdict)은 바꾸지 않는다 — 이 표의 칸과 배포 게이트는 별개다.
"""
from __future__ import annotations

import warnings

from .schema import Decision, ScanReport

NIS_ITEMS_VERSION = "1"
OK, NG, REVIEW, UNDETERMINED, HUMAN = "적합", "부적합", "확인 필요", "판정 불가", "사람 점검"
_RANK = {OK: 0, HUMAN: 1, UNDETERMINED: 2, REVIEW: 3, NG: 4}

#: 항목 이름은 보안성검토 결과 「AI활용 프로그램 개발시 필수 준수사항」의 괄호 제목 그대로다. 식별은 ``key`` 로 한다.
ITEMS = (
    ("external_ai", "외부 AI 연계 제한"),
    ("sensitive_transfer", "중요정보 외부 전송 금지"),
    ("unauthorized_egress", "비인가 외부 통신 금지"),
    ("malicious_function", "악성기능 삽입 금지"),
    ("credential", "인증정보 보호"),
    ("access_control", "접근권한 통제"),
    ("components", "외부 구성요소 관리"),
    ("predeploy", "배포 전 보안확인"),
)

#: 중요정보가 외부(AI·서버·저장소)로 나가는 흐름을 잡는 룰. 비밀값의 외부 전송은 따로 두지 않는다 — API 키를 그 API 로 보내는 것은
#: 정상이라 '어디로 가면 유출인지'를 정적 분석이 가를 수 없다(에이전트 설정의 자격증명 유출은 GOV-AGENT-CRED-EXFIL-001 이 본다).
SENSITIVE_TRANSFER_RULES = frozenset({"GOV-LLM-PII-PROMPT-001", "GOV-AGENT-CRED-EXFIL-001", "GOV-PII-EXFIL-001"})
#: 비인가 원격 통신·원격 제어 계열 — 비인가 외부 통신 항목에서도 부적합 근거다.
C2_RULES = frozenset({"GOV-AGENT-C2-CHANNEL-001", "GOV-AI-REMOTE-CODE-001", "GOV-REVERSE-SHELL-001"})
#: 인증정보가 **화면·로그·응답**으로 새는 룰 — 하드코딩(secret-scanning 범주)과 함께 인증정보 보호 항목이다.
CREDENTIAL_EXPOSURE_RULES = frozenset({"GOV-RESPONSE-SECRET-001", "GOV-DEBUG-ENV-EXPOSE-001", "GOV-AUTH-DEFAULT-CREDENTIALS-001"})
_ACCESS_CATEGORIES = frozenset({"access-control", "authentication", "authorization"})
_ACCESS_CWES = frozenset({"CWE-284", "CWE-285", "CWE-287", "CWE-306", "CWE-862", "CWE-863", "CWE-269", "CWE-732",
                          "CWE-639", "CWE-602", "CWE-307", "CWE-620"})
_COMPONENT_KEYS = ("public_vuln", "unknown_origin", "eol", "malicious_package", "license")

#: 자동 점검 밖 — 보안성검토 결과의 중점 공통 준수사항·세부 보안대책 중 소스 정적 분석이 볼 수 없는 것. 담당자가 「이행여부 확인」을
#: 채울 때 하나씩 지운다. ``hint`` 는 이 보고서에서 참고할 자리(없으면 빈 문자열).
HUMAN_CHECKLIST: tuple[dict, ...] = (
    {"area": "공통", "item": "서버·정보보호시스템·네트워크 장비 비밀번호 정기 변경(필요 시 패스워드 관리 솔루션)", "hint": ""},
    {"area": "공통", "item": "주기적 취약점 점검, 불필요한 서비스 포트·개별 사용자 계정 차단·삭제", "hint": ""},
    {"area": "공통", "item": "정보시스템 로그·DB 접근이력·SQL 수행내역 1년 이상 보관, 위·변조·외부유출 방지, 정기 분석", "hint": ""},
    {"area": "공통", "item": "NTP 서버로 시간 동기화", "hint": ""},
    {"area": "공통", "item": "방화벽 정책 — 전체 차단 후 필요한 서비스·포트만 허용(ANY 금지), 미승인·미사용·기한만료 정책 정리", "hint": ""},
    {"area": "공통", "item": "관리자 페이지 비노출, 지정 관리자 IP·MAC 에서만 접속, 사무실 외 접속 금지, 인터넷 차단 관리자 전용 PC", "hint": "인가 결함 발견·관리자 경로(접근권한 통제 칸)"},
    {"area": "공통", "item": "실행환경·프레임워크·라이브러리의 공식 보안지원 버전·최신 패치 유지, 패치 현황 주기 점검", "hint": "의존성 검사·지원 종료(EOL) 결과"},
    {"area": "정책", "item": "AI 개발도구에 비공개 업무자료·개인정보·인증정보 입력 금지, 도구의 파일 접근·명령 실행 권한 최소화", "hint": "AI 개발도구 설정 발견(agent-supply-chain)"},
    {"area": "정책", "item": "내부망 서버의 인터넷 직접 접속 금지 — 외부 정보는 DMZ 연계서버 경유, 승인 사이트만 연계", "hint": "외부 연결 인벤토리·행정망 프로파일 판정"},
    {"area": "기술", "item": "연계서버의 IP 포워딩 등 중계 기능 차단, 인가된 통신 대상·포트만 허용, 외부 구간 HTTPS", "hint": "외부 연결 인벤토리"},
    {"area": "기술", "item": "API 연계 시 인증정보 보호·호출 주기·횟수 제한·응답 데이터 무결성·유효성 검증", "hint": ""},
    {"area": "관리", "item": "보안검증이 끝난 산출물만 운영 반영, 소스·구성요소·배포파일 버전·변경이력 관리, 변경 시 재점검·SBOM 현행화", "hint": "보고서의 소스 지문·SBOM"},
    {"area": "관리", "item": "서비스 운영·보안관리 담당자 지정, 사용자 계정·접근권한·보안취약점 정기 점검", "hint": ""},
    {"area": "관리", "item": "조치 불가능한 취약점은 기능 제한·운영 중단, 서비스 종료 시 프로그램·업무자료 안전한 폐기", "hint": ""},
    {"area": "기타", "item": "개인정보파일 등록·파기, 고유식별정보는 검증필 암호모듈로 암호화하고 통신구간에 저장하지 않음", "hint": "개인정보 평문 저장 발견(민감정보)"},
    {"area": "기타", "item": "기존 클라우드 로그관리·백업·복구 체계로 접속·주요 작업·외부 연계 이력 기록", "hint": ""},
    {"area": "기타", "item": "사업 종료 후 15일 이내 「보안성검토 결과의 이행여부 확인」 제출, 서비스 범위 확대·외부 AI 연계 시 사전협의", "hint": "이 결과표"},
)


#: 0.9 P3 — AI 개발도구 설정(정책 분야: AI 개발도구의 파일 접근·명령 실행 권한 최소화). 자동실행 표면 인벤토리의 종류.
_AI_TOOL_KINDS = {
    "claude-settings": "Claude Code 저장소 설정(훅·권한)", "mcp-config": "MCP 서버 설정", "agent-instructions": "에이전트 지시 파일",
    "ide-script": "IDE·에이전트 폴더 안 스크립트", "vscode-tasks": "VS Code task(폴더 열기 자동 실행)", "vscode-settings": "VS Code 작업영역 설정",
}
#: 0.9 P3 — 관리자·민감 경로 인벤토리(인가 자세 엔진). 판정은 그 엔진의 발견이 하고, 여기서는 목록만 보인다.
_ADMIN_KINDS = {"authz-route": "관리자·민감 라우트 파일", "client-gate": "화면 쪽 관문(PIN·저장소 값)"}
#: 0.9 P3 — 선언된 의존성 중 암호 라이브러리. 검증필 암호모듈(KCMVP)은 **제품 단위**로 인증되므로 라이브러리 이름만으로 판정할 수 없다 —
#: 고유식별정보를 암호화한다면 그 모듈이 검증필인지 사람이 확인한다(보안성검토 결과 기타 분야).
_CRYPTO_LIBS: dict[str, str] = {
    "cryptography": "범용 암호", "pycryptodome": "범용 암호", "pycryptodomex": "범용 암호", "pycrypto": "범용 암호(지원 종료 — 교체)",
    "pyopenssl": "TLS·인증서", "pynacl": "범용 암호", "rsa": "RSA", "ecdsa": "전자서명", "jwcrypto": "JOSE", "python-jose": "JOSE",
    "pyjwt": "JWT 서명", "bcrypt": "비밀번호 해시", "argon2-cffi": "비밀번호 해시", "passlib": "비밀번호 해시",
    "crypto-js": "범용 암호(JS)", "jsencrypt": "RSA(JS)", "node-forge": "범용 암호(JS)", "bcryptjs": "비밀번호 해시(JS)",
    "argon2": "비밀번호 해시(JS)", "tweetnacl": "범용 암호(JS)", "sjcl": "범용 암호(JS)", "jose": "JOSE(JS)",
    "jsonwebtoken": "JWT 서명(JS)", "@noble/hashes": "해시(JS)", "elliptic": "타원곡선(JS)",
}
#: 국내 암호 알고리즘 이름은 흔한 낱말과 겹친다(seed→seedrandom, lea→leaflet, aria→ariadne) — 이름 **토큰**이 알고리즘이고 다른 토큰이
#: 암호를 뜻할 때만, 또는 국내 암호 제품 이름일 때만 후보로 적는다.
_KR_ALGO_TOKENS = frozenset({"kisa", "aria", "seed", "lea", "hight", "kcdsa", "lsh"})
_CRYPT_TOKENS = frozenset({"crypto", "cipher", "crypt", "enc", "cryptography"})
_KR_VENDOR_NAMES = ("kcmvp", "magiccrypto", "magicline", "xecure", "inisafe", "ksign", "anysign", "dreamsecurity", "pentasecurity", "damo")


def _inventories(report: ScanReport) -> dict:
    """관리자 경로 · AI 개발도구 설정 · 암호 라이브러리 — 결과표 아래 표의 재료. 새 탐지가 아니라 이미 있는 목록을 모은다."""
    entries = [e for e in (getattr(report, "autoexec_surface", None) or []) if isinstance(e, dict)]
    active = [f for f in report.findings if not f.suppressed]
    by_path: dict[str, int] = {}
    for f in active:
        if f.category == "agent-supply-chain":
            p = str(f.location.file).replace("\\", "/")
            by_path[p] = by_path.get(p, 0) + 1
    admin = [{"path": e.get("path"), "kind": _ADMIN_KINDS[e["kind"]], "findings": int(e.get("finding_count") or 0),
              "note": e.get("note") or ""} for e in entries if e.get("kind") in _ADMIN_KINDS]
    ai_tools = [{"path": e.get("path"), "kind": _AI_TOOL_KINDS[e["kind"]],
                 "findings": int(e.get("finding_count") or 0) or by_path.get(str(e.get("path") or "").replace("\\", "/"), 0)}
                for e in entries if e.get("kind") in _AI_TOOL_KINDS]
    names: dict[str, str] = {}
    for c in getattr(report, "external_surface", None) or []:
        if getattr(c, "kind", "") == "package":
            names.setdefault(str(getattr(c, "target", "")).lower(), "")
    try:
        from .form_v12 import _components
        for comp in _components(report):
            names.setdefault(str(comp.get("name") or "").lower(), "")
    except Exception:  # noqa: BLE001
        pass
    crypto = []
    for n in sorted(names):
        if not n:
            continue
        if n in _CRYPTO_LIBS:
            crypto.append({"name": n, "kind": _CRYPTO_LIBS[n]})
        else:
            import re as _re
            toks = set(_re.split(r"[-_.@/]+", n))
            if any(v in n for v in _KR_VENDOR_NAMES) or (toks & _KR_ALGO_TOKENS and toks & _CRYPT_TOKENS):
                crypto.append({"name": n, "kind": "국내 암호 라이브러리 후보"})
    return {"admin_routes": admin, "ai_dev_tools": ai_tools, "crypto_libraries": crypto}


def _row(key: str, result: str, count: int, basis: str, action: str = "", rules: list[str] | None = None) -> dict:
    return {"key": key, "label": dict(ITEMS)[key], "result": result, "count": count,
            "basis": basis, "action": action, "rules": sorted(set(rules or []))}


def _finding_result(findings: list) -> str:
    live_block = [f for f in findings if f.decision == Decision.block and not f.severity_adjusted]
    return NG if live_block else REVIEW


def _hosts(rows: list[dict], n: int = 4) -> str:
    names = [str(r.get("target")) for r in rows]
    return ", ".join(names[:n]) + (f" 외 {len(names) - n}개" if len(names) > n else "")


def _external_ai_row(report: ScanReport, source_gap: str) -> dict:
    from .gate import _ai_deny_policy, external_ai_destinations

    policy = _ai_deny_policy(report)
    allowed = set(policy["allowed_hosts"]) if policy else set()
    dest = external_ai_destinations(report, allowed)
    deny = policy is not None
    self_note = f" · 자체 구축 AI 호출 {len(dest['self_hosted'])}곳(내부 base_url — 허용)" if dest["self_hosted"] else ""
    action = "외부 생성형 AI 호출을 기관 자체 구축 AI(내부 주소)로 바꾸세요. 행정망 운영이면 금지입니다."
    if dest["external"]:
        where = "행정망 프로파일 — 금지" if deny else "행정망(내부망)에서 운영하면 금지 · `--profile admin-network` 로 검사하면 차단"
        return _row("external_ai", NG if deny else REVIEW, len(dest["external"]),
                    f"외부 생성형 AI 목적지 {len(dest['external'])}곳({_hosts(dest['external'])}) — {where}{self_note}", action)
    if dest["unverified"] or dest["sdk_packages"]:
        parts = []
        if dest["unverified"]:
            parts.append(f"주소 없이 SDK 호출 {len(dest['unverified'])}곳({_hosts(dest['unverified'])} 추정)")
        if dest["sdk_packages"]:
            parts.append(f"AI SDK 의존성 {len(dest['sdk_packages'])}개({', '.join(dest['sdk_packages'][:4])})")
        return _row("external_ai", REVIEW, len(dest["unverified"]) + len(dest["sdk_packages"]),
                    " · ".join(parts) + f" — 접속 주소(base_url)가 자체 구축 AI 인지 확인{self_note}",
                    "base_url 이 기관 자체 구축 AI(내부 주소)를 가리키는지 확인하세요.")
    if source_gap:
        return _row("external_ai", UNDETERMINED, 0, source_gap)
    return _row("external_ai", OK, 0, "외부 생성형 AI 호출·SDK 탐지 기준 발견 없음" + self_note)


def _egress_row(report: ScanReport, active: list, source_gap: str) -> dict:
    from .gate import _egress_destinations, _network_deny_policy

    c2 = [f for f in active if f.rule_id in C2_RULES]
    if c2:
        return _row("unauthorized_egress", _finding_result(c2), len(c2), f"원격 제어·명령 수신 경로 발견 {len(c2)}건",
                    "업무 목적과 무관한 원격 통신 코드를 제거하세요.", [f.rule_id for f in c2])
    policy = _network_deny_policy(report)
    allowed = {str(h).strip().lower() for h in ((policy or {}).get("allowed_hosts") or []) if str(h).strip()}
    if policy is not None:
        runtime, _build, _ = _egress_destinations(report)
        if runtime:
            return _row("unauthorized_egress", NG, len(runtime),
                        f"외부 통신 차단 프로파일에서 실행 중 외부 목적지 {len(runtime)}곳({_hosts(runtime)})",
                        "승인된 연계 대상이면 보안담당자가 allowed_hosts 에 등록하고, 아니면 제거하세요.")
    rows = runtime_destinations(report, allowed)
    if rows:
        unapproved = [r for r in rows if not r.get("approval")]
        approvals = getattr(report, "network_approvals", None)
        if not unapproved:
            return _row("unauthorized_egress", OK, 0,
                        f"실행 중 외부 통신 목적지 {len(rows)}곳 모두 승인 목록({approvals['source']})과 일치 — 승인자·목적·만료일 기록됨")
        note = f" · 승인 {len(rows) - len(unapproved)}곳" if len(unapproved) < len(rows) else ""
        where = "승인 목록(.gvskb-network.yaml)에 없음" if approvals else "업무 목적·승인 여부 확인(승인 목록 .gvskb-network.yaml 없음)"
        return _row("unauthorized_egress", REVIEW, len(unapproved),
                    f"실행 중 외부 통신 목적지 {len(unapproved)}곳({_hosts(unapproved)}) — {where}{note}",
                    "승인된 연계면 승인자·목적·만료일과 함께 .gvskb-network.yaml 에 적고, 아니면 제거하세요. 내부망 서버는 DMZ 연계서버를 거치게 하세요.")
    if source_gap:
        return _row("unauthorized_egress", UNDETERMINED, 0, source_gap)
    return _row("unauthorized_egress", OK, 0, "실행 중 외부 통신 목적지 탐지 기준 발견 없음")


def runtime_destinations(report: ScanReport, allowed: set[str] | None = None) -> list[dict]:
    """실행 중 외부 통신 목적지(주소 리터럴·SDK 기본 목적지) + 승인 목록 대조 — 결과표·보고서 승인 대조 표가 함께 쓴다."""
    from .gate import is_internal_destination
    from .network_approvals import approval_for

    approvals = getattr(report, "network_approvals", None)
    targets: dict[str, dict] = {}
    for c in getattr(report, "external_surface", None) or []:
        if getattr(c, "kind", "") == "package" or getattr(c, "context", "runtime") != "runtime":
            continue
        if getattr(c, "inferred", False) and not getattr(c, "sdk_default_endpoint", False):
            continue   # 주소가 아니라 SDK 모양으로 추정한 목적지 — 외부 AI 칸이 판단한다(자체 구축 AI 일 수 있음)
        t = str(getattr(c, "target", "") or "")
        if is_internal_destination(t, allowed or set()):
            continue
        row = targets.setdefault(t.lower(), {"target": t, "category": getattr(c, "category", "other"),
                                             "region": getattr(c, "region", None), "locations": [],
                                             "approval": approval_for(t, approvals)})
        loc = getattr(c, "location", "")
        if loc and loc not in row["locations"] and len(row["locations"]) < 3:
            row["locations"].append(loc)
    return sorted(targets.values(), key=lambda r: (bool(r["approval"]), r["target"]))


def _sensitive_row(report: ScanReport, active: list, source_gap: str) -> dict:
    hits = [f for f in active if f.rule_id in SENSITIVE_TRANSFER_RULES]
    if hits:
        return _row("sensitive_transfer", _finding_result(hits), len(hits),
                    f"개인정보·인증정보가 외부(AI·서버)로 나가는 흐름 {len(hits)}건",
                    "중요정보가 외부로 나가지 않게 하거나, 승인을 받은 뒤 가명·마스킹하세요.", [f.rule_id for f in hits])
    adjacent = [c for c in (getattr(report, "external_surface", None) or [])
                if getattr(c, "pii_adjacent", False) and getattr(c, "context", "runtime") == "runtime"]
    if adjacent:
        return _row("sensitive_transfer", REVIEW, len(adjacent),
                    f"개인정보 신호 옆 외부 전송 지점 {len(adjacent)}곳({', '.join(str(c.target) for c in adjacent[:4])})",
                    "전송 데이터에 개인정보·비공개 정보가 들어가는지 확인하세요.")
    if source_gap:
        return _row("sensitive_transfer", UNDETERMINED, 0, source_gap)
    return _row("sensitive_transfer", OK, 0, "중요정보 외부 전송 흐름 탐지 기준 발견 없음")


def _credential_row(active: list, form: dict, source_gap: str) -> dict:
    hits = [f for f in active if f.category == "secret-scanning" or f.rule_id in CREDENTIAL_EXPOSURE_RULES]
    if hits:
        exposed = [f for f in hits if f.rule_id in CREDENTIAL_EXPOSURE_RULES]
        note = f"(화면·로그·응답 노출 {len(exposed)}건 포함)" if exposed else ""
        return _row("credential", _finding_result(hits), len(hits), f"하드코딩·노출된 인증정보 {len(hits)}건{note}",
                    "노출된 키·비밀번호는 지우는 것으로 끝나지 않습니다 — 재발급하고 비밀 저장소에서 주입하세요.",
                    [f.rule_id for f in hits])
    if source_gap:
        return _row("credential", UNDETERMINED, 0, source_gap)
    return _row("credential", OK, 0, "비밀값·접속 문자열·화면·로그 노출 탐지 룰 기준 발견 없음")


def _access_row(active: list, source_gap: str, admin_routes: list[dict] | None = None) -> dict:
    hits = [f for f in active if f.category in _ACCESS_CATEGORIES or _ACCESS_CWES.intersection(f.cwe or [])]
    action = "사용자·관리자 권한을 구분하고, 중요 기능에 인증·권한 확인을 두세요(최소권한)."
    if hits:
        return _row("access_control", _finding_result(hits), len(hits), f"인증·인가 결함 신호 {len(hits)}건", action,
                    [f.rule_id for f in hits])
    if source_gap:
        return _row("access_control", UNDETERMINED, 0, source_gap)
    inv = f" · 관리자·민감 경로 파일 {len(admin_routes)}개(아래 인벤토리)" if admin_routes else ""
    return _row("access_control", HUMAN, 0,
                "인증·인가 결함 탐지 룰 기준 발견 없음 — 사용자·관리자 권한 구분과 최소권한 설계는 정적 분석으로 확인할 수 없어 사람이 확인" + inv,
                action)


def _components_row(form: dict) -> dict:
    rows = [r for r in (form.get("items") or []) if r.get("key") in _COMPONENT_KEYS]
    if not rows:
        return _row("components", UNDETERMINED, 0, "패키지 결과표를 만들지 못함")
    worst = max((r["result"] for r in rows), key=lambda v: _RANK.get(v, 0))
    bad = [r for r in rows if r["result"] != OK]
    if not bad:
        return _row("components", OK, 0, "공개 취약요소·출처·지원 종료·악성·라이선스 대조 결과 해당 없음(SBOM 은 함께 제출)")
    def short(label: str) -> str:
        return label.split(" - ")[0].split(" – ")[0]

    groups: dict[str, list[str]] = {}
    for r in bad:
        groups.setdefault(str(r.get("basis") or r["result"]), []).append(f"{short(r['label'])} {r['result']}")
    basis = " · ".join(f"{b} [{', '.join(names)}]" for b, names in groups.items())
    action = next((r["action"] for r in bad if r["result"] == worst and r.get("action")), "") or "아래 의존성 검사 결과대로 조치하세요."
    return _row("components", worst, sum(int(r.get("count") or 0) for r in bad), basis, action,
                [x for r in bad for x in (r.get("rules") or [])])


def _predeploy_row(report: ScanReport) -> dict:
    gate = report.gate or {}
    verdict = gate.get("verdict")
    try:
        from .audit import audit_dir
        recorded = audit_dir() is not None
    except Exception:  # noqa: BLE001
        recorded = None
    record_note = "" if recorded else " · 검사 기록(감사로그)이 꺼져 있어 결과가 존치되지 않음"
    if verdict == "blocked":
        n = len(gate.get("block_reasons") or [])
        return _row("predeploy", NG, n, f"AI체커 검사 실시 — 차단 사유 {n}건이 남음{record_note}",
                    "차단 사유를 해소한 뒤 다시 검사하고 운영에 반영하세요.")
    if verdict == "undetermined":
        return _row("predeploy", UNDETERMINED, 0, f"AI체커 검사를 완료하지 못함(판정 불가){record_note}",
                    "검사 범위·엔진·위협정보를 갖춘 뒤 다시 검사하세요.")
    if verdict == "conditional":
        labels = gate.get("criteria_labels") or {}
        keys = list(gate.get("conditional_criteria") or [])
        shown = ", ".join(str(labels.get(k, k)).split(" — ")[0] for k in keys[:3]) + (f" 외 {len(keys) - 3}" if len(keys) > 3 else "")
        return _row("predeploy", REVIEW, len(keys), f"AI체커 검사 실시 — 검토 항목: {shown}{record_note}",
                    "검토 항목을 해소하거나 사유를 남기세요(결과 존치).")
    if verdict == "approved":
        if recorded is False:
            return _row("predeploy", REVIEW, 0, "AI체커 검사 실시·조치할 항목 없음" + record_note,
                        "감사로그를 켜고(GVSKB_AUDIT_DIR 미설정=기본 켬) 다시 검사해 결과를 남기세요.")
        return _row("predeploy", OK, 0, "AI체커 검사 실시·조치할 항목 없음(스패로우 등 다른 지정 검사는 별도)")
    return _row("predeploy", UNDETERMINED, 0, "게이트 판정이 아직 없음")


def nis_items_table(report: ScanReport) -> dict:
    """``{"version", "items": [8행], "overall", "summary", "checklist", "note"}`` — 억제된 발견은 세지 않는다."""
    from .form_v12 import _source_gap

    active = [f for f in report.findings if not f.suppressed]
    form = report.form_v12 or {}
    source_gap = _source_gap(report)
    rows = [
        _external_ai_row(report, source_gap),
        _sensitive_row(report, active, source_gap),
        _egress_row(report, active, source_gap),
    ]
    mal_rows = [r for r in (form.get("items") or []) if r.get("key") in ("malicious_code", "malicious_package")]
    c2 = [f for f in active if f.rule_id in C2_RULES]
    if mal_rows:
        worst = max((r["result"] for r in mal_rows), key=lambda v: _RANK.get(v, 0))
        bad = [r for r in mal_rows if r["result"] != OK]
        basis = (" · ".join(f"{r['label']} {r['result']}({r['basis']})" for r in bad) if bad
                 else "악성코드·의심코드·악성 패키지 탐지 기준 발견 없음")
        action = next((r["action"] for r in bad if r.get("action")), "")
        rows.append(_row("malicious_function", worst, sum(int(r.get("count") or 0) for r in bad), basis, action,
                         [x for r in bad for x in (r.get("rules") or [])] + [f.rule_id for f in c2]))
    else:
        rows.append(_row("malicious_function", UNDETERMINED, 0, "서식 결과표가 없어 판정하지 못함"))
    inventories = _inventories(report)
    rows.append(_credential_row(active, form, source_gap))
    rows.append(_access_row(active, source_gap, inventories["admin_routes"]))
    rows.append(_components_row(form))
    rows.append(_predeploy_row(report))

    if "unsupported_scope" in (report.gate or {}).get("conditional_criteria", ()):
        for row in rows:
            if row["result"]==OK:
                from .project_policy import scope_basis
                row.update(result=REVIEW, basis=scope_basis(report))
    overall = max((r["result"] for r in rows), key=lambda v: _RANK[v])
    counts = {v: sum(1 for r in rows if r["result"] == v) for v in (OK, NG, REVIEW, UNDETERMINED, HUMAN)}
    return {
        "version": NIS_ITEMS_VERSION,
        "items": rows,
        "overall": overall,
        "summary": " · ".join(f"{k} {v}" for k, v in counts.items() if v),
        "checklist": [dict(c) for c in HUMAN_CHECKLIST],
        # 0.9 P2 — 실행 중 외부 통신 목적지와 승인 목록 대조(보고서 표). 승인 목록 무효 항목도 함께 보인다.
        "destinations": [{"target": r["target"], "category": r["category"], "region": r["region"],
                          "where": ", ".join(r["locations"]), "approved": bool(r["approval"]),
                          "purpose": (r["approval"] or {}).get("purpose"), "approver": (r["approval"] or {}).get("approver"),
                          "expires": (r["approval"] or {}).get("expires")} for r in runtime_destinations(report)],
        "approvals_invalid": list(((getattr(report, "network_approvals", None) or {}).get("invalid")) or []),
        # 0.9 P3 — 관리자 경로 인벤토리 · AI 개발도구 설정 · 암호 라이브러리(검증필 여부는 사람 확인).
        **inventories,
        "note": ("「적합」은 자동 탐지 기준의 결과이며 안전 보증이 아닙니다. 「사람 점검」은 자동 점검이 일부만 닿는 항목입니다. "
                 "배포 게이트 판정과는 별개입니다. 체크리스트는 소스 정적 분석이 볼 수 없는 운영·인프라 항목입니다."),
    }


def attach_nis_items(report: ScanReport) -> ScanReport:
    # 결과표는 부가 정보다 — 실패해도 검사 결과 전체를 잃지 않는다.
    try:
        report.nis_items = nis_items_table(report)
    except Exception as exc:  # noqa: BLE001
        report.nis_items = None
        warnings.warn(f"보안성검토 결과표를 만들지 못했습니다: {exc}", stacklevel=2)
    return report

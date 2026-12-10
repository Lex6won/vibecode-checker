"""사업별 승인 외부 목적지 목록 — `.gvskb-network.yaml`(0.9 P2, 2026-12-10).

왜. 보안성검토 결과는 「승인된 사이트 이외의 외부 비인가 정보시스템 연계 금지」·「비인가 외부 통신 금지」를 요구한다. 체커는 실행 중 외부
목적지를 찾아내지만(외부 연결 인벤토리) **무엇이 승인됐는지** 몰라서, 필수 준수사항 결과표의 「비인가 외부 통신 금지」는 늘 '확인 필요'였다.
이 파일은 사업이 승인받은 목적지(예: 물가정보 사이트)를 **승인자·목적·만료일과 함께** 적어 두는 자리다 — 예외 파일과 같은 규율이다.

스캔 루트의 ``.gvskb-network.yaml``::

    approved_hosts:
      - host: price.example.or.kr          # 정확한 호스트 또는 "*.example.or.kr"(하위 도메인)
        purpose: 물가정보 조회(DMZ 연계서버 경유)
        approver: 정보보안담당
        expires: 2027-06-30
        reference: 정보통신과-14962         # 선택 — 승인 근거 문서

**차단은 풀지 못한다.** 행정망·실증 프로파일의 외부 통신 차단(external_egress)·외부 AI 차단(external_ai)은 기관 정책이라 프로젝트가 스스로
면제할 수 없다 — 그 예외는 보안담당자가 프로파일 ``allowed_hosts`` 에 적는다. 이 파일은 결과표·보고서의 '승인 여부'를 바꿀 뿐이다.
승인자·목적·만료일이 없거나 만료된 항목은 무효(목록에 '무효'로 보인다).
"""
from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

import yaml

NETWORK_FILENAME = ".gvskb-network.yaml"
_REQUIRED = ("host", "purpose", "approver", "expires")


def _parse_date(raw: object) -> date | None:
    if isinstance(raw, date):
        return raw
    try:
        return date.fromisoformat(str(raw).strip())
    except (ValueError, TypeError):
        return None


def load_network_approvals(root: Path, *, today: date | None = None) -> dict | None:
    """``{"source", "approved": [{host, purpose, approver, expires, reference}], "invalid": [{host, reason}]}`` — 파일이 없으면 None."""
    base = root if root.is_dir() else root.parent
    p = base / NETWORK_FILENAME
    if not p.is_file():
        return None
    today = today or date.today()
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        print(f"[gvskb] ⚠ 승인 목적지 파일을 읽지 못했습니다({p.name}): {exc}", file=sys.stderr)
        return {"source": NETWORK_FILENAME, "approved": [], "invalid": [{"host": "(파일)", "reason": f"읽기 실패: {exc}"}]}
    entries = data.get("approved_hosts") if isinstance(data, dict) else None
    approved: list[dict] = []
    invalid: list[dict] = []
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            invalid.append({"host": str(e)[:60], "reason": "항목 형식이 아님(host·purpose·approver·expires 사전)"})
            continue
        host = str(e.get("host") or "").strip().lower()
        missing = [k for k in _REQUIRED if not str(e.get(k) or "").strip()]
        if missing:
            invalid.append({"host": host or "(없음)", "reason": f"필수 항목 없음: {', '.join(missing)}"})
            continue
        exp = _parse_date(e.get("expires"))
        if exp is None:
            invalid.append({"host": host, "reason": f"만료일 형식 오류: {e.get('expires')}"})
            continue
        if exp < today:
            invalid.append({"host": host, "reason": f"만료됨({exp.isoformat()})"})
            continue
        if host.startswith("*.") and host.count(".") < 2:
            invalid.append({"host": host, "reason": "와일드카드가 너무 넓음(*.도메인.최상위 이상)"})
            continue
        approved.append({"host": host, "purpose": str(e.get("purpose")).strip(), "approver": str(e.get("approver")).strip(),
                         "expires": exp.isoformat(), "reference": str(e.get("reference") or "").strip() or None})
    return {"source": NETWORK_FILENAME, "approved": approved, "invalid": invalid}


def approval_for(host: str, approvals: dict | None) -> dict | None:
    """``host`` 가 승인 목록에 있으면 그 항목, 아니면 None. ``*.example.or.kr`` 은 하위 도메인만(자기 자신은 아님)."""
    if not approvals:
        return None
    h = str(host or "").strip().lower().split(":")[0]
    for a in approvals.get("approved") or []:
        pat = a["host"]
        if pat.startswith("*."):
            if h.endswith(pat[1:]) and h != pat[2:]:
                return a
        elif h == pat:
            return a
    return None

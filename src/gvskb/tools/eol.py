"""패키지 지원 종료(EOL) 판정 — endoflife.date 캐시 대조(0.9 P3, 2026-12-10).

매니페스트 감사가 끝날 때 각 패키지 검사 결과에 ``eol`` 을 붙인다::

    {"product": "django", "cycle": "3.2", "eol_date": "2024-04-01", "status": "ended", "latest": "3.2.25"}

``status``: ``ended``(지원 종료일이 지남 — 또는 날짜 없이 종료로 표시) · ``soon``(180일 안에 종료) · ``supported``.
대응표에 없는 패키지·버전을 모르는 패키지·캐시에 그 주기가 없는 패키지는 ``eol`` 을 붙이지 않는다(모르면 침묵).
버전 범위(`^18.2.0`·`>=4.2`)는 그 안의 숫자(하한)로 본다 — 락파일이면 정확한 버전이다.
"""
from __future__ import annotations

import re
from datetime import date, timedelta

#: (생태계, 패키지 이름) → endoflife.date 제품. `intel/sources/endoflife.PRODUCTS` 와 함께 고친다.
PACKAGE_PRODUCTS: dict[tuple[str, str], str] = {
    ("pypi", "django"): "django",
    ("pypi", "numpy"): "numpy",
    ("npm", "react"): "react",
    ("npm", "react-dom"): "react",
    ("npm", "vue"): "vue",
    ("npm", "@angular/core"): "angular",
    ("npm", "angular"): "angularjs",
    ("npm", "jquery"): "jquery",
    ("npm", "bootstrap"): "bootstrap",
    ("npm", "next"): "nextjs",
    ("npm", "nuxt"): "nuxt",
    ("npm", "electron"): "electron",
    ("npm", "react-native"): "react-native",
    ("npm", "ember-source"): "emberjs",
}
SOON_DAYS = 180
_NUM = re.compile(r"\d+")
_MEMO: dict[tuple, dict] = {}


def _eco(label: str | None) -> str:
    low = str(label or "").lower()
    return "npm" if low in ("npm", "node", "javascript") else ("pypi" if low in ("pypi", "python", "pip") else low)


def _index(entry) -> dict[tuple[str, str], dict]:
    key = (id(entry), getattr(entry, "sha256", None), getattr(entry, "fetched_at", None))
    if key in _MEMO:
        return _MEMO[key]
    idx = {(str(i.get("product")), str(i.get("cycle"))): i for i in (getattr(entry, "items", None) or []) if isinstance(i, dict)}
    _MEMO.clear()
    _MEMO[key] = idx
    return idx


def _parse_date(raw) -> date | None:
    try:
        return date.fromisoformat(str(raw)[:10])
    except (TypeError, ValueError):
        return None


def eol_for(name: str, ecosystem: str | None, version: str | None, entry, *, today: date | None = None) -> dict | None:
    product = PACKAGE_PRODUCTS.get((_eco(ecosystem), str(name or "").lower()))
    if not product or not version or entry is None:
        return None
    nums = _NUM.findall(str(version))
    if not nums:
        return None
    idx = _index(entry)
    item = None
    for cycle in ([f"{nums[0]}.{nums[1]}"] if len(nums) >= 2 else []) + [nums[0]]:
        item = idx.get((product, cycle))
        if item:
            break
    if not item:
        return None
    today = today or date.today()
    eol = item.get("eol")
    eol_date = _parse_date(eol) if not isinstance(eol, bool) else None
    if eol is True or (eol_date is not None and eol_date <= today):
        status = "ended"
    elif eol_date is not None and eol_date <= today + timedelta(days=SOON_DAYS):
        status = "soon"
    else:
        status = "supported"
    return {"product": product, "cycle": str(item.get("cycle")), "eol_date": eol_date.isoformat() if eol_date else None,
            "status": status, "latest": item.get("latest")}


def attach_eol(checks: list[dict], ecosystem: str | None, *, cache=None, today: date | None = None) -> int:
    """감사 결과 각 패키지에 ``eol`` 을 붙인다. 붙인 수를 돌려준다. 캐시가 없으면 0(모름 — 아무것도 붙이지 않음)."""
    try:
        if cache is None:
            from ..intel.cache import IntelCache
            cache = IntelCache()
        entry = cache.load("endoflife")
    except Exception:  # noqa: BLE001 — 부가 정보다. 실패가 감사를 막지 않는다
        return 0
    if entry is None:
        return 0
    n = 0
    for c in checks:
        version = c.get("version") or c.get("resolved_version")
        info = eol_for(str(c.get("name") or ""), c.get("ecosystem") or ecosystem, version, entry, today=today)
        if info:
            c["eol"] = info
            n += 1
    return n

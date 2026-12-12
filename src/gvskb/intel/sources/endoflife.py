"""endoflife.date — 프레임워크·라이브러리의 지원 주기(0.9 P3, 2026-12-10).

왜. 보안성검토 결과(중점 공통 준수사항)는 「보안지원이 종료된(EOS·EOL) 소프트웨어 사용 금지」를 요구한다. 체커는 런타임(Python·Node)의
지원 종료만 판정했고, 서식 결과표의 「지원 종료 구성 요소」 칸은 "패키지·프레임워크 단위 지원 종료는 아직 판정하지 않습니다"라고 적었다.
이 소스는 패키지로 쓰는 주요 프레임워크의 주기(cycle)별 지원 종료일을 받아 캐시에 둔다 — 판정은 `tools/eol.py` 가 한다.

필수 소스가 아니다: 없으면 지원 종료를 '모름'으로 적을 뿐 판정 불가로 만들지 않는다. 제품 하나가 없어도(404) 나머지는 받는다.
"""
from __future__ import annotations

from .base import HttpFetcher, SourceAdapter, register_source

ENDOFLIFE_API = "https://endoflife.date/api/{product}.json"

#: 받는 제품 — `tools/eol.py` 의 패키지→제품 대응표에 나오는 것만. 늘리려면 두 곳을 함께 고친다.
PRODUCTS: tuple[str, ...] = (
    "django", "numpy",
    "react", "vue", "angular", "angularjs", "jquery", "bootstrap", "nextjs", "nuxt", "electron", "react-native", "emberjs",
)


def _normalize(product: str, c: dict) -> dict:
    return {"product": product, "cycle": str(c.get("cycle") or ""), "eol": c.get("eol"),
            "latest": c.get("latest"), "lts": c.get("lts"), "support": c.get("support"), "releaseDate": c.get("releaseDate")}


def fetch_endoflife(client: HttpFetcher) -> tuple[str, list[dict]]:
    items: list[dict] = []
    for product in PRODUCTS:
        try:
            resp = client.get(ENDOFLIFE_API.format(product=product))
            resp.raise_for_status()
            data = resp.json()
        except Exception:  # noqa: BLE001 — 제품 하나 실패가 나머지를 막지 않는다
            continue
        if isinstance(data, list):
            items.extend(_normalize(product, c) for c in data if isinstance(c, dict) and c.get("cycle") is not None)
    if not items:
        raise RuntimeError("endoflife.date 에서 지원 주기를 하나도 받지 못했습니다")
    return "https://endoflife.date/api/", items


register_source(SourceAdapter(
    id="endoflife",
    description="endoflife.date — 프레임워크·라이브러리 지원 주기(보안지원 종료일)",
    fetch=fetch_endoflife,
    label_ko="endoflife.date 지원 주기",
    sends="없음(제품 목록 전체 내려받기)",
    used_by=("check_package·SBOM — 프레임워크·라이브러리 보안지원 종료(EOL) 표시(tools/eol.py)",),
    refresh="전체 스냅샷",
))

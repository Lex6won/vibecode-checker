"""Shared source-adapter abstractions and registry."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol


class HttpFetcher(Protocol):
    """Minimal subset of httpx.Client the adapters depend on (eases mocking)."""

    def get(self, url: str, *args, **kwargs): ...  # pragma: no cover

    def post(self, url: str, *args, **kwargs): ...  # pragma: no cover


FetchFn = Callable[[HttpFetcher], tuple[str, list[dict]]]


@dataclass(frozen=True)
class SourceAdapter:
    """A registered intel source adapter."""

    id: str
    description: str
    fetch: FetchFn
    # 이번 수집이 커버하는 생태계 목록(예: ["PyPI", "npm"]). 캐시 envelope에
    # 기록돼, 오프라인 조회 시 미포함 생태계를 '깨끗함'으로 오판하지 않게 한다.
    ecosystems: Callable[[], list[str]] | None = None
    # 이전 캐시와 새 수집분의 병합 함수 ``merge(prev_items, new_items) -> items``.
    # None 이면 새 수집분이 캐시를 **덮어쓴다**(전체 스냅샷 소스: OSV·KEV).
    # NVD("최근 7일")·EPSS("최근 1일")처럼 **창(window) 조회** 소스는 덮어쓰면
    # 창 밖으로 밀려난 항목이 매일 사라진다 — 시간이 지나도 데이터가 쌓이지 않고
    # 오히려 잊는다(실측 지적 2026-08-31). 그런 소스는 병합 함수로 누적한다.
    merge: Callable[[list[dict], list[dict]], list[dict]] | None = None
    # ── 선언(설계 21, 2026-12-12): "무엇을 가져와 어느 판정에 쓰는지"를 소스마다 적는다. 카탈로그 5절이 이 값을 보여 준다.
    label_ko: str = ""                 # 사람이 읽는 이름
    sends: str = "없음"                # 이 PC 에서 바깥으로 나가는 것(패키지 이름·버전·CVE 만 허용, 소스코드·개인정보 절대 금지)
    used_by: tuple[str, ...] = ()      # 이 소스를 읽는 판정·기능(코드 자리). 비어 있으면 '가져오기만 하고 쓰는 곳이 없는' 소스다
    refresh: str = "전체 스냅샷"       # 전체 스냅샷(덮어쓰기) · 창 누적(최근 N일을 병합)
    changes_verdict: bool = True       # False 면 참고 정보만 붙이고 판정은 바꾸지 않는다(KNVD 링크처럼)


@dataclass(frozen=True)
class OnlineLookup:
    """검사 중 **실시간으로** 묻는 바깥 끝점 — 캐시 소스와 달리 요청마다 이름·버전이 나간다. GVSKB_MODE=offline 이면 부르지 않는다."""

    id: str
    label_ko: str
    url: str
    sends: str
    used_by: tuple[str, ...]
    module: str


#: 실시간 조회 끝점 선언 — 코드의 URL 상수와 같은 값이어야 한다(시험이 대조).
ONLINE_LOOKUPS: tuple[OnlineLookup, ...] = (
    OnlineLookup("osv-query", "OSV.dev 취약점 질의", "https://api.osv.dev/v1/query",
                 "패키지 이름·버전·생태계", ("check_package 온라인 취약점 대조(tools/check_package.py)",),
                 "tools/check_package.py"),
    OnlineLookup("pypi-json", "PyPI 패키지 메타데이터", "https://pypi.org/pypi/{name}/json",
                 "패키지 이름(·버전)", ("check_package 신뢰 신호 — 등록일·배포자·저장소·다운로드(tools/package_metadata.py)",),
                 "tools/package_metadata.py"),
    OnlineLookup("npm-registry", "npm 레지스트리 메타데이터", "https://registry.npmjs.org/{name}",
                 "패키지 이름", ("check_package 신뢰 신호(tools/package_metadata.py)", "벤더 번들 버전 식별(tools/vendor_bundle.py)"),
                 "tools/package_metadata.py · tools/vendor_bundle.py"),
)


SOURCES: dict[str, SourceAdapter] = {}


def register_source(adapter: SourceAdapter) -> SourceAdapter:
    """Register an adapter so the update orchestrator can find it by id."""
    if adapter.id in SOURCES:
        raise ValueError(f"duplicate intel source id: {adapter.id}")
    SOURCES[adapter.id] = adapter
    return adapter

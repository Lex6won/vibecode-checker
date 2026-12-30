"""흐름 분석(`python-flow`·`js-flow`)이 **건너뛴 파일**을 점검 한 번 단위로 모은다.

두 분석은 일의 양 한도를 넘거나 구문 오류가 있는 파일을 통째로 건너뛴다(일부만 본 결과는 내지 않는다). 예전에는 그 사실이
어디에도 남지 않아 "흐름을 봤는데 깨끗함"과 "그 파일은 흐름을 못 봤음"이 구분되지 않았다. 어댑터는 모듈 수준 싱글턴이라
점검 단위 상태를 둘 자리가 없으므로, `html_sink_context.use_project` 처럼 문맥 변수로 집계기를 열고 닫는다.

- `scan_path` 가 폴더 점검 전체를 한 집계기로 감싼다. 그 안의 `scan_code` 는 그 집계기에 적는다.
- `scan_code` 를 바로 부르면(집계기가 없으면) 그 호출만의 집계기를 연다.
- 집계기가 없을 때 :func:`record` 는 아무것도 하지 않는다(분석 모듈을 직접 부르는 시험).

결과는 보고서 `engines.analysis_skips` 에 실린다(선택 필드, 기본값 빈 목록 — 보고서 계약은 필드 추가만).
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar

#: 사유 — 사람이 읽는 문구는 소비자가 정한다. 값은 고정 어휘.
# Incomplete value propagation requires review, not a failed mandatory scan.
REVIEW_BOUNDARIES = {
    "python-module-boundary": "파일 간 값 전달 확인 필요",
    "js-module-boundary": "파일 간 값 전달 확인 필요",
    "python-value-boundary": "요청 값의 사용 위치 확인 필요",
    "python-html-return": "HTML 응답의 반환값 확인 필요",
}


def review_boundary(skip):
    return skip.reason == "unsupported" and skip.engine in REVIEW_BOUNDARIES


REASONS = ("budget", "parse_error", "too_large", "error", "unsupported")
_FILES_MAX = 20                                            # 보고서에 실을 경로 수 상한(건수는 전부 센다)

_STORE: ContextVar[dict | None] = ContextVar("gvskb_flow_skips", default=None)


def active() -> bool:
    return _STORE.get() is not None


@contextmanager
def collect():
    """집계기를 연다. 이미 열려 있으면 그것을 그대로 쓴다(바깥 점검이 모은다)."""
    store = _STORE.get()
    if store is not None:
        yield store
        return
    store = {}
    token = _STORE.set(store)
    try:
        yield store
    finally:
        _STORE.reset(token)


def record(engine: str, reason: str, filename: str) -> None:
    """이 파일의 이 분석을 건너뛰었다. 같은 파일을 두 번 적어도 한 번으로 센다(HTML 원문·스크립트 사본)."""
    store = _STORE.get()
    if store is None:
        return
    store.setdefault((engine, reason if reason in REASONS else "error"), set()).add(filename)


def summary(store: dict) -> list[dict]:
    """집계 → `[{engine, reason, file_count, files}]`(엔진·사유 순)."""
    out = []
    for (engine, reason), files in sorted(store.items()):
        ordered = sorted(files)
        out.append({"engine": engine, "reason": reason, "file_count": len(ordered), "files": ordered[:_FILES_MAX]})
    return out

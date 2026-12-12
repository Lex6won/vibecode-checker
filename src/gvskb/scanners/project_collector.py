"""프로젝트 범위 수집기의 공통 입출력 — ``scan_path`` 가 등록부를 돌며 수집기를 같은 모양으로 부른다(설계 21, 3단계).

왜 있나: 자동 실행 표면·생태계 표면·인가 자세 수집기는 받는 것(정책·코드 검사 함수·이미 검사한 파일)과 돌려주는 것
(발견·건너뜀·검사 파일·표면 항목·런타임 핀·미지원 플랫폼)이 조금씩 달라 ``scan_path`` 가 셋을 따로 부르고 따로 합쳤다.
수집기 하나를 더하면 ``scan_path`` 를 또 고쳐야 했다. 여기 두 자료형으로 모양을 맞추면 수집기는 ``collect(root, ctx)``
하나만 내놓고, 호출·합치기·실패 기록은 등록부 순회 한 곳에서 한다. 판정 코드는 옮기지 않는다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from ..schema import Finding, SkippedFile

#: 경로 단위 정책 — (발견 목록, 상대 경로) → 프로파일·테스트 경로 감쇄를 적용한 발견 목록
PolicyFn = Callable[[list[Finding], str], list[Finding]]
#: 코드 조각 검사 — (본문, 상대 경로) → 발견 목록(``scan_code`` 를 시나리오·프로파일에 묶은 것)
ScanCodeFn = Callable[[str, str], list[Finding]]


@dataclass(frozen=True)
class CollectContext:
    policy: PolicyFn
    scan_code: ScanCodeFn
    #: 일반 순회가 이미 검사한 파일(슬래시 경로) — 수집기가 같은 파일을 두 번 세지 않게
    already_scanned: frozenset[str] = frozenset()


@dataclass
class CollectResult:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    scanned: list[str] = field(default_factory=list)
    #: 보고서 「자동 실행 표면」 항목(dict 로 평탄화된 것)
    entries: list[dict] = field(default_factory=list)
    #: 런타임 버전 핀 — 서식 「언어(버전)」·EOL 판단의 재료
    pins: list[dict] = field(default_factory=list)
    #: 지원 종료·미지원 플랫폼
    platforms: list[dict] = field(default_factory=list)


class ProjectCollector(Protocol):
    def __call__(self, root: Path, ctx: CollectContext) -> CollectResult: ...  # pragma: no cover

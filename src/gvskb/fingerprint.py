"""발견 지문(match_fingerprint) — 줄 번호가 밀려도 같은 자리면 같은 값, 그 자리 코드가 바뀌면 다른 값.

**왜.** 발견 `id` 는 `룰:sha256(룰·파일·줄·증거)[:10]` 이라 위에 한 줄만 끼어들어도 아래 모든 발견의 id 가 바뀐다.
정밀도 게이트의 라벨 키(`tree·file·line·rule`)도 같은 이유로 소스가 조금만 바뀌면 전부 어긋났고, 포털의 재검토는
"지난번과 같은 발견"을 줄 번호로밖에 말할 수 없었다. 이 지문은 **그 자리의 코드 모양**으로 발견을 가리킨다.

**무엇으로 만드나.** 룰 id · 루트 기준 파일 경로(`/` 구분) · 그 줄 앞뒤 2줄을 정규화한 창(문자열 리터럴→`S`,
숫자→`0`, 줄 끝 주석·공백 제거, 빈 줄 제외, 가운데 줄은 `^` 표지) · 같은 파일에 같은 창이 앞에 더 있으면 몇 번째인지(순번).
**증거(evidence)·줄 번호·엔진·등급은 넣지 않는다** — 그래야 지금은 발견이 **없는** 자리(오탐 라벨: 이제 안 나와야
하는 자리)도 소스만 있으면 같은 값을 만들 수 있다(`scripts/precision_gate.py migrate-labels`, `fingerprint_from_source`).
값 모양: `v1:<sha256 앞 16자>`, 순번이 2 이상이면 `#n` 을 붙인다.

**한계(의도한 것).** 창 안의 코드가 바뀌면(변수 이름 변경 포함) 새 지문이다 — 그 자리는 다시 봐야 할 발견이 맞다.
같은 룰이 같은 줄에 두 번 걸리면 같은 지문이다(게이트 행 키 `file·line·rule` 과 같은 성질). 순번은 같은 창이
앞에서 사라지면 하나씩 당겨진다(복붙 핸들러 중 하나를 지우면 나머지가 "새 발견"으로 보인다).
"""
from __future__ import annotations

import hashlib
import re

from .policy import normalize_newlines
from .schema import Finding

VERSION = "v1"
RADIUS = 2

_STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\\n])*`')
_COMMENT_RE = re.compile(r"(?://|#).*$")
_NUMBER_RE = re.compile(r"\d+")
_SPACE_RE = re.compile(r"\s+")


def normalize_line(line: str) -> str:
    """한 줄을 비교용으로 고른다 — 문자열 리터럴은 `S`, 숫자는 `0`, 줄 끝 주석과 여분 공백은 뺀다."""
    s = _STRING_RE.sub("S", line)
    s = _COMMENT_RE.sub("", s)
    s = _NUMBER_RE.sub("0", s)
    return _SPACE_RE.sub(" ", s).strip()


def _norm_path(path: str) -> str:
    p = str(path or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def compute(rule_id: str, path: str, window: tuple[str, ...], ordinal: int = 1) -> str:
    """지문 문자열. `window` 는 `SourceIndex.window()` 가 만든 정규화 창(없으면 빈 튜플)."""
    payload = "\n".join([str(rule_id), _norm_path(path), *window])
    digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:16]
    fp = f"{VERSION}:{digest}"
    return fp if ordinal <= 1 else f"{fp}#{ordinal}"


class SourceIndex:
    """한 파일의 정규화 줄 목록. 창·순번·지문을 같은 규칙으로 만든다(검사와 라벨 이관이 **같은 값**을 내야 한다)."""

    def __init__(self, text: str, radius: int = RADIUS) -> None:
        self.norm = [normalize_line(line) for line in normalize_newlines(text).split("\n")]
        self.radius = radius
        self._positions: dict[tuple[str, ...], list[int]] | None = None

    def window(self, line_no: int) -> tuple[str, ...]:
        """`line_no`(1부터) 앞뒤 `radius` 줄의 정규화 창. 가운데 줄은 `^` 표지를 붙여 이웃 줄의 창과 구분한다(파일 끝처럼
        앞뒤가 잘린 자리에서 이웃 줄이 같은 창을 갖지 않게). 빈 줄(정규화 뒤 빈 것 포함)은 뺀다 — 빈 줄 삽입은 변경이 아니다."""
        if line_no <= 0 or not self.norm:
            return ()
        if line_no > len(self.norm):
            return (f"@{line_no}",)                 # 본문 밖의 줄(가린 거대 줄 등) — 줄 번호로밖에 가리킬 수 없다
        lo = max(1, line_no - self.radius)
        hi = min(len(self.norm), line_no + self.radius)
        pre = [n for n in (self.norm[i - 1] for i in range(lo, line_no)) if n]
        post = [n for n in (self.norm[i - 1] for i in range(line_no + 1, hi + 1)) if n]
        return (*pre, "^" + self.norm[line_no - 1], *post)

    def ordinal(self, line_no: int) -> int:
        """같은 창을 가진 줄 가운데 몇 번째인지(1부터). 반복 코드(복붙 핸들러)를 구분한다."""
        w = self.window(line_no)
        if not w:
            return 1
        if self._positions is None:
            pos: dict[tuple[str, ...], list[int]] = {}
            for i in range(1, len(self.norm) + 1):
                if self.norm[i - 1]:                       # 빈 줄 자체는 발견 자리가 아니다
                    pos.setdefault(self.window(i), []).append(i)
            self._positions = pos
        lines = self._positions.get(w) or []
        return lines.index(line_no) + 1 if line_no in lines else 1

    def fingerprint(self, rule_id: str, path: str, line_no: int) -> str:
        if line_no <= 0:
            return compute(rule_id, path, ())
        return compute(rule_id, path, self.window(line_no), self.ordinal(line_no))


def fingerprint_from_source(text: str, rule_id: str, path: str, line_no: int) -> str:
    """소스 본문만으로 지문을 만든다 — 발견이 없는 자리(오탐 라벨)의 키를 만들 때."""
    return SourceIndex(text).fingerprint(rule_id, path, line_no)


def attach(findings: list[Finding], text: str | None) -> None:
    """지문이 없는 발견에 지문을 붙인다(제자리). `text` 가 없으면 창 대신 줄 번호 표지를 넣는다 — 그래도 서로 다른 줄의
    발견이 한 지문으로 합쳐지지는 않게."""
    idx = SourceIndex(text) if text is not None else None
    for f in findings:
        if f.match_fingerprint:
            continue
        line = int(f.location.line or 0)
        if idx is None:
            f.match_fingerprint = compute(f.rule_id, f.location.file, (f"@{line}",) if line > 0 else ())
        else:
            f.match_fingerprint = idx.fingerprint(f.rule_id, f.location.file, line)

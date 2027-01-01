"""Regex scanner — the original engine.

Compiles ``detection.patterns`` from every MD rule once at import time and
matches them against each line of input. The compiled rule cache is exposed
as ``RULES`` so the AST adapter can look up rule metadata without re-parsing.
"""
from __future__ import annotations

import ast
import hashlib
import os
import re
import sys
from collections.abc import Callable
from importlib import resources
from pathlib import Path

from ..loader import load_all_rules
from ..schema import (
    EXPOSURE_CATEGORIES,
    CodeLocation,
    Decision,
    Finding,
    Rule,
    Status,
)
from ..policy import (
    CONFIDENCE_RANK, DECISION_RANK, ENGINE_PRECISION, SEVERITY_RANK, is_value_based_rule, split_lines,
)
from ._ast_walk import walk_tree
from .base import ScannerAdapter

_FLAG_NAMES = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}

# Filename suffix → language identifier, for rule.languages filtering.
#: 문서에서 보는 범주. 예제 코드까지 코드 룰로 보면 안내문마다 오탐이 난다.
_MARKDOWN_CATEGORIES = frozenset({"privacy-public-sector", "secret-scanning"})

_EXT_TO_LANG = {
    ".md": "markdown",
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".java": "java", ".kt": "kotlin", ".scala": "scala",
    ".go": "go", ".rs": "rust",
    ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".vb": "vbnet",
    ".swift": "swift", ".m": "objc",
    ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".h": "c", ".hpp": "cpp",
    ".sql": "sql",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell",
    ".html": "html", ".htm": "html", ".xml": "xml",
    ".vue": "javascript", ".svelte": "javascript",
    # 데이터·설정 파일에도 **언어를 준다.** 예전에는 이 확장자들이 목록에 없어
    # eff_lang=None 이 됐고, 아래 언어 필터가 "언어 미상이면 통과" 라 Python/JS
    # 전용 룰이 YAML 문자열(`sink: "eval(x)"`)·JSON 케이스 ID·semgrep 룰 패턴에
    # 그대로 걸렸다(실측 2026-08-29: 자기검사 493건 중 45건). 정작 .html 은
    # 언어가 있어 필터됐으니 "알 수 없는 파일에서만 필터가 꺼지는" 역전이었다.
    # 값 기반 룰(시크릿·PII·내부망 — languages 미선언)은 영향 없이 계속 본다.
    # 데이터 파일에 실행 코드가 실리는 룰(package.json 스크립트·CI run:)은
    # 각 룰이 `languages` 에 `data` 를 **명시 opt-in** 한다.
    ".yaml": "data", ".yml": "data", ".json": "data", ".toml": "data",
    ".ini": "config", ".cfg": "config", ".conf": "config", ".env": "config",
    ".properties": "config",
    # 서버 템플릿은 HTML 로 본다(스크립트·속성 안의 JS 가 검사 대상). 노트북은 JSON 데이터.
    ".jsp": "html", ".ejs": "html", ".hbs": "html", ".ipynb": "data",
}

# A comment line cannot host a live vulnerability, so comment/docstring lines
# are skipped for *all* rules — EXCEPT these categories, whose whole purpose is
# to find secrets/credentials written *inside* comments (e.g. KISA-PY-SEC-13
# "주석문 안에 포함된 시스템 주요정보", hardcoded keys). Those keep matching.
#
# 개인정보도 같은 이유로 예외다(실측 2026-08-08). `# 테스트 대상자
# YYMMDD-XXXXXXX` 같은 실제 값이 아닌 표기를 써야 하며, 주석에 적힌
# 주민등록번호는 **여전히 개인정보 유출**이고, 커밋되면 이력에 영구히 남는다.
# "주석은 살아있는 코드가 아니다"는 *실행 위험*에는 맞지만 *노출 위험*에는
# 맞지 않는다. 두 위험을 한 규칙으로 다루던 것이 문제였다.
#
# 목록을 여기 다시 적지 않는다 — 같은 집합을 scanner.py 에도 따로 적어 두었다가
# 양쪽 모두 public-sector-internal 이 빠진 채로 남았다(실측 2026-08-09).
_COMMENT_SKIP_EXEMPT_CATEGORIES = EXPOSURE_CATEGORIES

_IGNORE_RE = re.compile(r"gvskb:\s*ignore(?:\s+([A-Za-z0-9_.:-]+))?", re.IGNORECASE)

# ── 값 검증기 ──────────────────────────────────────────────────────────────
# 정규식은 *형태*만 본다. 형태가 같은 남(13자리 정수, 16자리 카드 모양 숫자)을
# 걸러내려면 값 자체를 계산해 봐야 한다. 룰이 detection.validators 로 이름을
# 지정하면 매치된 문자열에 대해 여기 등록된 함수가 돌고, 하나라도 실패하면
# 그 매치는 발견으로 올리지 않는다.

_RRN_WEIGHTS = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)


def _rrn_checksum_ok(matched: str) -> bool:
    """주민등록번호 검증식(mod 11) — **하이픈 없는 값에만** 적용한다.

    앞 12자리에 가중치를 곱해 더한 뒤 ``(11 - 합%11) % 10`` 이 마지막 자리와
    같아야 한다. 날짜 유효성까지 통과한 13자리 난수가 이 식까지 맞을 확률은
    약 1/11 이라, 하이픈 없는 형태의 오탐이 크게 준다(실측: 임의 13자리 정수
    기준 1.51% → 0.15%).

    **하이픈이 있으면 검증식을 적용하지 않고 통과시킨다.** 두 가지 이유다:
    ① ``YYMMDD-#######`` 형태 자체가 "주민번호로 쓰려 했다"는 강한 의도 신호라
       검증식까지 요구할 이유가 없다.
    ② 2020.10. 뒷자리 개편으로 지역번호가 임의값으로 바뀌었고, 이 검증식이
       모든 신규 번호에 성립한다고 단정할 근거를 확인하지 못했다. 확실하지
       않은 규칙을 *탐지 취소*(미탐) 쪽에 쓰면 놓친 사실이 아무 데도 남지
       않으므로, 형태가 명확한 쪽에는 적용하지 않는다.
    """
    if "-" in matched:
        return True
    digits = [int(ch) for ch in matched if ch.isdigit()]
    if len(digits) != 13:
        return False
    total = sum(d * w for d, w in zip(digits[:12], _RRN_WEIGHTS))
    return (11 - total % 11) % 10 == digits[12]


def _frn_checksum_ok(matched: str) -> bool:
    """외국인등록번호 검증식 — 주민등록번호와 가중치·mod 11 이 같고 상수만 11 → 13 이다.

    ``(13 - 합%11) % 10`` 이 마지막 자리와 같아야 한다(Microsoft Presidio ``KrFrnRecognizer`` 와 같은 식,
    2026-12-12 대조). 하이픈이 있으면 RRN 과 같은 이유로 검증식을 적용하지 않고 통과시킨다 — 형태 자체가
    의도 신호이고, 2020.10 이후 번호에 이 식이 성립한다고 단정할 근거를 확인하지 못했다.
    """
    if "-" in matched:
        return True
    digits = [int(ch) for ch in matched if ch.isdigit()]
    if len(digits) != 13:
        return False
    total = sum(d * w for d, w in zip(digits[:12], _RRN_WEIGHTS))
    return (13 - total % 11) % 10 == digits[12]


def _luhn_ok(matched: str) -> bool:
    """카드번호 검증식(Luhn, mod 10).

    16자리 숫자 뭉치는 주문번호·타임스탬프·해시 조각과 형태가 같다. Luhn 은
    **임의 숫자열의 90%를 떨어뜨려** 이 룰을 쓸 만하게 만든다(1/10 만 통과).

    주민번호 검증기와 달리 하이픈 유무로 갈라 주지 않는다. 카드번호는
    `4111-1111-1111-1111` 처럼 하이픈이 있어도 여전히 그냥 16자리 숫자와
    형태가 같아, 하이픈이 "의도 신호"가 되지 못하기 때문이다.
    """
    digits = [int(ch) for ch in matched if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_IDENT_NOISE_RE = re.compile(r"[^a-z0-9]")


def _not_self_named_value(matched: str) -> bool:
    """값이 **키 이름 그 자체**면 비밀값이 아니라 변수 참조다.

    실측(2026-08-09): 시크릿 룰을 TypeScript 로 열자 객체 리터럴
    ``access_token: accessToken`` 이 '치명·차단'으로 올라왔다. 값은 비밀이
    아니라 같은 이름의 변수다. `key: value` 를 설정 대입으로 읽는 갈래가
    JS/TS 객체 리터럴 문법과 겹치면서 생긴 자리다.

    구분자 좌우를 정규화(소문자·기호 제거)해 같으면 후보에서 뺀다 —
    ``access_token`` 과 ``accessToken`` 은 둘 다 ``accesstoken`` 이다.
    **실제 비밀값이 자기 키 이름과 같을 수는 없으므로** 이 제외가 진짜 비밀을
    가릴 위험은 없다. 유일한 손실은 ``PASSWORD=password`` 같은 자기반복 값인데,
    그건 플레이스홀더 계열이라 어차피 제외 대상이다.

    구분자가 없는 매치(``sk-…``·``AKIA…``·PEM 블록)에는 아무 영향이 없다.
    한 룰의 검증기는 그 룰의 **모든** 패턴에 걸리므로, 해당 없는 모양은
    조용히 통과시켜야 한다.
    """
    head, sep, tail = matched.partition(":")
    if not sep:
        head, sep, tail = matched.partition("=")
    if not sep:
        return True
    key = _IDENT_NOISE_RE.sub("", head.lower())
    value = _IDENT_NOISE_RE.sub("", tail.strip().strip("\"'").lower())
    if not key or not value:
        return True
    return key != value


_VALIDATORS: dict[str, "Callable[[str], bool]"] = {
    "rrn_checksum": _rrn_checksum_ok,
    "frn_checksum": _frn_checksum_ok,
    "luhn": _luhn_ok,
    "not_self_named_value": _not_self_named_value,
}

# 증거 문자열 — 매치 구간을 중심으로 잘라 낸다. 줄 전체를 넣으면 200자가 넘는
# 요즘 TS/JS 한 줄에서 *매치와 무관한 앞부분만* 보여, 정탐인데도 사용자가
# 오탐으로 판단한다(실측: VoiceWhisper.tsx 의 빈 catch 가 줄 끝에 있어
# 증거에는 useEffect(fetch(...)) 만 찍혔다).
_EVIDENCE_CONTEXT = 60
_EVIDENCE_WHOLE_LINE_MAX = 200


def _infer_language(filename: str, language: str | None) -> str | None:
    if language:
        return language.lower()
    suffix = ""
    for sep in ("/", "\\"):
        if sep in filename:
            filename = filename.rsplit(sep, 1)[-1]
    low = filename.lower()
    # 확장자 없는 설정 파일 — `.env.local` 의 suffix 는 `.local` 이라 언어를 못 받아 모든
    # 언어 룰이 열렸다. 이름으로 config 를 준다.
    if low.startswith(".env") or low in {".npmrc", ".pypirc", ".netrc", "_netrc", ".htpasswd",
                                         ".git-credentials", ".pgpass", ".my.cnf", ".boto", ".s3cfg"}:
        return "config"
    dot = filename.rfind(".")
    if dot >= 0:
        suffix = filename[dot:].lower()
    return _EXT_TO_LANG.get(suffix)


def _is_python(eff_lang: str | None, filename: str) -> bool:
    return eff_lang == "python" or filename.endswith((".py", ".pyw"))


def _python_docstring_lines(code: str) -> set[int]:
    """Return line numbers occupied by Python module/class/function docstrings."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return set()

    lines: set[int] = set()
    nodes: list[ast.AST] = [tree]
    nodes.extend(n for n in walk_tree(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    for node in nodes:
        body = getattr(node, "body", [])
        if not body:
            continue
        first = body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            start = getattr(first, "lineno", 0)
            end = getattr(first, "end_lineno", start)
            if start:
                lines.update(range(start, end + 1))
    return lines


_JS_LANGS = {"javascript", "typescript"}


def _comment_lines(code: str, eff_lang: str | None, filename: str) -> set[int]:
    """Line numbers that are *entirely* comments, for JS/TS and HTML.

    Conservative and line-based: a JS line is treated as a comment when its
    stripped form starts with ``//`` or it falls inside a ``/* ... */`` block;
    an HTML line when it falls inside ``<!-- ... -->``. We never strip inline
    trailing comments — under-skipping is safer than hiding a real finding that
    shares a line with code. Mirrors the Python docstring/``#`` handling.
    """
    # `.mts`/`.cts` 를 여기 더하지 않는 이유: _EXT_TO_LANG 이 이미 typescript 로
    # 추론하므로 앞 조건에서 걸린다. 더해도 도달하지 않는 죽은 코드가 되고,
    # 변이검사로 검증할 수 없는 줄은 다음 사람에게 '검증된 것'처럼 보인다.
    is_js = eff_lang in _JS_LANGS or filename.endswith(
        (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"))
    is_html = eff_lang in {"html", "xml"} or filename.endswith((".html", ".htm", ".xml"))
    if not (is_js or is_html):
        return set()

    lines: set[int] = set()
    in_block = False          # JS /* */ block
    in_html_comment = False   # HTML <!-- --> block
    for line_no, raw in enumerate(split_lines(code), start=1):
        stripped = raw.strip()
        if is_html:
            if in_html_comment:
                lines.add(line_no)
                if "-->" in raw:
                    in_html_comment = False
                continue
            if stripped.startswith("<!--"):
                lines.add(line_no)
                if "-->" not in stripped[4:]:
                    in_html_comment = True
                continue
        if is_js:
            if in_block:
                if "*/" in raw:
                    in_block = False
                    # `*/` 뒤에 코드가 있으면 그 줄은 주석이 아니다.
                    if raw.split("*/", 1)[1].strip():
                        continue
                lines.add(line_no)
                continue
            if stripped.startswith("//"):
                lines.add(line_no)
                continue
            if stripped.startswith("/*"):
                end = stripped.find("*/", 2)
                if end == -1:
                    in_block = True
                    lines.add(line_no)
                    continue
                # `/**/ el.innerHTML = location.hash;` — 주석으로 시작할 뿐 코드 줄이다(우회 가능,
                # 전면 점검 §3-1).
                if not stripped[end + 2:].strip():
                    lines.add(line_no)
                continue
    return lines


# 언어별 주석 시작 표시. 인라인 무시(`gvskb: ignore`)는 **주석 안에 있을 때만**
# 인정한다 — 예전에는 줄 어디에 있든 인정해서, 검사 대상 코드의 *문자열 리터럴*이
# 그 문구를 담기만 해도 그 줄의 모든 룰이 꺼졌다(`msg = "gvskb: ignore 라고 쓰세요"`).
# 검사받는 쪽이 자기 검사를 끌 수 있는 통로라 좁힌다.
_COMMENT_MARKERS_BY_LANG: dict[str, tuple[str, ...]] = {
    "python": ("#",),
    "ruby": ("#",), "shell": ("#",), "powershell": ("#",),
    "data": ("#",), "config": ("#",),
    "javascript": ("//", "/*"), "typescript": ("//", "/*"),
    "java": ("//", "/*"), "kotlin": ("//", "/*"), "scala": ("//", "/*"),
    "go": ("//", "/*"), "rust": ("//", "/*"), "c": ("//", "/*"), "cpp": ("//", "/*"),
    "csharp": ("//", "/*"), "php": ("//", "/*", "#"), "swift": ("//", "/*"),
    "objc": ("//", "/*"), "vbnet": ("'",),
    "html": ("<!--",), "xml": ("<!--",),
    "sql": ("--", "/*"),
}
#: 언어를 모를 때 — 흔한 표시를 모두 허용한다(무시를 놓치는 쪽보다 안전하다).
_DEFAULT_COMMENT_MARKERS: tuple[str, ...] = ("#", "//", "/*", "<!--", "--")

# 언어별 문자열 따옴표. 주석 표시가 **문자열 안에** 있으면 주석이 아니다.
_QUOTE_CHARS_BY_LANG: dict[str, tuple[str, ...]] = {
    "python": ("'", '"'),
    "sql": ("'",),
    "vbnet": ('"',),          # vbnet 은 ' 가 주석 표시라 따옴표에서 빼야 한다
    "html": ('"', "'"), "xml": ('"', "'"),
}
_DEFAULT_QUOTE_CHARS: tuple[str, ...] = ("'", '"', "`")


# 같은 줄 끝에 붙인 무시를 **인정해도 되는** 언어.
#
# 왜 언어를 가리는가: "이 위치가 주석 안인가"를 코드가 섞인 줄에서 판정하려면
# 그 언어의 어휘 구조를 정확히 알아야 한다. `#` 계열은 문자열만 추적하면 끝나
# 손으로 짠 스캐너로도 안전하다(정규식 리터럴도, 나눗셈/정규식 모호성도 없다).
#
# 반면 JS/TS 계열은 그렇지 않다. 실측(2026-09-13, 코덱스 재검토)::
#
#     eval(user); const r = /\//; const marker = "gvskb: ignore";
#
# 정규식 리터럴 `/\//` 안의 `/` 둘이 `//` 로 보여 주석 시작으로 오인됐고, 그 줄의
# 탐지가 꺼졌다. 문자열 우회(`'http://…'`)를 막은 뒤에도 남은 구멍이다.
#
# **완전한 JS 렉서를 손으로 만드는 대신, 같은 줄 인정을 포기한다.** JS 는 정규식
# 리터럴과 나눗셈을 문맥 없이는 구분할 수 없어(`a = b / c / d`), 파서 없이 이
# 문제를 닫는 방법이 없다. 파서를 들이는 비용보다, **판정이 필요 없는 자리로
# 옮기는 것**이 안전하다 — 아래 '단독 주석 줄' 방식.
#
# 호환성: JS 의 같은 줄 무시는 2026-09-12 이전에 **아예 동작하지 않았다**.
# 잃는 사용자가 없다.
_SAME_LINE_IGNORE_LANGS: frozenset[str] = frozenset({
    "python", "ruby", "shell", "powershell", "data", "config",
})


def _is_standalone_comment_line(line: str, eff_lang: str | None) -> bool:
    """줄 **전체가** 주석으로 시작하는가.

    이쪽은 판정이 모호하지 않다 — 줄 맨 앞이 주석 표시면 그 줄은 주석이다.
    코드 한가운데서 주석 시작을 찾아내야 하는 문제가 아예 없어진다.
    """
    stripped = line.lstrip()
    if not stripped:
        return False
    markers = _COMMENT_MARKERS_BY_LANG.get(eff_lang or "", _DEFAULT_COMMENT_MARKERS)
    return stripped.startswith(markers)


class InlineIgnores:
    """한 파일의 인라인 무시 지시를 미리 계산해 두고 줄 단위로 묻는다.

    인정하는 형태는 둘뿐이다.

    1. **단독 주석 줄** — 모든 언어. 그 줄의 지시는 **바로 다음 줄**에 적용된다
       (``// eslint-disable-next-line`` 과 같은 관례)::

           // gvskb: ignore KISA-JS-INPUT-04
           el.innerHTML = userInput;

    2. **같은 줄 끝** — ``#`` 주석 언어만(python·shell·yaml 등). 어휘 구조가
       단순해 문자열 추적만으로 안전하게 판정된다::

           eval(user_input)  # gvskb: ignore

    JS/TS 계열의 같은 줄 형태는 **인정하지 않는다**(위 상수 주석 참조).
    """

    __slots__ = ("_by_line",)

    def __init__(self, code: str, eff_lang: str | None = None) -> None:
        same_line_ok = (eff_lang or "") in _SAME_LINE_IGNORE_LANGS
        by_line: dict[int, set[str] | None] = {}

        def _merge(line_no: int, ids: set[str] | None) -> None:
            if line_no not in by_line:
                by_line[line_no] = ids
                return
            existing = by_line[line_no]
            # None 은 '전부 끄기'다 — 한쪽이라도 None 이면 전부 끈다.
            by_line[line_no] = None if existing is None or ids is None else existing | ids

        lines = split_lines(code)
        for line_no, line in enumerate(lines, start=1):
            match = _IGNORE_RE.search(line)
            if match is None:
                continue
            ids = None if not match.group(1) else {match.group(1)}
            if _is_standalone_comment_line(line, eff_lang):
                _merge(line_no + 1, ids)      # 다음 줄에 적용
            elif same_line_ok and _inline_ignore_match(line, eff_lang) is not None:
                _merge(line_no, ids)
        # 파일 끝에 붙은 지시는 가리킬 줄이 없다 — 집계에서 뺀다(없는 면제를 세지 않는다).
        self._by_line = {n: ids for n, ids in by_line.items() if n <= len(lines)}

    def suppresses(self, line_no: int, rule_id: str, confidence: str | None = None) -> bool:
        if line_no not in self._by_line:
            return False
        # 값 자체가 위험인 룰(비밀값·개인정보·내부망)은 인라인 주석으로 끌 수 없다 — 승인자·만료가
        # 있는 예외 파일(.gvskb-exceptions.yaml)만 받는다. 예전엔 id 없는 `gvskb: ignore` 가 비밀 룰까지
        # 껐다(전면 점검 §3-4).
        if _value_based_rule(rule_id):
            return False
        # 37차: **외부 출처가 sink 에 닿는 것을 추적으로 확인한(confirmed)** 발견도 주석으로 끌 수 없다.
        # 그 발견은 "값의 출처를 사람이 확인해 달라"는 요청이 아니라 확인이 끝난 결과이기 때문이다.
        # 검사 대상 코드는 대개 남이(또는 AI 가) 쓴 코드다 — 주석 한 줄이 확인된 명령 삽입을 끄면
        # 게이트가 아니다. 유력(likely)·패턴 일치는 지금처럼 주석으로 끌 수 있다(사람 확인 요청이므로).
        if confidence == "confirmed":
            return False
        ids = self._by_line[line_no]
        return ids is None or rule_id in ids

    def directive_covers(self, line_no: int, rule_id: str) -> bool:
        """이 줄·이 룰을 가리키는 무시 지시가 **있는가**(적용 여부와 무관). 적용되지 않은 지시를 세는 데 쓴다."""
        if line_no not in self._by_line:
            return False
        ids = self._by_line[line_no]
        return ids is None or rule_id in ids

    def directive_count(self) -> int:
        """무시 지시가 적용된 줄 수 — 보고서·포털이 면제 현황으로 표시한다."""
        return len(self._by_line)


def _comment_start(line: str, eff_lang: str | None) -> int:
    """이 줄에서 주석이 시작하는 위치. 없으면 -1.

    **문자열 리터럴 안은 주석이 아니다.** 단순히 ``line.find("//")`` 로 찾으면
    URL 하나로 검사를 끌 수 있었다(실측 2026-09-12, 코드 검토에서 재현)::

        eval(user); const s = 'http://example/gvskb: ignore'

    ``'http://…'`` 의 ``//`` 가 주석 시작으로 오인돼, 뒤따르는 문구가 인라인 무시로
    인정되면서 그 줄의 regex 검사가 통째로 꺼졌다. 검사 대상 코드가 **자기 검사를
    끌 수 있는** 상태였고, 이 도구가 검사하는 것이 대개 남이 쓴(또는 AI 가 만든)
    코드라는 점에서 게이트로서 성립하지 않는다.

    그래서 따옴표와 이스케이프를 추적하며 왼쪽부터 훑는다.

    알려진 한계: 정규식 리터럴(``/\\/\\//``)은 추적하지 않는다. 그 안의 ``//`` 를
    주석 시작으로 볼 수 있다. 문자열 경로와 달리 공격자가 코드 위치에 정규식을
    두어야 해서 실익이 없고, 완전한 JS 렉서를 들이는 비용이 더 크다고 보았다.
    """
    markers = _COMMENT_MARKERS_BY_LANG.get(eff_lang or "", _DEFAULT_COMMENT_MARKERS)
    quotes = _QUOTE_CHARS_BY_LANG.get(eff_lang or "", _DEFAULT_QUOTE_CHARS)
    quote = ""
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2          # 이스케이프 — 다음 글자는 따옴표라도 문자열을 닫지 않는다
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in quotes:
            quote = ch
            i += 1
            continue
        for marker in markers:
            if line.startswith(marker, i):
                return i
        i += 1
    return -1


def _value_based_rule(rule_id: str) -> bool:
    """이 룰이 값 기반(노출) 룰인가 — 인라인 무시의 대상이 아니다."""
    rule = lookup_rule(rule_id)
    return is_value_based_rule(rule_id, (rule or {}).get("category"))


def _inline_ignore_match(line: str, eff_lang: str | None):
    """주석 안에 있는 `gvskb: ignore` 매치. 없으면 None."""
    match = _IGNORE_RE.search(line)
    if match is None:
        return None
    start = _comment_start(line, eff_lang)
    if start < 0 or match.start() < start:
        return None
    return match


def _ignored_rule_ids(line: str, eff_lang: str | None = None) -> set[str] | None:
    """이 줄이 끄는 룰 id 집합. ``None`` 이면 **모든 룰**을 끈다(id 미지정)."""
    match = _inline_ignore_match(line, eff_lang)
    if not match:
        return set()
    rule_id = match.group(1)
    if not rule_id:
        return None
    return {rule_id}


def line_ignores_rule(line: str, rule_id: str, eff_lang: str | None = None) -> bool:
    """**같은 줄** 무시만 보는 단순 판정 — 줄 하나만 있고 문맥이 없는 호출자용.

    같은 줄 형태를 인정하는 언어(``#`` 주석 계열)에서만 참이 될 수 있다. 그 밖의
    언어는 항상 False 이며, 단독 주석 줄 형태는 :class:`InlineIgnores` 가 본다.

    엔진마다 따로 구현하면 한쪽만 고쳐져 우회가 남는다. 실제로 그랬다:
    ``js_taint`` 와 ``ast_scanner`` 는 각자 ``_IGNORE_RE.search(line)`` 를 썼고
    주석 여부를 전혀 보지 않아, 문자열 안의 문구로도 억제됐다.
    """
    if (eff_lang or "") not in _SAME_LINE_IGNORE_LANGS or _value_based_rule(rule_id):
        return False
    ignored = _ignored_rule_ids(line, eff_lang)
    if ignored is None:
        return True
    return rule_id in ignored


def count_inline_ignores(code: str, eff_lang: str | None = None) -> int:
    """인라인 무시 지시가 적용된 **줄 수**.

    승인된 예외(`.gvskb-exceptions.yaml`)는 승인자·사유·만료가 있어야 유효하지만,
    인라인 주석은 아무 근거 없이 그 줄의 검사를 끈다. 세지 않으면 보고서에도
    포털 심사 화면에도 흔적이 남지 않아, 지적을 끄고 '이상 없음'을 받는 경로가
    보이지 않는다. **숨기지 말고 센다.**
    """
    return InlineIgnores(code, eff_lang).directive_count()


def _suppresses_rule(
    *,
    line: str,
    line_no: int,
    rule: dict,
    docstring_lines: set[int],
    python_comments_enabled: bool,
) -> bool:
    """파이썬 주석·독스트링 줄을 건너뛸지 판단한다(인라인 무시는 호출자가 먼저 본다)."""
    category = str(rule.get("category") or "")
    if category in _COMMENT_SKIP_EXEMPT_CATEGORIES:
        return False  # secret-scanning rules keep matching inside comments
    if line_no in docstring_lines:
        return True
    return python_comments_enabled and line.lstrip().startswith("#")


def _resolve_rules_dir() -> Path:
    """env override → repo checkout → packaged data."""
    override = os.environ.get("GVSKB_RULES_DIR")
    if override:
        return Path(override)
    pkg_root = Path(__file__).resolve().parent.parent
    project_root = pkg_root.parent.parent
    repo_rules = project_root / "rules"
    if repo_rules.exists():
        return repo_rules
    return Path(str(resources.files("gvskb").joinpath("rules")))


#: 패턴 원문에 줄바꿈이 들어 있는가 — `\n` 또는 `[\s\S]`(아무 글자, 줄바꿈 포함).
_MULTILINE_HINT_RE = re.compile(r"\\n|\[\\s\\S\]|\[\\S\\s\]")


def _compile_rule(rule: Rule) -> dict | None:
    detection = rule.detection
    if detection is None:
        return None

    # patterns 를 의도적으로 비운 룰 = **전용 엔진(AST 등)이 발행하는 룰**.
    # 줄 단위 regex 로는 삽입 값의 출처를 알 수 없어 오탐이 불가피한 주제
    # (예: DDL 조립)를 AST 판단에만 맡기기 위한 장치다. 컴파일된 패턴이 0개라
    # regex 매칭에는 절대 걸리지 않지만, lookup_rule 로 조회는 가능해야
    # 엔진이 Finding 을 만들 수 있다.
    engine_only = not detection.patterns

    flags = 0
    for flag_name in detection.flags:
        flags |= _FLAG_NAMES.get(flag_name, 0)

    compiled: list[re.Pattern[str]] = []
    line_patterns: list[re.Pattern[str]] = []
    multi_patterns: list[re.Pattern[str]] = []
    for pattern in detection.patterns:
        try:
            pat = re.compile(pattern, flags)
        except re.error as exc:
            print(f"[regex_scanner] invalid regex in {rule.id}: {exc}", file=sys.stderr)
            continue
        compiled.append(pat)
        # 줄바꿈을 품은 패턴(`\n`·`[\s\S]`)은 줄 단위 매칭으로는 **영원히 맞지 않는다** —
        # 승인 룰 35개의 패턴이 그렇게 죽어 있었다(전면 점검 §3-4). 파일 단위로 따로 돈다.
        if _MULTILINE_HINT_RE.search(pattern):
            multi_patterns.append(re.compile(pattern, flags | re.MULTILINE))
        else:
            line_patterns.append(pat)
    if not compiled and not engine_only:
        return None

    # 맥락 제외 패턴 — 같은 줄에 매칭되면 발견을 취소한다(예: 안내문의 예시 IP).
    excludes: list[re.Pattern[str]] = []
    for pattern in detection.exclude_patterns:
        try:
            excludes.append(re.compile(pattern, flags))
        except re.error as exc:
            print(f"[regex_scanner] invalid exclude regex in {rule.id}: {exc}", file=sys.stderr)

    # 값 검증기 — 이름이 등록돼 있지 않으면 *조용히 통과시키지 않고* 경고한다.
    # 오타 난 검증기 이름이 무시되면 룰이 의도보다 느슨하게 동작하는데, 그
    # 사실이 아무 데도 드러나지 않는다.
    validators: list[Callable[[str], bool]] = []
    for name in detection.validators:
        fn = _VALIDATORS.get(name)
        if fn is None:
            print(f"[regex_scanner] unknown validator {name!r} in {rule.id}", file=sys.stderr)
            continue
        validators.append(fn)

    return {
        "rule_id": rule.id,
        "title": rule.title_en or rule.title_ko,
        "plain_title": rule.title_ko,
        "severity": rule.severity,
        "decision": rule.decision_default or Decision.warn,
        "category": detection.category or (rule.domains[0] if rule.domains else "uncategorized"),
        "patterns": compiled,
        "line_patterns": line_patterns,
        "multi_patterns": multi_patterns,
        "excludes": excludes,
        "validators": validators,
        "dedup_group": detection.dedup_group,
        "string_arguments": detection.string_arguments,
        "confidence": detection.confidence,
        "languages": {lang.lower() for lang in rule.languages},
        "why": detection.why_it_matters or rule.body[:200].strip(),
        "impact": detection.public_sector_impact,
        "fix": detection.safe_fix,
        "refs": detection.references,
        "auto": detection.can_auto_fix,
        # 43차 — 발견에 CWE 를 싣고(Finding.cwe), MOIS 결과표가 룰↔항목을 잇는 데 쓴다.
        "cwe": list(rule.cwe),
        "baseline": list(rule.related_baseline),
    }


def _load_runtime_rules() -> list[dict]:
    """Compile runnable rules, gated by rule status.

    실행(집행) 게이트 — 검색/설명(search_rules·get_rule)은 모든 status를 그대로
    보여주지만, *스캐너가 실제로 집행*하는 룰은 status로 거른다:
    - approved / stale: 집행 (stale은 재검토 기한 초과일 뿐 룰 자체는 유효 —
      조용히 꺼지면 recall이 보이지 않게 줄어든다. doctor가 별도로 경고)
    - proposed: 기본 미집행. 자동 생성 룰(intel promote)이 사람 검토 없이
      바로 발화하는 것을 막는다. GVSKB_ALLOW_PROPOSED=1 로 옵트인.
    - deprecated: 절대 미집행.
    """
    runtime: list[dict] = []
    strict = os.environ.get("GVSKB_STRICT_RULES", "").lower() in {"1", "true", "yes"}
    allow_proposed = os.environ.get("GVSKB_ALLOW_PROPOSED", "").lower() in {"1", "true", "yes"}
    for rule in load_all_rules(_resolve_rules_dir(), strict=strict):
        if rule.status == Status.deprecated:
            continue
        if rule.status == Status.proposed and not allow_proposed:
            continue
        compiled = _compile_rule(rule)
        if compiled is not None:
            runtime.append(compiled)
    return runtime


# Loaded once at import; refreshable via reload_rules().
RULES: list[dict] = _load_runtime_rules()


def reload_rules() -> int:
    """Reload rules from disk. Returns the new rule count."""
    global RULES
    RULES = _load_runtime_rules()
    return len(RULES)


def lookup_rule(rule_id: str) -> dict | None:
    """Return the compiled rule entry for a rule_id, or None."""
    for r in RULES:
        if r["rule_id"] == rule_id:
            return r
    return None


def _finding_id(rule_id: str, filename: str, line_no: int, evidence: str) -> str:
    digest = hashlib.sha256(
        f"{rule_id}:{filename}:{line_no}:{evidence}".encode("utf-8"),
    ).hexdigest()[:10]
    return f"{rule_id}:{digest}"


#: 가려진 자리에 남기는 표식. 담당자가 "여기가 원문이 아니다"를 **문자열 안에서**
#: 알 수 있어야 한다. 보고서 라벨만으로는 증거를 복사해 붙인 순간 사라진다.
#:
#: 마크다운에서 안전한 모양을 골랐다. 이전 표식 `***REDACTED***` 는 별 넷이
#: 굵게+기울임으로 렌더돼 보고서마다 서식이 깨졌고, 영어라 비전공 담당자에게
#: 아무것도 알려주지 않았다.
MASK_MARK = "[마스킹]"

#: 이 함수가 만들어 내는 마스킹 모양들. "정말 가려졌는가"를 되묻기 위한 것이다.
#: 보고서가 모든 증거에 '마스킹됨' 딱지를 붙이면 그 딱지는 정보가 아니다 —
#: `eval(x)` 옆의 '마스킹됨'을 본 담당자는 무엇이 가려졌는지 찾다가 지친다.
_MASKED_SHAPE_RE = re.compile(
    r"\[마스킹\]|\d{6}-[1-4]\*{6}|01[016789]-\*{4}-\d{4}"
    r"|\d{4}-\*{4}-\*{4}-\d{3,4}",           # 카드번호 앞 4·뒤 4 만 남긴 모양
)


def evidence_is_masked(text: str) -> bool:
    """증거 문자열에 실제로 가려진 부분이 있는가."""
    return bool(text) and bool(_MASKED_SHAPE_RE.search(text))


def _partial(token: str) -> str:
    """앞뒤 일부만 남기고 가린다 — **식별은 되고 사용은 불가**하게.

    담당자는 유출된 키를 폐기·재발급해야 하는데, 통째로 가리면 한 파일에
    키가 여러 개일 때 **어느 것인지 구분할 수 없다**. 그렇다고 원문을 실으면
    보고서가 유출본을 한 벌 더 만든다 — 이 보고서는 파일로 저장되고 결재로
    올라가고 감사로그에 남는다.

    노출 비율을 길이에 비례시킨다(앞 ¼·뒤 ⅛, 각각 8자·4자 상한). 짧은 값은
    비율로 따져도 남는 부분이 너무 커지므로 통째로 가린다.
    """
    n = len(token)
    head, tail = min(8, n // 4), min(4, n // 8)
    if head + tail < 6:
        return MASK_MARK
    return f"{token[:head]}{MASK_MARK}{token[n - tail:]}"


#: **비밀번호는 부분 노출하지 않는다.** API 키는 기계가 만든 고엔트로피 값이라
#: 앞 몇 자를 봐도 나머지를 좁히지 못하지만, 비밀번호는 사람이 지어 저엔트로피다
#: — `P@ss…` 넉 자가 추측을 실질적으로 도와준다. 게다가 어느 비밀번호인지는
#: 변수명(`DB_PASSWORD`)이 이미 말해 주므로 부분 노출로 얻는 것도 없다.
_FULL_MASK_KEYS = re.compile(r"(?i)(?:^|[._-])(password|passwd|pwd|비밀번호|암호)$")


def _mask_quoted_value(m: re.Match[str]) -> str:
    lead, key, value, close = m.group(1), m.group(2), m.group(3), m.group(4)
    # 앞 단계(sk-·AKIA)가 이미 가린 값을 다시 가리면 남겨 둔 식별 정보가 사라진다.
    if _MASKED_SHAPE_RE.search(value):
        return m.group(0)
    return f"{lead}{MASK_MARK if _FULL_MASK_KEYS.match(key) else _partial(value)}{close}"


def redact_evidence(text: str) -> str:
    """Mask Korean PII, secrets, AWS/sk-* keys, and credential-shaped strings.

    가리되 **통째로 가리지는 않는다.** 무엇이 노출됐는지 담당자가 알아보지
    못하면 보고서는 조치로 이어지지 않는다. 국내 관행대로 주민등록번호는
    생년월일·성별자리를, 휴대전화는 뒷 네 자리를 남기고, 나머지 비밀값은
    길이에 비례해 앞뒤 일부만 남긴다. 비밀번호만 예외로 통째로 가린다.
    """
    text = re.sub(r"\b(\d{6})-?([1-4])\d{6}\b", r"\1-\2******", text)
    text = re.sub(r"\b(01[016789])-?\d{3,4}-?(\d{4})\b", r"\1-****-\2", text)
    # 이메일 — 앞 두 글자와 도메인만 남긴다. 보고서가 또 하나의 유출 경로가 되지 않게 한다.
    text = re.sub(r"(?<![\w.+-])([A-Za-z0-9]{1,2})[A-Za-z0-9._%+-]*@((?:[A-Za-z][A-Za-z0-9-]*\.)+[A-Za-z]{2,})", r"\1***@\2", text)
    # 탐지 룰보다 **일부러 느슨하게** 잡는다. 여기서 못 가리면 토큰이 보고서·
    # 로그·오류 메시지에 그대로 찍히지만, 넓게 가려서 생기는 손해는 증거 문자열이
    # 조금 덜 읽히는 것뿐이다. 비대칭이 명백하므로 과잉 마스킹 쪽을 택한다.
    # (실측: sk- 만 가려서 sk_ggtrust_… 형식 기관 API 키가 무방비였다.)
    # 좌측 경계: `risk-management-framework` 처럼 단어 중간의 sk- 에서
    # 시작하면 키가 아니다 — 공개 URL 을 가려 증거를 못 읽게 했다
    # (실측 2026-08-29). `` 대신 lookbehind 를 쓰는 이유는 `_sk-…` 처럼
    # 식별자 끝에 붙은 경우 `` 가 통과시키기 때문이다.
    text = re.sub(r"(?<![A-Za-z0-9_\-/.])sk[-_][A-Za-z0-9_-]{8,}", lambda m: _partial(m.group(0)), text)
    text = re.sub(r"AKIA[0-9A-Z]{16}", lambda m: _partial(m.group(0)), text)
    # URL 안의 자격증명 `scheme://user:비밀@host` — 비밀번호이므로 통째로 가린다.
    # 실측(2026-08-29): DB 접속 URL 의 `user:비밀번호@host` 자리가 보고서에 원문으로 실렸다.
    text = re.sub(r"(://[^\s:/@\"']+:)([^\s@\"']+)(@)", lambda m: f"{m.group(1)}{MASK_MARK}{m.group(3)}", text)
    # JWT 3세그먼트 — 헤더 앞 4자만 남긴다(어느 토큰인지 식별용).
    text = re.sub(
        r"(eyJ[A-Za-z0-9_-]{4})[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+",
        lambda m: f"{m.group(1)}{MASK_MARK}", text,
    )
    # 카드번호(Visa·MC·Amex·Discover 접두 + 13~16자리) — 앞 4·뒤 3~4 만 남긴다.
    text = re.sub(
        r"(?<![\d.])((?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2})))[- ]?\d{4}[- ]?\d{4}[- ]?(\d{3,4})(?![\d.])",
        r"\1-****-****-\2", text,
    )
    # 인용값 규칙 — 키 어휘를 **탐지 룰과 같게** 둔다. 예전엔 `SECRET_KEY`·
    # `SIGNING_KEY`·`JWT_SECRET_KEY`(접미 `_KEY`)·`비밀번호 =`·`**password** =`
    # 가 전부 원문으로 실렸다(실측 2026-08-29). 보고서는 결재로 올라가고
    # 감사로그에 남으므로, 여기서 못 가리면 도구가 유출본을 한 벌 더 만든다.
    text = re.sub(
        r"(?i)((?:[\w.\-]*[._-])?(api[_-]?key|secret(?:[_-]?key)?|signing[_-]?key|private[_-]?key"
        r"|access[_-]?key|auth[_-]?token|password|passwd|pwd|token|비밀번호|암호)(?:\*\*)?\s*[:=]\s*[\"'])([^\"']+)([\"'])",
        _mask_quoted_value,
        text,
    )
    return text.strip()[:240]


def redact_secret_material(text: str) -> str:
    """**비밀 파일의 내용 한 줄**을 가린다 — 파일명이 이미 비밀임을 말하는 자리용.

    `redact_evidence` 는 `키 = "값"` 꼴이나 `sk-`·`AKIA` 접두사를 단서로 삼는다.
    그런데 비밀 파일(`.secret_key`·`password.txt`)의 내용은 **접두사도 변수명도
    없는 맨 토큰**이라 그 어느 단서에도 걸리지 않는다. 결과적으로 *맨 비밀값을
    찾으라고 만든 룰*(`GOV-SECRET-KEYFILE-001`)의 증거만 유일하게 안 가려졌다 —
    실측(2026-08-10) 지자체 재난대응 웹앱 검사에서 세션 서명키 64자가 보고서에 통째로
    실렸다. 그 보고서는 `.check-reports/` 에 저장되고 결재로 올라간다.

    같은 판단을 `redact_evidence` 에 넣지 않는 이유는 룰 정의가 적어 둔 그대로다:
    **줄만 봐서는 64자 hex 가 해시인지 키인지 구분할 수 없다.** 전역에 적용하면
    커밋 해시·체크섬·무결성 값까지 가려 '늘 켜진 마스킹'이 되고, 그러면 딱지가
    정보이기를 멈춘다. 여기서는 호출부가 `_is_secret_filename` 을 이미 통과했고
    값 모양(`_HEXLIKE_RE`·`_SECRET_VALUE_RE`)까지 확인한 뒤라 문맥이 확정돼 있다.

    `키=값` 줄이면 **키는 남긴다** — 한 파일에 값이 여럿일 때 어느 것을 폐기해야
    하는지는 키 이름이 말해 준다.
    """
    base = redact_evidence(text)
    if not base or evidence_is_masked(base):
        return base
    key, sep, value = base.partition("=")
    if sep:
        stripped = value.strip().strip("\"'")
        if len(stripped) >= 8:
            return f"{key}={_partial(stripped)}"
    return _partial(base)


# 순위 상수는 policy.py 한 벌을 쓴다(예전엔 여기와 scanner.py 의 엔진 순위가 서로 달랐다).
_SEVERITY_RANK = SEVERITY_RANK
_DECISION_RANK = DECISION_RANK


# 엔진의 근거 강도. 예전 순위는 (심각도, 결정, rule_id) 라 동점이면 문자열 비교로
# "KISA-" 가 "GOV-" 를 이겨 **regex KISA 가 AST-confirmed GOV 를 밀어냈다**(자기검사
# 2026-08-29, S-8). 데이터 흐름을 본 발견이 패턴만 본 발견보다 앞서야 한다.
_ENGINE_PRECISION = ENGINE_PRECISION
_CONFIDENCE_RANK = CONFIDENCE_RANK


def _dedup_rank(finding: Finding) -> tuple:
    # 엔진 정밀도 → 근거 → 심각도 → 결정 → rule_id. rule_id 를 마지막에 넣어
    # 같은 무게일 때 실행 순서와 무관하게 항상 같은 룰이 남게 한다(리포트 재현성).
    return (
        _ENGINE_PRECISION.get(finding.engine or "", 0),
        _CONFIDENCE_RANK.get(finding.confidence or "", 0),
        _SEVERITY_RANK.get(finding.severity, 0),
        _DECISION_RANK.get(finding.decision, 0),
        # 엔진·근거·무게가 전부 같으면 공공 특화 룰(GOV-)이 대표다 — 안전한 수정·
        # 공공 영향 설명이 그쪽에 있고, 포털·하네스가 참조하는 id 도 대부분 GOV 다.
        1 if finding.rule_id.startswith("GOV-") else 0,
        finding.rule_id,
    )


def _merge_into(winner: Finding, loser: Finding) -> Finding:
    """패자의 rule_id·references 를 승자에 합친다 — 근거를 버리지 않는다."""
    also = list(winner.also_matched)
    for rid in [loser.rule_id, *loser.also_matched]:
        if rid != winner.rule_id and rid not in also:
            also.append(rid)
    refs = list(winner.references)
    for r in loser.references:
        if r not in refs:
            refs.append(r)
    merged = {"also_matched": also, "references": refs}
    if loser.engine == "js-flow" and loser.confidence == "confirmed" and winner.confidence == "pattern-only":
        # The traced path explains the same line better. The decision stays the winner's.
        merged.update(confidence="confirmed", evidence=loser.evidence)
    return winner.model_copy(update=merged)


def merge_math_reviews(findings: list[Finding]) -> list[Finding]:
    """Pair only the same call, not two evaluations that happen to share a line."""
    def location(f):
        return (f.location.file, f.location.line, f.location.column)

    primary = {location(f) for f in findings if f.rule_id == "KISA-JS-INPUT-02"
               and f.location.column and f.confidence == "confirmed"}
    secondary = {location(f): f for f in findings if f.rule_id == "GOV-SOURCE-MATH-CODE"
                 and location(f) in primary and f.decision.value == "warn"}
    if not secondary:
        return findings
    return [
        _merge_into(f, secondary[location(f)]) if f.rule_id == "KISA-JS-INPUT-02" and location(f) in secondary else f
        for f in findings if f is not secondary.get(location(f))
    ]


def merge_redirect_reviews(findings: list[Finding], pairs: set[int]) -> list[Finding]:
    """Preserve both rule IDs on one unverified redirect, after profile filtering."""
    primary = {f.location.line for f in findings if f.rule_id == "KISA-JS-INPUT-07"
               and f.location.line in pairs}
    secondary = {f.location.line: f for f in findings if f.rule_id == "GOV-SOURCE-REDIRECT"
                 and f.confidence == "pattern-only" and f.location.line in primary}
    kept = []
    for f in findings:
        other = secondary.get(f.location.line)
        if other is not f:
            if other and f.rule_id == "KISA-JS-INPUT-07":
                f = _merge_into(f, other)
                if other.location.column and other.evidence:
                    f.evidence = f"{f.evidence} · {other.evidence}"[:512]
            kept.append(f)
    return kept


def dedupe_by_group(findings: list[Finding]) -> list[Finding]:
    """같은 ``dedup_group`` 룰이 같은 파일·같은 줄에 걸리면 하나만 남긴다.

    같은 코드를 다른 각도로 보는 룰(예: KISA-JS-ERR-02 '오류상황 대응 부재' 와
    -03 '부적절한 예외 처리' 는 둘 다 빈 catch 를 본다)이 각각 발행하면 검토자는
    같은 한 줄을 두 번 고쳐야 하는 줄 안다. 그룹을 선언한 룰끼리만 묶으므로,
    서로 다른 주제의 룰이 우연히 같은 줄에 걸린 것은 그대로 남는다.
    """
    kept: list[Finding] = []
    seen: dict[tuple[str, int | None, str], int] = {}
    for finding in findings:
        rule = lookup_rule(finding.rule_id)
        group = (rule or {}).get("dedup_group")
        if not group:
            kept.append(finding)
            continue
        key = (finding.location.file, finding.location.line, group)
        index = seen.get(key)
        if index is None:
            seen[key] = len(kept)
            kept.append(finding)
        elif _dedup_rank(finding) > _dedup_rank(kept[index]):
            kept[index] = _merge_into(finding, kept[index])
        else:
            kept[index] = _merge_into(kept[index], finding)
    return kept


def evidence_for_match(line: str, start: int, end: int) -> str:
    """매치 구간을 중심으로 증거를 잘라 낸다(짧은 줄은 그대로).

    잘라 낸 쪽에는 '…' 를 붙여 *줄의 일부*임을 드러낸다. 그래야 검토자가
    "왜 이 코드가 걸렸지?" 를 증거만 보고 판단할 수 있다.
    """
    if len(line.strip()) <= _EVIDENCE_WHOLE_LINE_MAX:
        return redact_evidence(line)
    left = max(0, start - _EVIDENCE_CONTEXT)
    right = min(len(line), end + _EVIDENCE_CONTEXT)
    snippet = line[left:right].strip()
    if left > 0:
        snippet = "… " + snippet
    if right < len(line):
        snippet = snippet + " …"
    return redact_evidence(snippet)


def build_finding(rule: dict, *, filename: str, line_no: int, evidence: str,
                  engine: str, confidence: str | None = None) -> Finding:
    # 근거 강도 기본값 — 엔진이 명시하지 않으면 방식으로 추정한다.
    # regex 는 값의 출처를 알 수 없으므로 항상 pattern-only 다(실측에서 이 구분이
    # 없어 상수 기반 SQL 조립이 '치명'으로 보고됐다).
    if confidence is None:
        # 룰이 스스로 선언한 값이 최우선 — 패턴 자체가 확증인 경우가 있다.
        confidence = rule.get("confidence") or ("pattern-only" if engine == "regex" else "likely")
    return Finding(
        id=_finding_id(rule["rule_id"], filename, line_no, evidence),
        rule_id=rule["rule_id"],
        title=rule["title"],
        plain_title=rule["plain_title"],
        severity=rule["severity"],
        decision=rule["decision"],
        category=rule["category"],
        location=CodeLocation(file=filename, line=line_no),
        evidence=evidence,
        why_it_matters=rule["why"],
        public_sector_impact=rule["impact"],
        safe_fix=rule.get("fix"),
        references=rule["refs"],
        cwe=list(rule.get("cwe") or []),
        can_auto_fix=bool(rule.get("auto", False)),
        requires_approval_to_bypass=rule["decision"] == Decision.block,
        confidence=confidence,
        engine=engine,
    )


# ── 파일 단위 선별 ─────────────────────────────────────────────────────────
# 줄마다 룰 103개 × 패턴 404개를 대던 것을, 파일 전체에 한 번 대 봐서 **어디에서도 맞을 수 없는**
# 룰은 줄 순회에서 뺀다(실측 2026-10-13: 파일당 평균 남는 룰 0.4개). 결과가 달라지면 안 되므로
# 판정이 줄 경계에 기대는 패턴은 선별하지 않고 항상 줄 단위로 본다:
#   · 부정 전방/후방 탐색 `(?!` `(?<!` — 여러 줄 본문에서는 다음 줄 글자가 끼어들어 결과가 뒤집힌다
# `^`·`$` 는 MULTILINE 으로 줄 단위와 같게 만들고, 그 밖의 차이(`\s*` 가 줄바꿈을 넘는 것 등)는
# 파일 전체에서 **더 많이** 맞는 쪽이라 선별이 너그러워질 뿐 놓치지 않는다.
_PREFILTER_CACHE: dict[int, tuple] = {}


def _prefilter_patterns(rule: dict) -> tuple | None:
    """룰의 파일 단위 선별 패턴. 선별하면 안 되는 룰이면 None(항상 줄 단위)."""
    key = id(rule)
    hit = _PREFILTER_CACHE.get(key)
    if hit is not None and hit[0] is rule:
        return hit[1]
    pats: tuple | None = []
    for pat in rule["patterns"]:
        if "(?!" in pat.pattern or "(?<!" in pat.pattern:
            pats = None
            break
        try:
            pats.append(re.compile(pat.pattern, pat.flags | re.MULTILINE))
        except re.error:
            pats = None
            break
    result = tuple(pats) if pats is not None else None
    _PREFILTER_CACHE[key] = (rule, result)
    return result


def _rules_that_can_match(code: str, eff_lang: str | None, categories: set[str] | None) -> list[dict]:
    active: list[dict] = []
    for rule in RULES:
        if categories and rule["category"] not in categories:
            continue
        if eff_lang == "markdown" and rule.get("category") not in _MARKDOWN_CATEGORIES:
            continue
        rule_langs = rule.get("languages") or set()
        if rule_langs and eff_lang and eff_lang not in rule_langs:
            continue
        pats = _prefilter_patterns(rule)
        if pats is None or any(p.search(code) for p in pats):
            active.append(rule)
    return active


class RegexScanner(ScannerAdapter):
    """Single-line regex matcher driven by MD ``detection.patterns``."""

    name = "regex"

    def scan(
        self,
        code: str,
        *,
        filename: str = "<memory>",
        language: str | None = None,
        scenario: str | None = None,
        profile: str = "public-default-strict",
        categories: set[str] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        eff_lang = _infer_language(filename, language)
        is_python = _is_python(eff_lang, filename)
        docstring_lines = _python_docstring_lines(code) if is_python else set()
        comment_lines = _comment_lines(code, eff_lang, filename) if not is_python else set()
        ignores = InlineIgnores(code, eff_lang)
        # 줄이 한두 개뿐인 긴 본문(미니파이드)에 분류를 좁혀 돌릴 때는 파일 단위 선별이 곧 줄 단위
        # 매칭과 같은 일을 두 번 하는 것이다 — 분류만으로 거른다.
        if categories and code.count("\n") <= 2:
            active = [r for r in RULES if r["category"] in categories]
        else:
            active = _rules_that_can_match(code, eff_lang, categories)
        for line_no, line in enumerate(split_lines(code), start=1):
            is_comment = line_no in comment_lines
            for rule in active:
                if categories and rule["category"] not in categories:
                    continue
                # JS/TS/HTML comment-only line: skip every rule except the
                # secret-scanning ones (which look for keys inside comments).
                if is_comment and rule["category"] not in _COMMENT_SKIP_EXEMPT_CATEGORIES:
                    continue
                # 인라인 무시는 **모든 언어**에 적용된다 — 룰 카드가 JS 사용자에게도
                # 안내하는 장치이므로 파이썬 전용이어서는 안 된다. 다만 인정하는
                # 형태는 언어마다 다르다(InlineIgnores 참조).
                if ignores.suppresses(line_no, rule["rule_id"], rule.get("confidence")):
                    continue
                if is_python and _suppresses_rule(
                    line=line,
                    line_no=line_no,
                    rule=rule,
                    docstring_lines=docstring_lines,
                    python_comments_enabled=True,
                ):
                    continue
                # Language filter: a rule with a non-empty `languages` set only
                # applies when input language matches (or input language is unknown).
                if eff_lang == "markdown" and rule.get("category") not in _MARKDOWN_CATEGORIES:
                    continue
                rule_langs = rule.get("languages") or set()
                if rule_langs and eff_lang and eff_lang not in rule_langs:
                    continue
                # 매치 객체를 들고 있어야 ① 값 검증기를 돌리고 ② 증거를 매치
                # 구간으로 자를 수 있다. 검증기가 떨어뜨린 매치는 다음 패턴으로
                # 계속 시도한다 — 한 룰의 여러 패턴 중 하나만 통과하면 된다.
                validators = rule.get("validators") or ()
                match = None
                for pat in rule.get("line_patterns", rule["patterns"]):
                    candidate = pat.search(line)
                    if candidate is None:
                        continue
                    if validators and not all(v(candidate.group(0)) for v in validators):
                        continue
                    match = candidate
                    break
                if match is None:
                    continue
                # 맥락 제외 — 예시·플레이스홀더 문구가 같은 줄에 있으면 취소.
                if any(ex.search(line) for ex in rule.get("excludes") or ()):
                    continue
                evidence = evidence_for_match(line, match.start(), match.end())
                findings.append(build_finding(
                    rule, filename=filename, line_no=line_no,
                    evidence=evidence, engine=self.name,
                ))
        findings.extend(self._scan_multiline(
            code, filename, eff_lang, active, categories,
            is_python=is_python, docstring_lines=docstring_lines,
            comment_lines=comment_lines, ignores=ignores,
        ))
        # 중복 묶기는 여기서 하지 않는다 — 룰별 정확도 평가(evaluate)는 "이 룰이
        # 잡았는가"를 물으므로, 묶어 버리면 가려진 룰의 재현율이 0으로 보인다.
        # 묶기는 scan_code 가 결과를 합칠 때 한다.
        return findings

    def _scan_multiline(
        self, code: str, filename: str, eff_lang: str | None, active: list[dict],
        categories: set[str] | None, *, is_python: bool, docstring_lines: set[int],
        comment_lines: set[int], ignores: InlineIgnores,
    ) -> list[Finding]:
        """줄바꿈을 품은 패턴을 **파일 전체**에 대고, 맞은 자리의 줄 번호를 역산한다.

        같은 줄의 억제 규칙(인라인 무시·주석·독스트링·맥락 제외)은 줄 단위와 똑같이 적용한다.
        """
        out: list[Finding] = []
        lines: list[str] | None = None
        for rule in active:
            multi = rule.get("multi_patterns") or ()
            if not multi:
                continue
            if categories and rule["category"] not in categories:
                continue
            if eff_lang == "markdown" and rule.get("category") not in _MARKDOWN_CATEGORIES:
                continue
            rule_langs = rule.get("languages") or set()
            if rule_langs and eff_lang and eff_lang not in rule_langs:
                continue
            validators = rule.get("validators") or ()
            seen_lines: set[int] = set()
            for pat in multi:
                for m in pat.finditer(code):
                    if validators and not all(v(m.group(0)) for v in validators):
                        continue
                    line_no = code.count("\n", 0, m.start()) + 1
                    if line_no in seen_lines:
                        continue
                    if lines is None:
                        lines = split_lines(code)
                    line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                    if line_no in comment_lines and rule["category"] not in _COMMENT_SKIP_EXEMPT_CATEGORIES:
                        continue
                    if ignores.suppresses(line_no, rule["rule_id"], rule.get("confidence")):
                        continue
                    if is_python and _suppresses_rule(
                        line=line, line_no=line_no, rule=rule,
                        docstring_lines=docstring_lines, python_comments_enabled=True,
                    ):
                        continue
                    if any(ex.search(m.group(0)) or ex.search(line) for ex in rule.get("excludes") or ()):
                        continue
                    seen_lines.add(line_no)
                    line_start = code.rfind("\n", 0, m.start()) + 1
                    start = m.start() - line_start
                    end = min(len(line), start + max(1, min(len(m.group(0)), len(line) - start)))
                    out.append(build_finding(
                        rule, filename=filename, line_no=line_no,
                        evidence=evidence_for_match(line, start, end), engine=self.name,
                    ))
        return out

"""Review hints for raw template output and JS call arguments. Store no source in evidence."""
import json
from pathlib import Path
import re

from ..policy import attenuate
from ..schema import Severity
from .boundary_review import _signal
from .regex_scanner import build_finding, lookup_rule

_JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".cts", ".mts"}
_TEMPLATE = {".vue", ".svelte", ".html", ".htm", ".hbs", ".ejs", ".jinja", ".jinja2", ".j2"}
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)|\{\{!.*?(?:\}\}|\Z)|\{#.*?(?:#\}|\Z)|<%#.*?(?:%>|\Z)", re.S)
_RAW = re.compile(
    r"""(?:\bv-html|\[innerHTML\])\s*=\s*(?:"([^"]{1,512})"|'([^']{1,512})')"""
    r"|\{@html\s+([^}]{1,512})\}|\{\{\{([^}]{1,512})\}\}\}|<%-([^%]{1,512})%>"
    r"|\{\{([^}]{1,512}?)\|\s*safe\s*\}\}|(\{%\s*autoescape\s+false\s*%\})", re.I)
_LITERAL = re.compile(r"""(?:'[^']*'|"[^"]*"|\d+|null|true|false)""")
_LABEL = re.compile(r"(?i)(?:label|title|placeholder|hint|error)_[\w.]+|[\w.]+_(?:label|title|placeholder|hint|error)")


def translations(rows, code, filename):
    """Only demote a single, unambiguous UI label. A directory never suppresses secrets."""
    p = Path(filename.replace("\\", "/"))
    if p.suffix.lower() != ".json" or not {"i18n", "locales", "translations", "lang"}.intersection(
            part.lower() for part in p.parts[:-1]):
        return rows
    lines = code.splitlines()
    result = []
    for f in rows:
        if f.rule_id == "GOV-SECRET-APIKEY-001" and 0 < f.location.line <= len(lines):
            line = lines[f.location.line-1].strip().removeprefix("{").removesuffix("}").removesuffix(",")
            if len(line) <= 512 and line.count(":") == 1:
                try:
                    pairs = json.loads("{" + line + "}", object_pairs_hook=list)
                except ValueError:
                    pairs = []
                if len(pairs) == 1:
                    key, value = pairs[0]
                    if (_LABEL.fullmatch(key) and isinstance(value, str) and
                            re.fullmatch(r"[^\W\d_]+(?:[ .?!’-]+[^\W\d_]+)*[.?!]?", value) and
                            (value.isalpha() and value.istitle() or " " in value)):
                        f = attenuate(f, step="translation_label", severity=Severity.low,
                                      reason="번역 리소스의 화면 문구 후보입니다. 실제 자격증명인지 확인하세요.")
        result.append(f)
    return result


def _raw(path, number, detail, python=False):
    f = _signal(path, number, "KISA-PY-INPUT-04" if python else "KISA-JS-INPUT-04", "input_validation",
                detail, "외부 입력이나 저장된 값이 HTML로 해석되는지 확인하세요.",
                "기본 이스케이프를 유지하고 HTML이 필요한 경우 검증한 정화 함수를 사용하세요.")
    f.cwe = ["CWE-79"]
    return f


def review(code, filename):
    suffix = Path(filename).suffix.lower()
    if suffix in _TEMPLATE and any(s in code for s in ("{{", "{%", "{@", "<%-", "v-html", "[inner")):
        text = _COMMENT.sub(lambda m: "\n" * m[0].count("\n"), code)
        line, offset = 1, 0
        for match in _RAW.finditer(text):
            value = next(v for v in match.groups() if v).strip()
            if not value or _LITERAL.fullmatch(value):
                continue
            line += text.count("\n", offset, match.start())
            offset = match.start()
            yield _raw(filename, line, "템플릿의 HTML 출력과 이스케이프 확인", match.lastindex in (6, 7))
    if suffix not in _JS or not any(k in code for k in
            ("cookieParser", ".sign", ".verify", "bypassSecurityTrustHtml", ".find", ".delete", ".update",
             ".decode", "setHeader", "chmod", "createCipheriv")):
        return
    from ._ts_parse import LineIndex, parse, walk
    from .flow_skips import record
    if len(code) > 1024 * 1024:
        record("js-call-review", "too_large", filename)
        return
    parsed = parse(code, filename)
    if not parsed:
        return
    root, source = parsed
    line_of = LineIndex(source)
    static_keys = set()
    if ".sign" in code or ".verify" in code or "cookieParser" in code:
        for statement in root.named_children:
            if statement.type != "lexical_declaration" or statement.children[0].type != "const":
                continue
            for decl in statement.named_children:
                ident, value = decl.child_by_field_name("name"), decl.child_by_field_name("value")
                if (ident and ident.type == "identifier" and value and value.type == "string" and
                        value.end_byte - value.start_byte > 2):
                    static_keys.add(ident.text)
    for node in walk(root):
        if node.type != "call_expression" or node.has_error:
            continue
        fn = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if not fn or not arguments or fn.end_byte-fn.start_byte > 180:
            continue
        name = fn.text.decode("utf8")
        args = [a for a in arguments.named_children if a.type != "comment"]
        line = line_of(node)
        if name.endswith(".bypassSecurityTrustHtml") and args and args[0].type != "string":
            yield _raw(filename, line, "HTML 신뢰 처리 전 입력 출처 확인")
        index = {"cookieParser": 0, "jwt.sign": 1, "jwt.verify": 1, "jsonwebtoken.sign": 1, "jsonwebtoken.verify": 1}.get(name)
        if index is not None and len(args) > index and (
                args[index].type == "string" and args[index].end_byte - args[index].start_byte > 2
                or args[index].type == "identifier" and args[index].text in static_keys):
            rule = lookup_rule("KISA-JS-SEC-06")
            if rule:
                yield build_finding(rule, filename=filename, line_no=line, evidence="인증 함수에 고정 문자열 인수 사용 · 값 생략",
                                    engine="ts-structure", confidence="likely")
        if (args and name.endswith((".find", ".findOne", ".deleteOne", ".updateOne", ".deleteMany", ".updateMany"))
                and args[0].type == "member_expression" and args[0].end_byte-args[0].start_byte < 90
                and args[0].text in {b"req.body", b"request.body", b"req.query", b"request.query"}):
            f = _signal(filename, line, "GOV-JS-QUERY-OBJECT", "input_validation", "요청 객체를 조회 조건으로 직접 전달",
                        "필터 연산자나 기관 범위를 사용자가 지정할 수 있는지 확인하세요.",
                        "허용한 필드의 자료형을 검증하고 서버에서 권한 범위를 결합하세요.", engine="ts-structure")
            f.cwe = ["CWE-943", "CWE-639"]
            yield f
        if name.endswith(".setHeader") and len(args) == 2 and args[1].type == "member_expression" and re.fullmatch(
                rb"(req|request)\.(query|params|headers)\.\w+", args[1].text):
            f = _signal(filename, line, "GOV-JS-HEADER-VALUE", "input_validation", "응답 헤더에 요청 값 사용",
                        "실행 환경의 헤더 검증과 허용 값 범위를 확인하세요.",
                        "허용된 값만 선택하고 줄바꿈이 포함된 값은 거부하세요.", engine="ts-structure")
            f.cwe = ["CWE-113"]
            yield f
        if name in {"fs.chmod", "fs.chmodSync", "fs.promises.chmod"} and len(args) >= 2 and args[1].text in {
                b"0o777", b"0o666", b"0o707", b"0o606"}:
            f = _signal(filename, line, "GOV-JS-FILE-MODE", "misconfig", "다른 사용자에게 쓰기 허용",
                        "임시 파일과 운영 자료에 적용되는 권한을 확인하세요.", "가장 좁은 필요한 권한으로 생성하세요.")
            f.cwe = ["CWE-732"]
            yield f
        if name == "crypto.createCipheriv" and args and args[0].type == "string":
            algorithm = args[0].text[1:-1].lower()
            if algorithm.startswith(b"des") or algorithm.endswith(b"-ecb"):
                f = _signal(filename, line, "GOV-JS-CIPHER-REVIEW", "crypto", "암호화 설정 재검토",
                            "운영 데이터 보호에 적합한 설정인지 확인하세요.", "기관이 승인한 암호 모듈과 설정을 적용하세요.")
                f.cwe = ["CWE-327"]
                yield f
        if name in {"jwt.decode", "jsonwebtoken.decode"} and node.parent.type == "variable_declarator":
            var = node.parent.child_by_field_name("name")
            if not var or var.type != "identifier" or var.end_byte - var.start_byte > 80:
                continue
            block = node.parent.parent.parent if node.parent.parent else None
            if not block or block.end_byte - block.start_byte > 8192:
                continue
            text = source[node.end_byte:block.end_byte]
            if b".verify(" not in text and re.search(
                    rb"\b(?:res|response|reply)\.(?:json|send)\(\s*\{[^{}]{0,300}\b" +
                    re.escape(var.text) + rb"\.(?:sub|role|userId)\b", text):
                f = _signal(filename, line, "GOV-AUTH-JWT-DECODE-001", "authentication", "서명 검증 확인 전 사용자 정보 반환",
                            "응답의 사용자·권한 값이 검증된 토큰에서 왔는지 확인하세요.",
                            "검증에 성공한 결과에서만 신원과 권한을 읽으세요.", engine="ts-structure")
                f.cwe = ["CWE-347"]
                yield f

"""Small bounded summaries for human review of JS modules."""
import hashlib
import re

from ..schema import CodeLocation, Decision, Finding, Severity

_FUNCTION = re.compile(
    r"\b(?:async\s+)?function\s+([\w$]+)\s*\([^()]*\)\s*\{"
    r"|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s+)?(?:\([^()]*\)|[\w$]+)\s*=>\s*"
)
_NETWORK = re.compile(r"^(?:await\s+)?(?:fetch|axios(?:\.\w+)?)\s*\(")
_CALL = re.compile(r"^(?:await\s+)?([\w$]+)\s*\(")


def network_returns(code):
    if "fetch" not in code and "axios" not in code:
        return set()
    names = set()
    for match in _FUNCTION.finditer(code):
        body = code[match.end():match.end()+2048]
        if match[1] or body.startswith("{"):
            body = body.split("}", 1)[0]
            found = re.search(r"\breturn\s+([^;\n]+)", body)
            if not found:
                continue
            result = found[1].strip()
            variable = re.fullmatch(r"(?:await\s+)?([\w$]+)(?:\.json\(\))?", result)
            if variable:
                assignment = re.search(r"\b" + re.escape(variable[1]) + r"\s*=\s*([^;\n]+)", body[:found.start()])
                if assignment:
                    result = assignment[1]
        else:
            result = body.split("\n", 1)[0]
        if _NETWORK.match(result) and not re.search(r"\.(?:then|catch)\s*\(", re.sub(r"\.then\(\s*\(?(\w+)\)?\s*=>\s*\1\.json\(\)\s*\)", "", result)):
            names.add(match[1] or match[2])
    return names


def source_call(expr, sources):
    call = _CALL.match(expr)
    return call and call[1] in sources


_MESSAGE = re.compile(
    r"""\baddEventListener\s*\(\s*["']message["']\s*,\s*(?:async\s+)?(?:function\s*\w*\s*)?\(?\s*(\w+)\s*\)?\s*(?:=>)?\s*\{"""
)
_EMPTY = re.compile(r"\bcatch\s*\{\s*\}")


def partial_slots(code, line):
    """Show only names and lines of simple unwrapped slots, never literal values."""
    if not line or "${" not in code:
        return []
    lines = code.splitlines()
    start = max(0, line-25)
    window = "\n".join(lines[start:line+12])[:12000]
    result = []
    for template in re.finditer(r"`([^`]+)`", window):
        if not re.search(r"\$\{\s*(?:esc(?:ape(?:html)?)?|DOMPurify\.sanitize)\s*\(", template[1], re.I):
            continue
        for slot in re.finditer(r"\$\{\s*([a-zA-Z_$][\w$]*(?:\.[\w$]+)*)\s*\}", template[1]):
            number = start + 1 + window.count("\n", 0, template.start(1)+slot.start())
            result.append(f"{number}행 {slot[1][:60]}")
            if len(result) == 6:
                return result
    return result


def _without_comments(text):
    tokens = re.compile(r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
    return tokens.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith("/") else m[0], text)


def _executable_view(code, filename):
    """Keep executable template substitutions and the literals needed by message guards."""
    from ._ts_parse import parse

    def mask(token):
        if token in (b"'message'", b'"message"') or re.fullmatch(
                rb"""['"]https?://[^'"/\s]+['"]""", token):
            return token
        return re.sub(rb"[^\r\n]", b" " if token.startswith((b"//", b"/*")) else b"_", token)

    parsed = parse(code, filename)
    if not parsed or parsed[0].has_error:
        # Without a syntax tree, leave templates with substitutions visible.
        tokens = rb"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
        return re.sub(tokens, lambda m: mask(m[0]), code.encode()).decode()
    root, src = parsed
    out = bytearray(src)
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in {"comment", "string", "string_fragment", "regex", "jsx_text"}:
            span = slice(node.start_byte, node.end_byte)
            out[span] = mask(src[span])
        else:
            stack.extend(node.named_children)
    return out.decode()


def _web_checks(findings, code, filename, original):
    from .boundary_review import _signal
    from .js_taint import CONST, SANITIZED, classify_html_sinks
    for i, line in enumerate(code.splitlines(), 1):
        if "express.static" in line and re.search(r"\bexpress\.static\(\s*__dirname\s*[,)]", line):
            findings.append(_signal(filename, i, "GOV-JS-STATIC-ROOT", "misconfig",
                                    "서버 코드가 있는 폴더를 정적 경로로 제공",
                                    "프로그램과 설정 파일이 공개 대상에 포함되는지 확인하세요.",
                                    "공개할 파일만 별도 폴더에 두고 해당 폴더만 서비스하세요."))
        if re.search(r"\blocation\.(?:href\s*=(?!=)|(?:assign|replace)\s*\()\s*(?:location\.(?:search|hash)|(?:next|redirect|returnUrl|redirectUrl)\b)", line, re.I):
            findings.append(_signal(filename, i, "GOV-JS-NAVIGATION", "input_validation",
                                    "화면 이동 대상 검증 확인", "이동할 주소의 출처와 허용 범위를 확인하세요.",
                                    "상대 경로 또는 허용한 출처의 URL만 사용하세요."))
    if not ("srcdoc" in code or ("$(" in code or "jQuery(" in code)):
        return
    existing = {f.location.line for f in findings if f.rule_id == "KISA-JS-INPUT-04"}
    lines = code.splitlines()
    for line, verdict in classify_html_sinks(_without_comments(original)).items():
        if line in existing or verdict.state in (CONST, SANITIZED) or line > len(lines):
            continue
        if re.search(r"\.srcdoc\s*=|(?:\$|jQuery)\([^)]*\)\s*\.\s*(?:append|before|after)\s*\(", lines[line-1]):
            findings.append(_signal(filename, line, "KISA-JS-INPUT-04", "input_validation",
                                    "HTML로 처리되는 동적 출력", "표시할 값의 출처와 HTML 해석 여부를 확인하세요.",
                                    "텍스트로 출력하거나 삽입 문맥에 맞게 검증한 값만 사용하세요."))


def supplement(findings, code, filename):
    from .regex_scanner import build_finding, lookup_rule

    if not any(k in code for k in ("message", "catch", "srcdoc", "express.static", "location.", "$(", "jQuery(")):
        return
    original = code
    code = _executable_view(code, filename)
    _web_checks(findings, code, filename, original)
    if "catch" in code:
        rule = lookup_rule("KISA-JS-ERR-03")
        for match in _EMPTY.finditer(code):
            # Ignore only a single best-effort stream cancellation, never a surrounding transaction.
            if re.search(r"\btry\s*\{\s*Promise\.resolve\(\w+\.cancel\(\)\)\.catch\(\(\)\s*=>\s*\{\}\);\s*\}\s*$",
                         code[max(0, match.start()-256):match.start()]):
                continue
            if rule and not code[code.rfind("\n", 0, match.start())+1:match.start()].strip().startswith("//"):
                findings.append(build_finding(rule, filename=filename, line_no=code.count("\n", 0, match.start())+1,
                                              evidence="catch {}", engine="regex"))
    if "message" not in code:
        return
    for match in _MESSAGE.finditer(code):
        from .js_taint import _matching_close
        section = code[match.end()-1:match.end()+12000]
        end = _matching_close(section, 0, "{", "}")
        body = section[1:end if end >= 0 else None]
        event = re.escape(match[1])
        use = re.search(r"\b"+event+r"\.data\b", body)
        if not use:
            continue
        guard = (r"""^\s*if\s*\(\s*""" + event +
                 r"""\.origin\s*!==\s*(?:['"]https?://[^'"/\s]+['"]|(?:window\.)?location\.origin)\s*\)\s*(?:\{\s*)?(?:return|throw)\b""")
        if re.search(guard, body[:use.start()]):
            continue
        line = code.count("\n", 0, match.start())+1
        findings.append(Finding(
            id=hashlib.sha256(f"message:{filename}:{line}".encode()).hexdigest()[:20],
            rule_id="GOV-JS-MESSAGE-ORIGIN", category="input_validation",
            title="창 간 메시지 수신 출처 확인", plain_title="메시지를 보낸 창의 출처를 확인하세요",
            decision=Decision.warn, severity=Severity.medium, confidence="pattern-only",
            location=CodeLocation(file=filename, line=line), evidence="message 이벤트의 data 사용",
            why_it_matters="데이터 사용 전 출처 검증을 확인하지 못했습니다. 허용된 창과 메시지 구조를 확인하세요.",
            safe_fix="허용한 전체 origin과 발신 창을 대조하고 메시지 구조를 검증하세요."))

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


def supplement(findings, code, filename):
    from .regex_scanner import build_finding, lookup_rule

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
        body = code[match.end():match.end()+3000].split("}", 1)[0]
        event = re.escape(match[1])
        use = re.search(r"\b"+event+r"\.data\b", body)
        if not use:
            continue
        if re.search(r"\b"+event+r"\.origin\s*!==\s*['\"]https?://[^'\"]+['\"]\s*\)\s*(?:return|throw)\b", body[:use.start()]):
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

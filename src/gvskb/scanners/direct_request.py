"""Show direct, local data paths. A check on the value, or an unknown step, ends the path."""

import re

from ._ts_parse import unwrap, walk
from .js_source_review import _FUNCTION, _args, _field, _local, _name, _param, _text
from .regex_scanner import build_finding, lookup_rule
from ..policy import attenuate

_GO, _END, _STOP = "go", "end", "stop"
_DECLARED = {
    "lexical_declaration",
    "variable_declaration",
    "function_declaration",
    "import_statement",
    "class_declaration",
}
_FIELDS = r"(?:params|query|body|headers|cookies|url|files|file)"
_REQUEST = "@request"  # Stands for a destructured request parameter.
_KEEPS = {"trim", "toLowerCase", "toUpperCase", "toString", "trimStart", "trimEnd"}
_LOGS = re.compile(r"^(?:console|logger|log|winston|debug)\b")
# Text after which the rest of an address still chooses the host: "https://", "//", "http://user@".
_OPEN_HOST = re.compile(r"(?:[a-z][a-z0-9+.\-]*:)?//[^/?#\s]*|[a-z][a-z0-9+.\-]*:/?", re.I)
_GLOBALS = ("String", "eval", "Function", "fetch")
_TYPES = {"type", "set", "header", "setHeader", "contentType", "writeHead"}


def direct(fn, libs, touched=()):
    """Yield (call, proof) for client values that reach a risky call without a visible check.

    `touched` names the request fields that an earlier layer may have changed or judged.
    """
    from .js_transfers import ACTIONS
    from .request_context import chain

    body = _field(fn, "body")
    response = _param(fn, 1)
    req, fields = _param(fn, 0), {}
    if not req:
        first = _field(fn, "parameters")
        first = first.named_children[0] if first and first.named_children else None
        pattern = _field(first, "pattern") or first
        if pattern is not None and pattern.type == "object_pattern":
            req = _REQUEST
            for item in pattern.named_children:
                key, name = _text(_field(item, "key") or item), _text(_field(item, "value") or item)
                if key.isidentifier() and name.isidentifier():
                    fields[name] = req + "." + key
    if not body or fn.has_error or not req or not response or body.end_byte - body.start_byte > 32768:
        return
    # Resolve built-in functions only if the identifier has no other binding.
    scope = fn
    while scope.parent:
        scope = scope.parent
    shadowed = set(libs)
    for word in _GLOBALS:
        if word.encode() + b"(" not in body.text:
            continue
        if any(
            item.type in _DECLARED and re.search(rf"\b{word}\b", item.text.decode("utf8", "replace")) and item != top
            for top in [_top(fn)]
            for item in scope.named_children
        ) or any(_param(fn, i) == word for i in range(6)):
            shadowed.add(word)
    changed = set()
    fixed_host = set()  # Local names whose text starts with something other than the client value.
    typed = False
    for n in walk(body):
        if n.type in {"assignment_expression", "augmented_assignment_expression"}:
            changed.add(_text(_field(n, "left")))
        elif n.type == "update_expression":
            changed.add(_text(_field(n, "argument")))
        elif n.type == "variable_declarator" and _name(_field(n, "name")) in _GLOBALS:
            shadowed.add(_name(_field(n, "name")))
        elif n.type == "call_expression" and chain(_field(n, "function"), {}).partition(".")[2] in _TYPES:
            typed = True

    def trace(n, local, depth=0):
        n = unwrap(n)
        if not n or depth > 16:
            return None

        def sub(node):
            return trace(node, local, depth + 1)

        if n.type == "identifier" and _name(n) in local:
            return local[_name(n)]
        if n.type == "await_expression" and n.named_children:
            return sub(n.named_children[0])
        if n.type == "call_expression":
            fn_node = _field(n, "function")
            args = _args(n)
            if chain(fn_node, {}) in {req + ".get", req + ".header"} and len(args) == 1 and args[0].type == "string":
                return ("headers", n.start_point[0] + 1, ()) if "headers" not in touched else None
            if _text(fn_node) == "String" and len(args) == 1 and "String" not in shadowed:
                return sub(args[0])
            if fn_node.type == "member_expression" and _name(fn_node) in _KEEPS:
                if not args or _name(fn_node) == "toString" and args[0].type == "string":
                    return sub(_field(fn_node, "object"))
            return None
        if n.type in {"identifier", "member_expression", "subscript_expression"}:
            origin = chain(n, fields)
            prefix = req + "."
            if origin.startswith(prefix) and re.fullmatch(_FIELDS + r"(?:\.\w+){0,3}", origin[len(prefix) :]):
                kind = origin[len(prefix) :].split(".")[0]
                return (kind, n.start_point[0] + 1, ()) if kind not in touched else None
            if n.type != "identifier":
                parent = sub(_field(n, "object"))
                if parent and _name(n):
                    return parent
            return None
        if n.type == "binary_expression" and _text(_field(n, "operator")) in {"||", "??"}:
            # A literal default does not judge the value it replaces.
            right = unwrap(_field(n, "right"))
            return sub(_field(n, "left")) if right.type in {"string", "number", "null", "undefined"} else None
        if n.type in {"binary_expression", "template_string", "template_substitution"}:
            if n.type == "binary_expression" and _text(_field(n, "operator")) != "+":
                return None
            result = None
            for part in n.named_children:
                if part.type in {"string", "string_fragment", "number", "escape_sequence"}:
                    continue
                val = sub(part)
                if not val and mentions(part, local):
                    return None  # The value passes through a step that may clean it.
                result = result or val
            return result
        return None

    def pieces(node, depth=0):
        """Literal text and other expressions of a concatenation, in order."""
        node = unwrap(node)
        if node is None or depth > 16:
            return
        if node.type in {"binary_expression", "template_string", "template_substitution"}:
            for part in node.named_children:
                yield from pieces(part, depth + 1)
        elif node.type in {"string", "string_fragment"}:
            yield _text(node)[1:-1] if node.type == "string" else _text(node)
        else:
            yield node

    def chooses_host(node):
        """Does the client value decide where an address points, not only its path or query?"""
        text = ""
        for part in pieces(node):
            if isinstance(part, str):
                text += part
            else:
                names = {_text(t) for t in walk(part) if t.type == "identifier"}
                if names & (known | {req} | set(fields)):
                    return not names & fixed_host
                if not text:
                    return False  # A base address from configuration.
                text += "x"
            if text and not _OPEN_HOST.fullmatch(text):
                return False
        return False

    def mentions(node, local):
        return any(
            t.type in {"identifier", "shorthand_property_identifier"}
            and (_text(t) == req or _text(t) in local or _text(t) in fields)
            for t in walk(node)
        )

    def present(node, local, depth=0):
        """A condition that only asks whether the value exists, or does not involve it."""
        node = unwrap(node)
        if node is None or depth > 10:
            return False
        if not mentions(node, local):
            return not any(
                c.type
                in {
                    "call_expression",
                    "assignment_expression",
                    "augmented_assignment_expression",
                    "update_expression",
                    "new_expression",
                    "await_expression",
                }
                for c in walk(node)
            )
        if node.type == "unary_expression" and _text(node.children[0]) == "!":
            return present(_field(node, "argument"), local, depth + 1)
        if node.type == "binary_expression":
            op, left, right = _text(_field(node, "operator")), _field(node, "left"), unwrap(_field(node, "right"))
            if op in {"&&", "||"}:
                return present(left, local, depth + 1) and present(right, local, depth + 1)
            empty = _text(right) in {"''", '""', "null", "undefined", "'undefined'", '"undefined"'}
            left = unwrap(left)
            if left.type == "unary_expression" and _text(left.children[0]) == "typeof":
                return op in {"==", "===", "!=", "!=="}
            return op in {"==", "===", "!=", "!=="} and empty and bool(trace(left, local))
        if node.type == "call_expression":
            return chain(_field(node, "function"), {}) in {req + ".isAuthenticated", req + ".isUnauthenticated"}
        owner = chain(node, fields)
        if owner.startswith((req + ".session", req + ".user")):
            return True
        return bool(trace(node, local))

    def risk(call, local, computed):
        """(rule, argument that carries the danger) of a call."""
        func = _field(call, "function")
        full = chain(func, libs)
        args = _args(call)
        method = _name(func)
        if (
            method in {"query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe"}
            and "." in full
            and (
                re.search(
                    r"(?:^|\.)(?:db|database|pool|sql|sqlite|conn(?:ection)?|knex|prisma|sequelize|client|cursor)\w*\.",
                    full,
                    re.I,
                )
                or re.search(r"\b(?:select|insert|delete|update|from|where)\b", _text(args[0]), re.I)
            )
        ):
            return "INPUT-01", args[0]
        if _text(func) in {"eval", "Function"} and _text(func) not in shadowed:
            return "INPUT-02", args[-1]
        action = ACTIONS.get(full) if _text(func).split(".")[0] in libs or full == "fetch" and "fetch" not in shadowed else None
        if action == "COMMAND":
            return "INPUT-05", args[0]
        if action == "MATH-CODE":
            return "INPUT-02", args[0]
        if action == "OUTBOUND":
            index = 1 if full == "needle.request" else 0
            return ("INPUT-12", args[index]) if len(args) > index and chooses_host(args[index]) else None
        if action == "DESERIALIZE-CODE-03":
            return "CODE-03", args[0]
        if action == "PATH" and full.startswith("fs."):
            return "INPUT-03", args[0]
        if (
            full == response + ".redirect"
            and args[-1].type in {"identifier", "member_expression", "subscript_expression", "call_expression"}
            and _name(args[-1]) not in computed
        ):
            return "INPUT-07", args[-1]
        if full in {response + ".sendFile", response + ".download"} and len(args) == 1:
            return "INPUT-03", args[0]
        if full == response + ".send" and not typed and args[0].type in {"binary_expression", "template_string"}:
            if re.search(r"<\s*[a-z]", _text(args[0]), re.I):
                return "INPUT-13", args[0]
        return None

    def declare(stmt, local, computed):
        """Bind the names of a declaration. False if a step is not understood."""
        for decl in stmt.named_children:
            left, value = _field(decl, "name"), _field(decl, "value")
            if not left or decl.type != "variable_declarator":
                return False
            if not value:
                continue
            item = trace(value, local)
            if not item:
                continue
            source, at, hops = item
            if len(hops) >= 8:
                return False
            if left.type == "identifier":
                names = [_name(left)]
            elif left.type == "object_pattern":
                names = [_text(_field(x, "value") or x) for x in left.named_children]
            else:
                return False
            for name in names:
                if name in {req, response} or name in libs or not re.fullmatch(r"[\w$]+", name):
                    return False
                if name in changed:
                    return False  # A later assignment may replace the value.
                if unwrap(value).type in {"binary_expression", "template_string"} or _name(value) in computed:
                    computed.add(name)
                if not chooses_host(value):
                    fixed_host.add(name)
                known.add(name)
                local[name] = (source, at, hops + (decl.start_point[0] + 1,))
        return True

    found = []
    known = set()

    def inspect(stmt, local, computed):
        """Report the risky calls of one statement and say whether the path goes on."""
        nodes = list(_local(stmt))
        if any(
            n.type in {"assignment_expression", "augmented_assignment_expression", "ternary_expression"}
            or n.type == "optional_chain"
            or n.type == "binary_expression"
            and _text(_field(n, "operator")) == "&&"
            for n in nodes
        ):
            return _STOP
        carry = _GO
        for call in nodes:
            if call.type not in {"call_expression", "new_expression"}:
                continue
            if call.type == "call_expression" and _args(call) and (hit := risk(call, local, computed)):
                if item := trace(hit[1], local):
                    source, at, hops = item
                    found.append((call, (hit[0], source, at, hops, _name(_field(call, "function")))))
                    continue
            # Any other use of the value might validate, replace or escape it.
            name = _text(_field(call, "function"))
            if mentions(call, local) and not _LOGS.match(name) and not trace(call, local):
                carry = _STOP
        return carry

    def run(statements, local, computed, depth=0):
        for stmt in statements:
            if stmt.type in {"comment", "empty_statement"} or stmt.type in _FUNCTION:
                continue
            if depth > 12:
                return _STOP
            if stmt.type == "statement_block":
                state = run(stmt.named_children, dict(local), set(computed), depth + 1)
                if state != _GO:
                    return state
                continue
            if stmt.type == "if_statement":
                if not present(_field(stmt, "condition"), local):
                    return _STOP
                arms = [_field(stmt, "consequence"), _field(stmt, "alternative")]
                states = []
                for arm in arms:
                    if arm is not None and arm.type == "else_clause":
                        arm = arm.named_children[-1] if arm.named_children else None
                    states.append(run([arm], dict(local), set(computed), depth + 1) if arm is not None else _GO)
                if _STOP in states:
                    return _STOP
                if states == [_END, _END]:
                    return _END
                continue
            if stmt.type == "try_statement":
                state = run([_field(stmt, "body")], local, computed, depth + 1)
                return state if state == _END else _STOP
            if stmt.type in {"lexical_declaration", "variable_declaration"}:
                state = inspect(stmt, local, computed)
                if state == _STOP or not declare(stmt, local, computed):
                    return _STOP
                continue
            if stmt.type == "return_statement":
                inspect(stmt, local, computed)
                return _END
            if stmt.type == "throw_statement":
                return _END
            if stmt.type != "expression_statement":
                return _STOP
            if inspect(stmt, local, computed) == _STOP:
                return _STOP
        return _GO

    if body.type == "statement_block":
        run(body.named_children, {}, set())
    else:
        inspect(body, {}, set())
    # Functions that call themselves would keep this syntax tree until the next full garbage collection.
    trace = pieces = present = run = None  # noqa: F811
    yield from found


def _top(node):
    while node.parent and node.parent.parent:
        node = node.parent
    return node


def finding(path, line, proof):
    rule, source, at, hops, method = proof
    entry = lookup_rule("KISA-JS-" + rule)
    if entry:
        parts = [f"요청 {source} {at}행", *(f"대입 {ln}행" for ln in hops), f"{method} 인수 {line}행"]
        row = build_finding(
            entry, filename=path, line_no=line, evidence=" → ".join(parts), engine="js-flow", confidence="confirmed"
        )
        # This proves data movement only. Keep the deployment policy unchanged.
        row = attenuate(
            row,
            step="web_flow",
            reason=(
                "요청값의 전달 경로는 확인했지만 이 경로에서 값을 검사한 흔적을 찾지 못했습니다. "
                "공통 검증 여부를 사람이 확인하도록 검토 대상으로 표시합니다."
            ),
        )
        row.why_it_matters = "입력 전달 경로가 확인됐습니다. 공통 검증과 실행 조건을 확인하세요. " + row.why_it_matters
        return row

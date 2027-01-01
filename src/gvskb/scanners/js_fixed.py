"""Destinations that a file fixes itself. Used to drop a finding, so every step must be understood."""

import re

from ._ts_parse import LineIndex, unwrap, walk
from .js_checks import Facts, _outward, _stops
from .js_source_review import _FUNCTION, _args, _field, _name, _string, _text

_HOST = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?/[^\\]*")
_NUMBERS = {"Number", "parseInt", "parseFloat"}


def _built_in(node, names, shared):
    node = unwrap(node)
    name = _text(_field(node, "function")) if node is not None and node.type == "call_expression" else ""
    return name in names and name not in shared


def is_number(node, shared=()):
    return _built_in(node, _NUMBERS, shared)


def fixed_target(node, numbers, encoded, constants, facts, shared=()):
    """`https://host/items/${id}`: the host is written here and the rest cannot leave that path."""
    text = ""
    waiting = [node]
    for _ in range(64):
        if not waiting:
            return bool(_HOST.fullmatch(text)) and not facts.spent
        part = unwrap(waiting.pop(0))
        if part is None:
            return False
        if part.type == "identifier" and _text(part) in constants and len(waiting) < 32:
            waiting.insert(0, constants[_text(part)])
        elif part.type == "string":
            text += _text(part)[1:-1] or "\\" * (len(_text(part)) != 2)  # Text too long to read ends the match.
        elif part.type == "string_fragment":
            text += _text(part) or "\\"
        elif part.type in {"template_string", "template_substitution"}:
            waiting[:0] = part.named_children
        elif part.type == "binary_expression" and _text(_field(part, "operator")) == "+":
            waiting[:0] = [_field(part, "left"), _field(part, "right")]
        elif part.type == "identifier" and facts.of(part)[0] == "text":
            waiting.insert(0, facts.of(part)[1])
        elif not _HOST.fullmatch(text):
            return False
        elif is_number(part, shared) or part.type == "identifier" and _text(part) in numbers:
            text += "0"
        elif "?" in text and (
            _built_in(part, {"encodeURIComponent"}, shared) or part.type == "identifier" and _text(part) in encoded
        ):
            text += "x"
        else:
            return False
    return False


def _listed(node, facts):
    """`["/a", "/b"]` or `new Set([...])` with text only, never changed in this file."""
    if node is not None and node.type == "identifier":
        kind, node = facts.of(node)
        if kind != "list":
            return False
    if node is not None and node.type == "new_expression" and _text(_field(node, "constructor")) == "Set":
        if facts.constant("Set")[0]:
            return False
        node = _args(node)[0] if len(_args(node)) == 1 else None
    return (
        node is not None
        and node.type == "array"
        and bool(node.named_children)
        and all(_string(v) for v in node.named_children if v.type != "comment")
    )


def exact_return(fn, body, name, facts, depth):
    """A helper must return the check itself, without changing the value or escaping it."""
    if fn.children[0].type == "async" or fn.type.startswith("generator") or facts.spent:
        return False
    if body.type == "statement_block":
        items = [c for c in body.named_children if c.type != "comment"]
        if not items or items[-1].type != "return_statement" or len(items[-1].named_children) != 1:
            return False
        body = items[-1].named_children[0]
        if len(items) == 2:
            # const host = new URL(value).hostname; return hosts.includes(host);
            decl = items[0]
            if decl.type != "lexical_declaration" or decl.children[0].type != "const" or len(decl.named_children) != 1:
                return False
            item = decl.named_children[0]
            source = _text(_field(item, "value"))
            if source not in {f"new URL({name}).hostname", f"new URL({name}).origin"}:
                return False
            if facts.constant("URL")[0] or "URL" in facts._local_names(fn):
                return False
            name = _text(_field(item, "name"))
        elif len(items) != 1:
            return False
    if not name.isidentifier():
        return False
    # Existing site-relative path policy requires both checks on the same value.
    if re.fullmatch(
        rf"""{re.escape(name)}\.startsWith\(['"]/['"]\)\s*&&\s*!{re.escape(name)}\.startsWith\(['"]//['"]\)""",
        _text(body),
    ):
        return True
    return _implies(body, True, name, facts, depth=depth + 1)


def _implies(cond, outcome, value, facts, depth=0, links=None):
    """Does this outcome of the condition mean that the value equals a fixed text?"""
    cond = unwrap(cond)
    if cond is None or depth > 12:
        return False

    def sub(node, result):
        return _implies(node, result, value, facts, depth + 1, links)

    if cond.type == "unary_expression" and cond.children[0].type == "!":
        return sub(_field(cond, "argument"), not outcome)
    if cond.type == "binary_expression":
        op, left, right = _text(_field(cond, "operator")), _field(cond, "left"), _field(cond, "right")
        if op in {"&&", "||"}:
            join = any if (op == "&&") == outcome else all
            return join([sub(left, outcome), sub(right, outcome)])
        pair = [unwrap(left), unwrap(right)]
        same = any(_text(a) == value and _string(b) for a, b in (pair, pair[::-1]))
        return same and op == ("===" if outcome else "!==")
    if cond.type == "call_expression" and outcome and len(_args(cond)) == 1:
        func = _field(cond, "function")
        owner = unwrap(_field(func, "object"))
        arg = _args(cond)[0]
        if _name(func) == "some" and arg.type == "arrow_function" and _listed(owner, facts):
            params = _field(arg, "parameters")
            param = _field(arg, "parameter") or (
                params.named_children[0] if params and len(params.named_children) == 1 else None
            )
            body = _field(arg, "body")
            return bool(
                param
                and arg.children[0].type != "async"
                and param.type == "identifier"
                and _text(param) != value
                and body.type == "binary_expression"
                and _text(_field(body, "operator")) == "==="
                and {_text(_field(body, side)) for side in ("left", "right")} == {value, _text(param)}
            )
        if _text(arg) != value:
            return False
        if _name(func) in {"includes", "has"} and _listed(owner, facts):
            return True
        full = _text(func)
        if links and full in links:
            if any(s.type in _FUNCTION and full.split(".")[0] in facts._local_names(s) for s in _outward(cond)):
                return False
            return 0 in links[full][1].get("exact", ())
        if func.type == "identifier":
            from .js_checks import Judge

            kind, fn = facts.of(func)
            return kind == "function" and Judge(facts).helper(fn, 0, depth + 1)
    return False


def _settled(call, value, facts, links):
    """Every way to this call passes a check against fixed text."""
    inner = call
    for scope in _outward(call):
        if scope.type in _FUNCTION or scope.type == "program":
            return False
        if scope.type == "if_statement":
            arm = _field(scope, "consequence")
            if inner == arm and _implies(_field(scope, "condition"), True, value, facts, links=links):
                return True
            if inner == _field(scope, "alternative") and _implies(
                _field(scope, "condition"), False, value, facts, links=links
            ):
                return True
        if scope.type == "statement_block":
            for stmt in scope.named_children:
                if stmt.start_byte >= inner.start_byte:
                    break
                if stmt.type == "if_statement" and _stops(_field(stmt, "consequence")):
                    if _implies(_field(stmt, "condition"), False, value, facts, links=links):
                        return True
        inner = scope
    return False


def proven_redirect(call, facts, links):
    target = _args(call)[-1]
    value = _text(target)
    if not value or "?." in value or target.type not in {"identifier", "member_expression"}:
        return False
    if not _settled(call, value, facts, links):
        return False
    scope = next((s for s in _outward(call) if s.type in _FUNCTION), facts.root)
    base = value.partition(".")[0]
    params = _field(scope, "parameters") or _field(scope, "parameter")
    declarations = int(bool(params and any(_text(t) == base for t in walk(params))))
    for n in facts.walk(scope):
        if n.type in {"variable_declarator", "catch_clause", "function_declaration"}:
            binding = _field(n, "name") or _field(n, "parameter")
            if binding and any(_text(x) == base for x in walk(binding)):
                declarations += 1
                if declarations > 1 or n.start_byte >= call.start_byte:
                    return False
        if n.type in {"assignment_expression", "augmented_assignment_expression", "update_expression"}:
            left = _text(_field(n, "left") or _field(n, "argument"))
            if not left or left == base or left.startswith((base + ".", base + "[")):
                return False
            if left.startswith(("{", "[")) and any(_text(t) == base for t in walk(_field(n, "left"))):
                return False
    return not facts.spent


def settled_redirects(root, src, path):
    """Lines whose only redirect goes to a value that was compared with fixed text."""
    from .js_transfers import handler_links

    line, facts = LineIndex(src), Facts(root)
    links = handler_links(root, path)[1]
    safe, open_ = set(), set()
    for call in walk(root):
        if call.type != "call_expression" or _name(_field(call, "function")) != "redirect" or not _args(call):
            continue
        good = proven_redirect(call, facts, links)
        (safe if good and not facts.spent else open_).add(line(call))
    return safe - open_

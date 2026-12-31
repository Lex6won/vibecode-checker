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
        node = _args(node)[0] if len(_args(node)) == 1 else None
    return (
        node is not None
        and node.type == "array"
        and bool(node.named_children)
        and all(_string(v) for v in node.named_children if v.type != "comment")
    )


def _implies(cond, outcome, value, facts, depth=0):
    """Does this outcome of the condition mean that the value equals a fixed text?"""
    cond = unwrap(cond)
    if cond is None or depth > 12:
        return False

    def sub(node, result):
        return _implies(node, result, value, facts, depth + 1)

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
        return _name(func) in {"includes", "has"} and _text(_args(cond)[0]) == value and _listed(owner, facts)
    return False


def _settled(call, value, facts):
    """Every way to this call passes a check against fixed text."""
    inner = call
    for scope in _outward(call):
        if scope.type in _FUNCTION or scope.type == "program":
            return False
        if scope.type == "if_statement":
            arm = _field(scope, "consequence")
            if inner == arm and _implies(_field(scope, "condition"), True, value, facts):
                return True
            if inner == _field(scope, "alternative") and _implies(_field(scope, "condition"), False, value, facts):
                return True
        if scope.type == "statement_block":
            for stmt in scope.named_children:
                if stmt.start_byte >= inner.start_byte:
                    break
                if stmt.type == "if_statement" and _stops(_field(stmt, "consequence")):
                    if _implies(_field(stmt, "condition"), False, value, facts):
                        return True
        inner = scope
    return False


def settled_redirects(root, src):
    """Lines whose only redirect goes to a value that was compared with fixed text."""
    line, facts = LineIndex(src), Facts(root)
    safe, open_ = set(), set()
    for call in walk(root):
        if call.type != "call_expression" or _name(_field(call, "function")) != "redirect" or not _args(call):
            continue
        target = _args(call)[-1]
        value = _text(target)
        good = target.type in {"identifier", "member_expression"} and "?." not in value and _settled(call, value, facts)
        if good:
            scope = next((s for s in _outward(call) if s.type in _FUNCTION), root)
            for n in facts.walk(scope):
                if n.type in {"assignment_expression", "augmented_assignment_expression"}:
                    left = _text(_field(n, "left"))
                    if not left or value == left or value.startswith(left + ".") or left.startswith(value):
                        good = False
        (safe if good and not facts.spent else open_).add(line(call))
    return safe - open_

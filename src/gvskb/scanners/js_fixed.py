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


def _binding(node):
    """A preceding const binding in the same lexical scope, never a neighbouring block."""
    name = _text(node)
    child = node
    for parent in _outward(node):
        if parent.type in _FUNCTION:
            break
        if parent.type == "statement_block":
            for stmt in parent.named_children:
                if stmt.start_byte > child.start_byte:
                    break
                if stmt.type != "lexical_declaration" or stmt.children[0].type != "const":
                    continue
                for decl in stmt.named_children:
                    if decl.end_byte < node.start_byte and _text(_field(decl, "name")) == name:
                        return decl
        child = parent
    return None


def _listed(node, facts, depth=0, collection="array"):
    """Only exact membership on an unmodified string collection."""
    node = unwrap(node)
    if not node or depth > 6 or facts.spent:
        return False
    if node.type == "identifier":
        decl = _binding(node)
        if decl:
            if facts._changes(_text(node), decl):
                return False
            init = _field(decl, "value")
        else:
            kind, init = facts.of(node)
            if kind != "list":
                return False
        return _listed(init, facts, depth + 1, collection)
    if node.type in {"new_expression", "call_expression"} and len(_args(node)) == 1:
        if node.type == "new_expression":
            if collection != "set" or _text(_field(node, "constructor")) != "Set":
                return False
            builtin = "Set"
        else:
            if collection != "array" or _text(_field(node, "function")) != "Object.freeze":
                return False
            builtin = "Object"
        if facts.constant(builtin)[0] or any(
            x.type in _FUNCTION and builtin in facts._local_names(x) for x in _outward(node)
        ):
            return False
        return _listed(_args(node)[0], facts, depth + 1)
    return (
        collection == "array"
        and node.type == "array"
        and bool(node.named_children)
        and all(_string(v) for v in node.named_children if v.type != "comment")
    )


def _type_rejection(stmt):
    if stmt.type != "if_statement" or _field(stmt, "alternative"):
        return False
    arm = _field(stmt, "consequence")
    if arm.type == "statement_block" and len(arm.named_children) == 1:
        arm = arm.named_children[0]
    test = unwrap(_field(stmt, "condition"))
    return (
        test.type == "binary_expression"
        and _text(_field(test, "operator")) == "!=="
        and _string(_field(test, "right")) == "string"
        and _field(test, "left").type == "unary_expression"
        and _field(test, "left").children[0].type == "typeof"
        and arm.type == "return_statement"
        and len(arm.named_children) == 1
        and arm.named_children[0].type == "false"
    )


def exact_return(fn, body, name, facts, depth, *, awaited=False):
    """A helper must return the check itself, without changing the value or escaping it."""
    if (fn.children[0].type == "async" and not awaited) or fn.type.startswith("generator") or facts.spent:
        return False
    if body.type == "statement_block":
        items = [c for c in body.named_children if c.type != "comment"]
        if not items or items[-1].type != "return_statement" or len(items[-1].named_children) != 1:
            return False
        body = items[-1].named_children[0]
        if len(items) == 2 and _type_rejection(items[0]):
            items = items[1:]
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
    if _site_relative(body, True, name):
        return True
    return _implies(body, True, name, facts, depth=depth + 1)


def _site_relative(test, outcome, value):
    """Existing site-relative policy. Both prefix decisions must apply to the same branch and value."""
    test = unwrap(test)
    if not test:
        return False
    if test.type == "unary_expression" and test.children[0].type == "!":
        return _site_relative(_field(test, "argument"), not outcome, value)
    if test.type != "binary_expression" or _text(_field(test, "operator")) != ("&&" if outcome else "||"):
        return False
    prefixes = set()
    for side in ("left", "right"):
        term = unwrap(_field(test, side))
        positive = outcome
        if term and term.type == "unary_expression" and term.children[0].type == "!":
            term = unwrap(_field(term, "argument"))
            positive = not positive
        if not term or term.type != "call_expression" or len(_args(term)) != 1:
            return False
        func = _field(term, "function")
        if _name(func) != "startsWith" or _text(_field(func, "object")) != value or "?." in _text(term):
            return False
        prefixes.add((_string(_args(term)[0]), positive))
    return prefixes == {("/", True), ("//", False)}


def _index_test(call, op, bound, value, facts):
    if call.type != "call_expression" or len(_args(call)) != 1:
        return False
    func = _field(call, "function")
    if _name(func) != "indexOf" or _text(_args(call)[0]) != value or "?." in _text(call):
        return False
    # The only failing index is -1. The selected relation must exclude it.
    number = _text(bound).replace(" ", "")
    return (
        (number == "-1" and op in {"!==", "!=", ">"}) or (number == "0" and op in {">=", ">", "===", "=="})
    ) and _listed(_field(func, "object"), facts)


def _implies(cond, outcome, value, facts, depth=0, links=None, awaited=False):
    """Does this outcome of the condition mean that the value equals a fixed text?"""
    cond = unwrap(cond)
    if cond is None or depth > 12 or facts.spent or "?." in _text(cond):
        return False

    def sub(node, result):
        return _implies(node, result, value, facts, depth + 1, links)

    if cond.type == "await_expression" and len(cond.named_children) == 1:
        return _implies(cond.named_children[0], outcome, value, facts, depth + 1, links, True)
    if cond.type == "identifier":
        decl = _binding(cond)
        return bool(decl and _implies(_field(decl, "value"), outcome, value, facts, depth + 1, links, awaited))
    if cond.type == "unary_expression" and cond.children[0].type == "!":
        return sub(_field(cond, "argument"), not outcome)
    if cond.type == "binary_expression":
        op, left, right = _text(_field(cond, "operator")), _field(cond, "left"), _field(cond, "right")
        if op in {"&&", "||"}:
            join = any if (op == "&&") == outcome else all
            return join([sub(left, outcome), sub(right, outcome)])
        pair = [unwrap(left), unwrap(right)]
        if op in {"===", "!=="} and pair[1].type in {"true", "false"}:
            expected = (op == "===") == (pair[1].type == "true")
            return sub(pair[0], outcome == expected)
        inverse = {"===": "!==", "!==": "===", "==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
        if op in inverse:
            relation = op if outcome else inverse[op]
            reverse = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
            if _index_test(pair[0], relation, pair[1], value, facts) or _index_test(
                pair[1], reverse.get(relation, relation), pair[0], value, facts
            ):
                return True
        same = any(_text(a) == value and _string(b) for a, b in (pair, pair[::-1]))
        return same and op == ("===" if outcome else "!==")
    # A direct false indexOf condition selects index zero. A strict comparison
    # to the boolean false is different: -1 !== false also holds.
    if cond.type == "call_expression" and not outcome and len(_args(cond)) == 1:
        parent = cond.parent
        while parent and parent.type == "parenthesized_expression":
            parent = parent.parent
        func = _field(cond, "function")
        if (
            parent
            and parent.type in {"if_statement", "ternary_expression", "unary_expression"}
            and _name(func) == "indexOf"
            and _text(_args(cond)[0]) == value
        ):
            return _listed(_field(func, "object"), facts)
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
        if _name(func) in {"includes", "has"} and _listed(
            owner, facts, collection="set" if _name(func) == "has" else "array"
        ):
            return True
        full = _text(func)
        if links and full in links:
            if any(s.type in _FUNCTION and full.split(".")[0] in facts._local_names(s) for s in _outward(cond)):
                return False
            summary = links[full][1]
            return 0 in summary.get("exact", ()) or (awaited and 0 in summary.get("awaited_exact", ()))
        if func.type == "identifier":
            from .js_checks import Judge

            kind, fn = facts.of(func)
            return kind == "function" and Judge(facts).helper(fn, 0, depth + 1, awaited=awaited)
    return False


def _case_selected(scope, value):
    # A default or dynamic case that falls through can also reach this arm.
    switch = scope.parent.parent
    if switch.type != "switch_statement" or _text(unwrap(_field(switch, "value"))) != value:
        return False
    for arm in scope.parent.named_children:
        if arm.type == "comment":
            continue
        if arm.type != "switch_case" or not _string(_field(arm, "value")):
            return False
        if arm == scope:
            return True
    return False


def _settled(call, value, facts, links):
    """Every way to this call passes a check against fixed text."""
    inner = call
    for scope in _outward(call):
        if scope.type in _FUNCTION or scope.type == "program":
            return False
        if scope.type == "switch_case" and _case_selected(scope, value):
            return True
        if scope.type in {"if_statement", "ternary_expression"}:
            arm = _field(scope, "consequence")
            if (
                scope.type == "ternary_expression"
                and inner in (arm, _field(scope, "alternative"))
                and _site_relative(_field(scope, "condition"), inner == arm, value)
            ):
                return True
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
                if stmt.type == "switch_statement" and _text(unwrap(_field(stmt, "value"))) == value:
                    arms = [a for a in _field(stmt, "body").named_children if a.type != "comment"]
                    if (
                        arms
                        and arms[-1].type == "switch_default"
                        and len(arms[-1].named_children) == 1
                        and arms[-1].named_children[0].type in {"throw_statement", "return_statement"}
                        and all(a.type == "switch_case" and _string(_field(a, "value")) for a in arms[:-1])
                    ):
                        return True
                if stmt.type == "if_statement" and _stops(_field(stmt, "consequence")):
                    if _implies(_field(stmt, "condition"), False, value, facts, links=links):
                        return True
        inner = scope
    return False


def conditional_target(target):
    target = unwrap(target)
    if target and target.type == "identifier":
        target = unwrap(_field(_binding(target), "value"))
    return target if target and target.type == "ternary_expression" else None


def proven_redirect(call, facts, links):
    target = unwrap(_args(call)[-1])
    condition = conditional_target(target)
    if condition:
        return _branches_fixed(condition, facts, links, 0)
    return _checked_target(target, facts, links)


def _branches_fixed(term, facts, links, depth):
    if not term or depth > 6:
        return False
    if term.type == "ternary_expression":
        return all(
            _branches_fixed(unwrap(_field(term, side)), facts, links, depth + 1)
            for side in ("consequence", "alternative")
        )
    return term.type == "string" or _checked_target(term, facts, links)


def _checked_target(target, facts, links):
    if not target:
        return False
    call = target
    value = _text(target)
    if not value or "?." in value or target.type not in {"identifier", "member_expression"}:
        return False
    scope = next((s for s in _outward(call) if s.type in _FUNCTION), facts.root)
    origin = unwrap(_field(_binding(target), "value")) if target.type == "identifier" else target
    path = _text(origin)
    aliases = {value}
    if origin and origin.type == "member_expression" and re.fullmatch(r"[$\w]+(?:\.[$\w]+)+", path):
        aliases.add(path)
        for n in facts.walk(scope):
            if n.type == "variable_declarator" and _text(unwrap(_field(n, "value"))) == path:
                name = _field(n, "name")
                if (
                    name
                    and name.type == "identifier"
                    and n.end_byte < call.start_byte
                    and n.parent.children[0].type == "const"
                ):
                    aliases.add(_text(name))
    else:
        path = value
    if len(aliases) > 12:
        return False
    if _settled(call, value, facts, links):
        aliases = {value}
    elif not any(_settled(call, candidate, facts, links) for candidate in sorted(aliases - {value}) if candidate):
        return False
    # An alias of a request container can replace the checked property. A
    # snapshot of the leaf itself is independent of later container writes.
    if any("." in item for item in aliases):
        for n in facts.walk(scope):
            if n.type != "variable_declarator" or n.start_byte >= call.start_byte:
                continue
            key, source = _field(n, "name"), unwrap(_field(n, "value"))
            if (
                not key
                or key.type != "identifier"
                or not source
                or source.type not in {"identifier", "member_expression"}
            ):
                continue
            for item in tuple(aliases):
                prefix = _text(source)
                if prefix and item.startswith(prefix + "."):
                    aliases.add(_text(key) + item[len(prefix) :])
                elif item.startswith(_text(key) + "."):
                    aliases.add(prefix + item[len(_text(key)) :])
            if len(aliases) > 16:
                return False
    roots = {item.partition(".")[0] for item in aliases}
    params = _field(scope, "parameters") or _field(scope, "parameter")
    declarations = {k: int(bool(params and any(_text(t) == k for t in walk(params)))) for k in roots}
    for n in facts.walk(scope):
        if n.type in {"variable_declarator", "catch_clause", "function_declaration"}:
            binding = _field(n, "name") or _field(n, "parameter")
            if binding:
                for key in roots.intersection(_text(x) for x in walk(binding)):
                    declarations[key] += 1
                    if declarations[key] > 1 or n.start_byte >= call.start_byte:
                        return False
        if n.type in {"assignment_expression", "augmented_assignment_expression", "update_expression"}:
            left = _text(_field(n, "left") or _field(n, "argument"))
            if not left or any(
                left == item
                or item.startswith(left + ".")
                or left.startswith(item + ".")
                or left.startswith(item.partition(".")[0] + "[")
                or ("[" in left and item.startswith(left.partition("[")[0] + "."))
                for item in aliases
            ):
                return False
            if left.startswith(("{", "[")) and any(_text(t) in roots for t in walk(_field(n, "left"))):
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

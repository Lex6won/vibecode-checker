"""Require structural evidence before dismissing a JS review signal."""

import re
from posixpath import dirname, join, normpath
from ._ts_parse import parse, walk, unwrap, LineIndex
from .js_source_review import _args, _field, _local, _name, _param, _string, _text, _FUNCTION

EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")


def _object(node):
    return _field(node, "object")


def _body(n):
    return _field(n, "body")


def _target(node):
    return _text(_field(node, "function"))


def _guard_stop(node):
    if not node:
        return False
    if node.type == "statement_block":
        node = next((x for x in node.named_children if x.type != "comment"), None)
    return node and node.type in {"return_statement", "throw_statement"}


def _owner(node):
    while node and node.type not in _FUNCTION and node.type != "program":
        node = node.parent
    return node


def _visible(declaration, use):
    if declaration.end_byte >= use.start_byte:
        return False
    parent = declaration.parent.parent
    while use:
        if use == parent:
            return True
        use = use.parent
    return False


def _literal_origins(n):
    return (
        n
        and n.type == "array"
        and bool(n.named_children)
        and all(re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]+)?", _string(x)) for x in n.named_children)
    )


def ui_proofs(root, src):
    line = LineIndex(src)
    saved = {}
    arrays = {}
    uses = {}
    writes = set()
    shadowed = set()
    for n in walk(root):
        if n.type in _FUNCTION:
            shadowed.update(_param(n, i) for i in range(4))
        if n.type == "identifier":
            uses.setdefault(_name(n), []).append(n)
        if n.type == "assignment_expression":
            writes.add(_text(_field(n, "left")))
        if n.type != "variable_declarator":
            continue
        key = _name(_field(n, "name"))
        if not key:
            continue
        if key in arrays or key in saved:
            shadowed.add(key)
        if n.parent.children[0].type != "const":
            continue
        v = unwrap(_field(n, "value"))
        if _name(v) == "innerHTML" and _object(v) and _object(v).type == "identifier":
            saved[key] = (n, _text(_object(v)))
        elif _literal_origins(v):
            arrays[key] = n
    sinks = {}
    allowed = set()
    for n in walk(root):
        if n.type == "assignment_expression":
            left = _field(n, "left")
            right = unwrap(_field(n, "right"))
            if _name(left) != "innerHTML":
                continue
            sinks[line(n)] = sinks.get(line(n), 0) + 1
            key = _name(right)
            if key not in saved or key in shadowed or not right or right.type != "identifier":
                continue
            declaration, obj = saved[key]
            if not _visible(declaration, n) or _text(_object(left)) != obj or obj in writes or key in writes:
                continue
            if src[left.end_byte : right.start_byte].strip() != b"=":
                continue
            fn = _owner(n)
            if fn != _owner(declaration) and any(_param(fn, i) == obj for i in range(5)):
                continue
            allowed.add(("KISA-JS-INPUT-04", line(n)))
        elif n.type == "catch_clause":
            err = _name(_field(n, "parameter"))
            body = _body(n)
            if not err or not body:
                continue
            for stmt in body.named_children:
                if stmt.type != "expression_statement" or not stmt.named_children:
                    continue
                op = stmt.named_children[0]
                if _target(op) in {
                    "console.error",
                    "console.warn",
                    "logger.error",
                    "logger.warn",
                    "next",
                    "reportError",
                } and any(x.type == "identifier" and _name(x) == err for x in _args(op)):
                    allowed.add(("KISA-JS-ERR-03", line(n)))
        elif n.type == "call_expression" and _name(_field(n, "function")) == "addEventListener":
            args = _args(n)
            if len(args) < 2 or _string(args[0]) != "message" or args[1].type not in _FUNCTION:
                continue
            event = _param(args[1], 0)
            body = _body(args[1])
            if not body or not event:
                continue
            guard = next((x for x in body.named_children if x.type != "comment"), None)
            if not guard or guard.type != "if_statement" or not _guard_stop(_field(guard, "consequence")):
                continue
            cond = unwrap(_field(guard, "condition"))
            if not cond or cond.type != "unary_expression" or cond.children[0].type != "!":
                continue
            op = unwrap(_field(cond, "argument"))
            fn = _field(op, "function")
            values = _args(op)
            if _name(fn) != "includes" or len(values) != 1 or _text(values[0]) != event + ".origin":
                continue
            obj = _object(fn)
            key = _name(obj)
            if _literal_origins(obj) or (
                key in arrays
                and key not in shadowed
                and _visible(arrays[key], op)
                and all(
                    x.parent == arrays[key]
                    and _field(x.parent, "name") == x
                    or (
                        x.parent.type == "member_expression"
                        and _name(x.parent) == "includes"
                        and _object(x.parent) == x
                        and x.parent.parent.type == "call_expression"
                        and _field(x.parent.parent, "function") == x.parent
                    )
                    for x in uses[key]
                )
            ):
                allowed.add(("GOV-JS-MESSAGE-ORIGIN", line(n)))
    return {k for k in allowed if k[0] != "KISA-JS-INPUT-04" or sinks[k[1]] == 1}


def _literal_responses(root, path, line):
    from .js_checks import Facts, _outward
    from .js_transfers import _awaited, handler_links

    links = handler_links(root, path)[1]
    if not links:
        return set()
    facts = Facts(root)
    fixed, other = set(), set()
    for n in walk(root):
        if n.type != "call_expression" or _name(_field(n, "function")) not in {"send", "end", "write"}:
            continue
        expr = _awaited(_args(n)[0]) if len(_args(n)) == 1 else None
        name = _target(expr) if expr and expr.type == "call_expression" else ""
        summary = links.get(name, ("", {}))[1]
        if (
            0 in summary.get("fixed_html", {})
            and len(_args(expr)) == 1
            and not any(s.type in _FUNCTION and name.partition(".")[0] in facts._local_names(s) for s in _outward(n))
        ):
            fixed.add(line(n))
        else:
            other.add(line(n))
    return fixed - other


def filter_ui(rows, code, path):
    if not path.lower().endswith(EXT) or not any(
        f.rule_id
        in {
            "KISA-JS-INPUT-04",
            "KISA-JS-INPUT-07",
            "KISA-JS-INPUT-13",
            "GOV-JS-MESSAGE-ORIGIN",
            "KISA-JS-ERR-03",
            "KISA-JS-INPUT-05",
            "KISA-JS-CODE-03",
        }
        for f in rows
    ):
        return rows
    parsed = parse(code, path)
    if not parsed or parsed[0].has_error:
        return rows
    from ..policy import attenuate
    from ..schema import Severity

    root, src = parsed
    line = LineIndex(src)
    safe = ui_proofs(*parsed)
    if any(f.rule_id == "KISA-JS-INPUT-13" for f in rows):
        fixed = _literal_responses(root, path, line)
        rows = [
            r
            for r in rows
            if not (r.rule_id == "KISA-JS-INPUT-13" and r.confidence == "pattern-only" and r.location.line in fixed)
        ]
    if any(f.rule_id == "KISA-JS-INPUT-07" for f in rows):
        from .js_fixed import settled_redirects

        safe |= {("KISA-JS-INPUT-07", n) for n in settled_redirects(root, src, path)}
    imports = set()
    calls = set()
    for node in walk(root):
        if node.type != "call_expression":
            continue
        if (
            _target(node) == "require"
            and _args(node)
            and _string(_args(node)[0]) in {"node-serialize", "child_process", "funcster"}
        ):
            parent = node.parent
            if parent.type == "member_expression":
                parent = parent.parent
            if parent.type == "variable_declarator":
                imports.add(line(node))
                continue
        calls.add(line(node))
    rows = [
        attenuate(
            f,
            step="import_only",
            severity=Severity.low,
            reason="모듈을 가져오는 위치입니다. 실제 호출 위치와 인자 출처를 확인하세요.",
        )
        if f.rule_id in {"KISA-JS-CODE-03", "KISA-JS-INPUT-05"}
        and f.location.line in imports - calls
        and f.confidence == "pattern-only"
        else f
        for f in rows
    ]
    return [f for f in rows if (f.rule_id, f.location.line) not in safe or f.confidence == "confirmed"]


def password_checks(text, rel):
    """Limit the exception to the queried record actually verified before use."""
    if not re.search(r"bcrypt|argon2", text):
        return set()
    parsed = parse(text, rel)
    if not parsed or parsed[0].has_error:
        return set()
    from .request_context import _bind, _input

    root, src = parsed
    line = LineIndex(src)
    result = set()
    for call in walk(root):
        if call.type != "call_expression" or _name(_field(call, "function")) not in {"post", "put", "patch"}:
            continue
        args = _args(call)
        if len(args) < 2 or args[-1].type not in _FUNCTION:
            continue
        req = _param(args[-1], 0)
        body = _body(args[-1])
        if not req or not body:
            continue
        env = {}
        account = ""
        count = 0
        comparisons = set()
        accepted = False
        for n in _local(body):
            if n.type == "variable_declarator":
                v = unwrap(_field(n, "value"))
                _bind(n, env, req)
                if v and v.type == "await_expression":
                    v = unwrap(v.named_children[-1])
                if _name(_field(v, "function")) in {"findOne", "findUnique", "findById", "findByPk"} and _input(
                    v, env, req
                ):
                    account = _name(_field(n, "name"))
                if (
                    n.parent.children[0].type == "const"
                    and v
                    and _target(v) in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"}
                ):
                    a = _args(v)
                    if len(a) == 2:
                        plain, hashed = a[::-1] if _target(v) == "argon2.verify" else a
                        if (
                            account
                            and _input(plain, env, req)
                            and _text(_object(hashed)) == account
                            and re.search("password|hash|digest|passwd", _name(hashed), re.I)
                        ):
                            comparisons.add(_name(_field(n, "name")))
            if n.type == "call_expression" and _name(_field(n, "function")) in {
                "findOne",
                "findUnique",
                "findById",
                "findByPk",
            }:
                count += 1
            if n.type == "assignment_expression" and _name(_field(n, "left")) == account:
                account = ""
            if n.type == "if_statement" and account and _guard_stop(_field(n, "consequence")):
                test = _field(n, "condition")
                condition = unwrap(test)
                denial = _field(n, "consequence")
                if not re.search(
                    r"(?:status|sendStatus)\s*\(\s*40[13]\s*\)|\bthrow\b",
                    src[denial.start_byte : denial.end_byte].decode("utf8", "ignore"),
                ):
                    continue
                # A disjunction rejects on any failed check. A conjunction does not.
                if any(k.type == "binary_expression" and _text(_field(k, "operator")) != "||" for k in _local(test)):
                    continue
                for op in _local(condition):
                    if (
                        op.type == "unary_expression"
                        and op.children[0].type == "!"
                        and _name(unwrap(_field(op, "argument"))) in comparisons
                    ):
                        accepted = True
                    name = _target(op)
                    if name not in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"}:
                        continue
                    a = _args(op)
                    if len(a) != 2:
                        continue
                    plain, hashed = a[::-1] if name == "argon2.verify" else a
                    if (
                        not _input(plain, env, req)
                        or _text(_object(hashed)) != account
                        or not re.search("password|hash|digest|passwd", _name(hashed), re.I)
                    ):
                        continue
                    section = src[op.end_byte : _field(n, "consequence").end_byte].decode("utf8", "ignore")
                    prefix = src[test.start_byte : op.start_byte].decode("utf8", "ignore")
                    if re.search(r"!\s*\(*\s*(?:await\s*)?$", prefix) and re.search(
                        r"(?:status|sendStatus)\s*\(\s*40[13]\s*\)|\bthrow\b", section
                    ):
                        accepted = True
        if accepted and count == 1:
            result.add(line(call))
    return result


def _exports(root):
    from .request_context import declarations, middleware

    _, _, factories, controls = declarations(root)
    result = {}
    for stmt in root.named_children:
        if stmt.type == "export_statement":
            value = _field(stmt, "value")
            if value:
                result["default"] = middleware(value, factories, controls)
            decl = _field(stmt, "declaration")
            if decl:
                for item in decl.named_children:
                    key = _name(_field(item, "name"))
                    if key in controls:
                        result[key] = controls[key]
            for el in walk(stmt):
                if el.type == "export_specifier":
                    key = _name(_field(el, "name"))
                    result[_name(_field(el, "alias")) or key] = controls.get(key)
        if stmt.type != "expression_statement" or not stmt.named_children:
            continue
        assign = stmt.named_children[0]
        name = _text(_field(assign, "left"))
        v = _field(assign, "right")
        if not v:
            continue
        if name == "module.exports":
            result = {"default": middleware(v, factories, controls)}
            if v.type == "object":
                for prop in v.named_children:
                    if prop.type == "spread_element":
                        result.clear()
                        continue
                    key = _text(_field(prop, "key") or prop)
                    val = _field(prop, "value")
                    result[key] = middleware(val, factories, controls) if val else controls.get(key)
        elif name.startswith(("module.exports.", "exports.")):
            result[name.split(".")[-1]] = middleware(v, factories, controls)
    return {k: v for k, v in result.items() if v}


def _rebound(root):
    """Names that a file assigns again after their declaration."""
    names = set()
    for n in walk(root):
        if n.type in {"assignment_expression", "augmented_assignment_expression"}:
            names.add(_text(_field(n, "left")))
    return names


def bindings(root):
    from .request_context import _module

    rebound = None
    for s in root.named_children:
        pairs = []
        if s.type == "import_statement":
            source = _string(_field(s, "source"))
            for x in walk(s):
                if x.type == "identifier" and x.parent.type == "import_clause":
                    pairs.append((source, _name(x), "default"))
                if x.type == "namespace_import" and x.named_children:
                    pairs.append((source, _name(x.named_children[0]), "default"))
                if x.type == "import_specifier":
                    name = _name(_field(x, "name"))
                    pairs.append((source, _name(_field(x, "alias")) or name, name))
        if s.type in {"lexical_declaration", "variable_declaration"}:
            for item in s.named_children:
                v = _field(item, "value")
                source = _module(v)
                left = _field(item, "name")
                if not source or not left:
                    continue
                if s.children[0].type != "const":
                    # `var fs = require("fs")` is an import unless the name changes later.
                    rebound = _rebound(root) if rebound is None else rebound
                    if left.type != "identifier" or _name(left) in rebound:
                        continue
                if left.type == "object_pattern":
                    for x in left.named_children:
                        pairs.append((source, _text(_field(x, "value") or x), _text(_field(x, "key") or x)))
                else:
                    pairs.append((source, _name(left), _name(v) if v.type == "member_expression" else "default"))
        yield from pairs


def linked(root, path):
    from .html_sink_context import current_project

    project = current_project()
    if project:
        # `require("./core").make()` uses a module without giving it a name.
        inline = {
            _text(n)
            for n in walk(root)
            if n.type == "call_expression"
            and n.parent.type == "member_expression"
            and _text(_field(n, "function")) == "require"
        }
        unnamed = [
            (m[2], text, "default") for text in sorted(inline) if (m := re.fullmatch(r"require\((['\"])(.+)\1\)", text))
        ]
        for spec, local, symbol in [*bindings(root), *unnamed]:
            if not spec.startswith(("./", "../")):
                continue
            base = normpath(join(dirname(path.replace("\\", "/")), spec))
            options = [base] if base.endswith(EXT) else [base + x for x in EXT] + [base + "/index" + x for x in EXT]
            found = [p for p in options if p in project.module_summaries]
            if len(found) == 1:
                yield local, symbol, found[0], project.module_summaries[found[0]]
            else:
                yield local, symbol, spec, None


def imported(root, path):
    return {local: mod.proofs[key] for local, key, _, mod in linked(root, path) if mod and key in mod.proofs}

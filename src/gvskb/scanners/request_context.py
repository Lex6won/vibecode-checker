"""Small, bounded AST summaries for JS/TS review, never execute a project."""

import re

from ._ts_parse import unwrap, walk
from .js_source_review import _args, _field, _local, _name, _param, _string, _text, _FUNCTION


def chain(n, bindings, depth=0):
    n = unwrap(n)
    if not n or depth > 10:
        return ""
    if n.type == "identifier":
        return bindings.get(_name(n), _name(n))
    if n.type in {"member_expression", "subscript_expression"}:
        base = chain(_field(n, "object"), bindings, depth + 1)
        key = _name(_field(n, "property")) or _string(_field(n, "index"))
        return base + "." + key if base and key else ""
    if n.type == "await_expression" and n.named_children:
        return chain(n.named_children[-1], bindings, depth + 1)
    return ""


def _module(node):
    if not node:
        return ""
    if node.type == "member_expression":
        node = _field(node, "object")
    if _text(_field(node, "function")) == "require" and _args(node):
        return _string(_args(node)[0])
    return ""


def declarations(root):
    factories, controls, funcs, globals_ = {}, {}, {}, set()
    packages = {"express-rate-limit": "rate", "csurf": "csrf"}
    for s in root.named_children:
        if s.type == "export_statement":
            s = _field(s, "declaration")
            if not s:
                continue
        if s.type == "import_statement":
            mode = packages.get(_string(_field(s, "source")))
            if mode:
                for node in walk(s):
                    if node.type == "identifier" and node.parent.type == "import_clause":
                        factories[_name(node)] = mode
                    elif node.type == "import_specifier" and _name(_field(node, "name")) in {
                        "rateLimit",
                        "default",
                        "csrf",
                    }:
                        factories[_name(_field(node, "alias") or _field(node, "name"))] = mode
        if s.type in _FUNCTION:
            funcs[_name(_field(s, "name"))] = s
        if s.type not in {"lexical_declaration", "variable_declaration"}:
            continue
        for n in s.named_children:
            left, value = _field(n, "name"), unwrap(_field(n, "value"))
            name = _name(left)
            if not left or not name and left.type != "object_pattern":
                continue
            if name:
                globals_.add(name)
            if not value:
                continue
            mode = packages.get(_module(value)) if s.children[0].type == "const" else None
            if value.type == "member_expression" and _name(value) not in {"default", "rateLimit"}:
                mode = None
            if mode:
                if name:
                    factories[name] = mode
                else:
                    for child in left.named_children:
                        if _text(_field(child, "key") or child) in {"rateLimit", "csrf"}:
                            factories[_text(_field(child, "value") or child)] = mode
            if value.type in _FUNCTION and name:
                funcs[name] = value
            key = _name(_field(value, "function"))
            if name and s.children[0].type == "const":
                if key in factories and _field(value, "function").type == "identifier":
                    controls[name] = factories[key]
                elif value.type == "identifier" and _name(value) in controls:
                    controls[name] = controls[_name(value)]
    return globals_, funcs, factories, controls


def middleware(node, factories, controls):
    if node.type == "identifier":
        return controls.get(_name(node))
    fn = _field(node, "function")
    return factories.get(_name(fn)) if fn and fn.type == "identifier" else None


def _input(node, env, req):
    for t in _local(node):
        if t.type in {"identifier", "member_expression", "subscript_expression"}:
            val = chain(t, env)
            if val == "@input" or (
                val.startswith(req + ".")
                and val.split(".")[1] in {"body", "params", "query", "url", "headers", "cookies"}
            ):
                return True
    return False


def _bind(node, env, req):
    left, value = _field(node, "name"), unwrap(_field(node, "value"))
    if not value or not left:
        return
    origin = chain(value, env)
    if left.type == "object_pattern" and origin:
        for child in left.named_children:
            name = _text(_field(child, "value") or child)
            prop = _text(_field(child, "key") or child)
            if name and prop:
                env[name] = origin + "." + prop
    elif left.type == "identifier":
        key = _name(left)
        if origin:
            env[key] = origin
        elif _input(value, env, req):
            env[key] = "@input"
        else:
            env.pop(key, None)


def analyze_handler(fn, shared, controls=(), *, route=False, native=False):
    req = _param(fn, 0)
    if not req:
        return
    body = _field(fn, "body")
    env, local, session, write = {}, set(), False, None
    for n in _local(body):
        if n.type == "variable_declarator":
            local.add(_name(_field(n, "name")))
            _bind(n, env, req)
        if n.type == "assignment_expression":
            left, right = _field(n, "left"), _field(n, "right")
            target = chain(left, env).split(".")[0]
            if target in shared - local and _input(right, env, req):
                yield n, "ENCAP-01"
            if left and left.type == "identifier":
                env.pop(_name(left), None)
        if n.type in {"member_expression", "subscript_expression", "identifier"}:
            value = chain(n, env)
            if value.startswith((req + ".session.", req + ".session[")):
                session = True
            if re.fullmatch(
                re.escape(req) + r"\.cookies\.(?:is_?admin|admin|role|permissions?|privilege)", value, re.I
            ):
                p = n.parent
                for _ in range(7):
                    if not p or p.type in _FUNCTION or p.type == "statement_block":
                        break
                    if p.type in ("if_statement", "ternary_expression"):
                        cond = _field(p, "condition")
                        if cond and cond.start_byte <= n.start_byte < cond.end_byte:
                            yield n, "INPUT-15"
                        break
                    p = p.parent
        if n.type != "call_expression":
            continue
        func = _field(n, "function")
        method, full = _name(func), _text(func)
        args = _args(n)
        if not args:
            continue
        first = args[0]
        if method in {"update", "updateOne", "deleteOne", "destroy", "save", "insert", "create"}:
            write = n
        if full in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"} and route and "rate" not in controls:
            if any(_input(v, env, req) for v in args):
                yield n, "SEC-16"
        if full in {"util.format", "util.formatWithOptions"} and len(args) >= 2:
            if _input(args[int(method == "formatWithOptions")], env, req):
                yield n, "INPUT-17"
        if method in {"find", "findOne", "updateOne", "deleteOne", "deleteMany", "updateMany"}:
            direct = chain(first, env) in {req + ".body", req + ".query"}
            spread = first.type == "object" and any(
                (p.type == "spread_element" or _text(_field(p, "key")).strip("'\"") == "$where") and _input(p, env, req)
                for p in first.named_children
            )
            if direct or spread:
                yield n, "QUERY"
        if native or route:
            for i, targets, key in (
                (
                    0,
                    {"fetch", "axios", "http.get", "https.get", "https.request", "http.request", "axios.get"},
                    "OUTBOUND",
                ),
                (0, {"exec", "execSync", "child_process.exec", "child_process.execSync"}, "COMMAND"),
                (0, {"fs.readFile", "fs.readFileSync", "fs.createReadStream", "res.sendFile", "res.download"}, "PATH"),
            ):
                if key == "PATH" and chain(first, env) == "@input" and not native:
                    # Transformed filesystem paths require the framework engine's path guard analysis.
                    continue
                if full in targets and _input(args[i], env, req):
                    yield n, key
    if session and write and "csrf" not in controls:
        yield write, "INPUT-11"


def extra_nodes(root, src, path):
    from .js_module_trace import registered_offsets

    registered = set(registered_offsets(path))
    shared, funcs, factories, controls = declarations(root)
    analyzed = set()
    active = {}
    alias = {}
    handled = set()
    scopes = {}

    def scope(node):
        parent = node.parent
        while parent and parent.type not in _FUNCTION and parent.type != "program":
            parent = parent.parent
        return scopes.setdefault(parent, {})

    for n in walk(root):
        if n.type in _FUNCTION and n.start_byte in registered:
            handled.add(n.start_byte)
            yield from analyze_handler(n, shared, route=True)
        if n.type == "if_statement":
            env = scope(n)
            for expr in _local(_field(n, "condition")):
                if expr.type in {"identifier", "subscript_expression"} and re.fullmatch(
                    r"\w+\.cookies\.(?:is_?admin|admin|role|permissions?|privilege)", chain(expr, env), re.I
                ):
                    yield expr, "INPUT-15"
                if (
                    expr.type == "call_expression"
                    and chain(_field(expr, "function"), env) == "fs.existsSync"
                    and _args(expr)
                ):
                    path_arg = _text(_args(expr)[0])
                    for op in _local(_field(n, "consequence")):
                        if (
                            op.type == "call_expression"
                            and chain(_field(op, "function"), env)
                            in {"fs.openSync", "fs.readFileSync", "fs.writeFileSync", "fs.unlinkSync"}
                            and _args(op)
                            and path_arg
                            and _text(_args(op)[0]) == path_arg
                        ):
                            yield op, "TIME-01"
        if n.type == "variable_declarator":
            key, v = _name(_field(n, "name")), unwrap(_field(n, "value"))
            if v and key and n.parent.children[0].type == "const":
                alias[(n.parent.parent, key)] = v
                env = scope(n)
                env[key] = "fs" if _module(v) in {"fs", "node:fs"} else chain(v, env)
        if n.type == "template_substitution":
            template = n.parent
            parent = template.parent
            for _ in range(15):
                if not parent or parent.type in {"statement_block", "program"}:
                    break
                if parent.type == "assignment_expression" and _name(_field(parent, "left")) in {
                    "innerHTML",
                    "outerHTML",
                }:
                    fragment = src[max(template.start_byte, n.start_byte - 512) : n.start_byte].decode(
                        "utf8", "replace"
                    )
                    if re.search(r"(?i)<[^<>]*\s(?:on\w+|href|src|action|formaction|srcdoc)\s*=\s*[^<>]*$", fragment):
                        if n.named_children and n.named_children[0].type not in {"number", "string"}:
                            yield n, "CONTEXT"
                    break
                parent = parent.parent
        if n.type != "call_expression":
            continue
        fn = _field(n, "function")
        method = _name(fn)
        args = _args(n)
        if not args:
            continue
        router = _text(_field(fn, "object"))
        if (
            method == "use"
            and len(args) == 1
            and n.parent.type == "expression_statement"
            and n.parent.parent.type == "program"
        ):
            mode = middleware(args[0], factories, controls)
            if mode:
                active.setdefault(router, set()).add(mode)
        if method in {"get", "post", "put", "patch", "delete", "createServer"}:
            target = args[-1]
            if target.type == "identifier":
                target = funcs.get(_name(target))
            if target and target.type in _FUNCTION and (method == "createServer" or len(args) > 1):
                guards = active.get(router, set()) | {middleware(x, factories, controls) for x in args[1:-1]}
                if n.parent.type != "expression_statement" or n.parent.parent.type != "program":
                    guards = set()
                marker = (target.start_byte, method == "createServer", frozenset(guards))
                if marker in analyzed:
                    continue
                analyzed.add(marker)
                handled.add(target.start_byte)
                yield from analyze_handler(
                    target, shared, guards, route=method != "createServer", native=method == "createServer"
                )
        if method in {"format", "formatWithOptions"} and router == "util" and len(args) > 1:
            if re.fullmatch(r"\w+\.(query|body|params)\..+", chain(args[int(method == "formatWithOptions")], scope(n))):
                yield n, "INPUT-17"
        if method not in {"setItem", "update"}:
            continue
        container = n.parent
        while container and container.type not in {"statement_block", "program"}:
            container = container.parent
        if (
            method == "setItem"
            and router in {"localStorage", "sessionStorage", "window.localStorage", "window.sessionStorage"}
            and len(args) == 2
        ):
            key = _string(alias.get((container, _name(args[0])))) if args[0].type == "identifier" else _string(args[0])
            if re.search(r"password|passwd|passphrase|^pw$", key, re.I) and args[1].type in {
                "identifier",
                "member_expression",
            }:
                if not re.search(r"encrypted|masked|hash|cipher", _name(args[1]), re.I):
                    yield n, "SEC-05"
        if method == "update" and _text(_field(_field(fn, "object"), "function")) == "crypto.createHash":
            arg = args[0]
            for _ in range(5):
                if re.fullmatch(r"(?:user|raw|new)?_?(password|passwd|pw|passphrase)", _name(arg), re.I):
                    yield n, "SEC-14"
                    break
                if arg.type != "identifier" or (container, _name(arg)) not in alias:
                    break
                arg = alias[container, _name(arg)]
    if b"exports" in src or b"export " in src:
        for n in walk(root):
            if (
                n.type in _FUNCTION
                and n.start_byte not in handled
                and _param(n, 0) in {"req", "request", "ctx"}
                and _param(n, 1)
            ):
                if n.parent.type in {
                    "assignment_expression",
                    "export_statement",
                    "return_statement",
                    "variable_declarator",
                }:
                    yield from analyze_handler(n, shared, route=True)


def narrow_ui_reviews(rows, code, filename):
    """Whole-statement evidence only. No exemption by name or directory."""
    if not filename.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".cjs", ".mjs")):
        return rows
    if not any(r.rule_id in {"KISA-JS-INPUT-04", "KISA-JS-ERR-03"} for r in rows):
        return rows
    restore = re.compile(
        r"\bconst\s+(\w+)\s*=\s*(\w+)\.innerHTML\s*;\s*\2\.textContent\s*=\s*"
        r"""(?:'[^'\n]*'|"[^"\n]*")\s*;\s*setTimeout\s*\(\s*\(\s*\)\s*=>\s*\{\s*"""
        r"(?P<assign>\2\.innerHTML\s*=\s*\1\s*;)\s*}\s*,\s*\d+\s*\)"
    )
    lines = code.splitlines()
    safe = set()
    for m in restore.finditer(code):
        line = code.count("\n", 0, m.start("assign")) + 1
        if line <= len(lines) and lines[line - 1].count("innerHTML") == 1:
            safe.add(line)
    log = re.compile(
        r"""^\s*}\s*catch\s*\(\s*(\w+)\s*\)\s*\{\s*console\.(?:warn|error)\(\s*['"][\w .\[\]-]+['"]\s*,\s*\1\s*\)\s*;\s*}\s*$"""
    )

    def keep(row):
        line = row.location.line or 0
        if row.rule_id == "KISA-JS-INPUT-04" and line in safe:
            return False
        if row.rule_id == "KISA-JS-ERR-03" and 0 < line < len(lines):
            tail = lines[line - 1].split("}", 1)
            if len(tail) == 2 and log.fullmatch("}" + tail[1]) and lines[line].strip() == "}":
                return False
        return True

    return [r for r in rows if keep(r)]

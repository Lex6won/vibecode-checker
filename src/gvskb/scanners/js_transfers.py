"""JS module summaries for request arguments. No execution or persistent parse trees."""

from .js_source_review import _field, _name, _text, _args, _param, _local, _FUNCTION
from .js_proofs import bindings, linked
from .flow_skips import record

_LIBRARIES = {
    "mathjs",
    "needle",
    "http",
    "https",
    "axios",
    "got",
    "child_process",
    "fs",
    "bcrypt",
    "argon2",
    "node-serialize",
    "cors",
    "serve-index",
    "errorhandler",
}
_ACTIONS = {
    "COMMAND": {"exec", "execSync", "child_process.exec", "child_process.execSync"},
    "OUTBOUND": {
        "fetch",
        "axios",
        "http.get",
        "https.get",
        "https.request",
        "http.request",
        "axios.get",
        "needle.get",
        "needle.request",
        "axios.request",
        "axios.post",
        "got",
        "got.get",
    },
    "PATH": {"fs.readFile", "fs.readFileSync", "fs.createReadStream", "res.sendFile", "res.download"},
    "MATH-CODE": {"math.eval", "math.evaluate", "mathjs.eval", "mathjs.evaluate", "mathjs.compile", "math.compile"},
    "DESERIALIZE-CODE-03": {"node-serialize.unserialize", "node-serialize.deserialize"},
}
ACTIONS = {name: key for key, names in _ACTIONS.items() for name in names}


def libraries(root):
    return {
        local: spec.removeprefix("node:") + ("" if key == "default" else "." + key)
        for spec, local, key in bindings(root)
        if spec.removeprefix("node:") in _LIBRARIES and local
    }


def summarize_fn(fn, line, libs):
    from .request_context import chain, _input, _bind

    body = _field(fn, "body")
    if not body or body.end_byte - body.start_byte > 32768:
        return {}
    result = {}
    for i in range(8):
        p = _param(fn, i)
        if not p:
            break
        env = {**libs, p: "@input"}
        for n in _local(body):
            if n.type == "variable_declarator":
                _bind(n, env, "@request")
            if n.type == "object" and any(
                _text(_field(c, "key")).strip("'\"") == "$where" and _input(c, env, "@request")
                for c in n.named_children
            ):
                result[i] = ("QUERY", line(n))
                break
            if n.type != "call_expression" or not _args(n):
                continue
            full = chain(_field(n, "function"), env)
            first = _args(n)[0]
            if not _input(first, env, "@request"):
                continue
            risk = ACTIONS.get(full)
            if full.endswith((".query", ".execute", ".raw")) and (
                first.type in {"binary_expression", "template_string"} or chain(first, env) == "@input"
            ):
                risk = "QUERY"
            if risk:
                result[i] = (risk, line(n))
                break
        # Recognize only closed, side-effect free bodies.
        expr = body
        stmts = [n for n in body.named_children if n.type != "comment"]
        if (
            body.type == "statement_block"
            and len(stmts) == 1
            and stmts[0].type == "return_statement"
            and stmts[0].named_children
        ):
            expr = stmts[0].named_children[0]
        if expr.type in {"number", "true", "false", "null", "string"}:
            result[i] = ("", line(expr))
        if (
            expr.type == "call_expression"
            and _text(_field(expr, "function")) in {"Number", "Boolean"}
            and len(_args(expr)) == 1
            and _text(_args(expr)[0]) == p
        ):
            result[i] = ("", line(expr))
        if (
            expr.type == "call_expression"
            and _name(_field(expr, "function")) in {"query", "execute"}
            and len(_args(expr)) == 2
        ):
            sql, values = _args(expr)
            if (
                sql.type == "string"
                and values.type == "array"
                and all(v.type == "identifier" for v in values.named_children)
                and any(_text(v) == p for v in values.named_children)
            ):
                result[i] = ("", line(expr))
    return result


def summaries(root, line):
    from .request_context import declarations

    funcs = declarations(root)[1]
    libs = libraries(root)
    out = {}

    def save(key, v):
        if v and v.type == "identifier":
            v = funcs.get(_name(v))
        if key and v and v.type in _FUNCTION and len(out) < 128:
            out[key] = summarize_fn(v, line, libs)

    for stmt in root.named_children:
        if stmt.type == "export_statement":
            decl = _field(stmt, "declaration") or _field(stmt, "value")
            if not decl:
                continue
            if any(c.type == "default" for c in stmt.children):
                save("default", decl)
            elif decl.type in _FUNCTION:
                save(_name(_field(decl, "name")), decl)
            else:
                for item in decl.named_children:
                    save(_name(_field(item, "name")), _field(item, "value"))
        elif stmt.type == "expression_statement" and stmt.named_children:
            expr = stmt.named_children[0]
            left, v = _text(_field(expr, "left")), _field(expr, "right")
            if left.startswith(("exports.", "module.exports.")):
                save(left.split(".")[-1], v)
            elif left == "module.exports" and v:
                save("default", v)
                if v.type == "object":
                    for c in v.named_children:
                        k = _text(_field(c, "key") or c)
                        save(k, _field(c, "value") or funcs.get(k))
    return out


def handler_links(root, path):
    table = {}
    for local, key, spec, mod in linked(root, path):
        table[local] = (spec, mod.transfers.get(key, {}) if mod else {})
        if key == "default" and mod:
            for member, summary in mod.transfers.items():
                table[local + "." + member] = (spec, summary)
    session = any(spec in {"express-session", "cookie-session"} for spec, _, _ in bindings(root))
    return libraries(root), table, path, session


def transfer(n, full, args, env, req, links, path):
    from .request_context import _input

    if full not in links:
        return
    spec, summary = links[full]
    for i, arg in enumerate(args):
        if not _input(arg, env, req):
            continue
        if i not in summary:
            record("js-module-boundary", "unsupported", f"{path} {n.start_point[0] + 1}행 → {spec} · {full}")
        else:
            key, line = summary[i]
            if key:
                yield n, (key, f"{spec} {line}행 · {full}")

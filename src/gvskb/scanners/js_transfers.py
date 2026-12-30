"""JS module summaries for request arguments. No execution or persistent parse trees."""

from .js_source_review import _field, _name, _text, _args, _param, _local, _FUNCTION
from .js_proofs import bindings, linked
from .flow_skips import record

_LIBRARIES = {
    "mathjs",
    "jsonwebtoken",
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


def summarize_fn(fn, line, libs, scope):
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
        if i not in result:
            outcome = _closed(body, p, scope)
            if outcome:
                result[i] = ("@return" if outcome == "input" else "", line(body))
    return result


def _scope(root, funcs):
    def simple(v):
        return v and v.type in {"string", "number", "true", "false", "null"}

    def table(v):
        return (
            v
            and v.type == "object"
            and all(
                p.type == "pair"
                and _field(p, "key").type in {"property_identifier", "string", "number"}
                and simple(_field(p, "value"))
                for p in v.named_children
            )
        )

    facts = {}
    clients = {local for spec, local, key in bindings(root) if spec == "@prisma/client" and key == "PrismaClient"}
    blocked = set(funcs) | {local for _, local, _ in bindings(root)}
    for n in _local(root):
        if n.type != "variable_declarator":
            continue
        name, val = _name(_field(n, "name")), _field(n, "value")
        blocked.add(name)
        if not val or n.parent.children[0].type != "const":
            continue
        if val.type == "new_expression" and _name(_field(val, "constructor")) in clients:
            facts[name] = "prisma"
        if table(val):
            facts[name] = "table"
        if val.type == "array" and all(simple(x) or table(x) for x in val.named_children):
            facts[name] = "array"
        if val.type == "string":
            facts[name] = "literal"
        if (
            val.type == "new_expression"
            and _text(_field(val, "constructor")) == "Set"
            and len(_args(val)) == 1
            and _args(val)[0].type == "array"
            and all(simple(v) for v in _args(val)[0].named_children)
        ):
            facts[name] = "set"
        if (
            val.type == "new_expression"
            and _text(_field(val, "constructor")) == "Map"
            and len(_args(val)) == 1
            and _args(val)[0].type == "array"
            and all(
                pair.type == "array" and len(pair.named_children) == 2 and all(simple(v) for v in pair.named_children)
                for pair in _args(val)[0].named_children
            )
        ):
            facts[name] = "map"
    # A const binding does not freeze the map. Reject subsequent writes and aliases.
    for n in _local(root):
        if n.type != "identifier" or facts.get(_name(n)) not in {"table", "map"}:
            continue
        if n.parent.type != "variable_declarator" or _field(n.parent, "name") != n:
            facts.pop(_name(n), None)
    for name, t in list(facts.items()):
        if t == "set" and "Set" in blocked or t == "map" and "Map" in blocked:
            del facts[name]
    return facts, blocked, funcs


def _closed(body, param, scope, stack=(), budget=None):
    """All statements and nested expressions must be understood, including callbacks."""
    if budget is None:
        budget = [10000]
    if len(stack) > 5:
        return ""
    facts, blocked, funcs = scope
    nested = {}
    types = {**facts, param: "value"}

    def scalar_condition(node, depth=0):
        # A closed expression may still be a caller-controlled query object.
        # Only literal structure and proven primitive leaves are eligible.
        if not node or depth > 32:
            return False
        if node.type in {"number", "string", "true", "false", "null"}:
            return True
        if node.type in {"identifier", "shorthand_property_identifier"}:
            return types.get(_text(node)) in {"literal", "scalar"}
        if node.type == "object":
            return all(
                item.type == "pair"
                and _field(item, "key").type in {"property_identifier", "string"}
                and scalar_condition(_field(item, "value"), depth + 1)
                or item.type == "shorthand_property_identifier"
                and scalar_condition(item, depth + 1)
                for item in node.named_children
            )
        return node.type == "call_expression" and classify(node, depth + 1) == "scalar"

    def classify(n, depth=0):
        budget[0] -= 1
        if budget[0] < 0 or not n or depth > 40:
            return ""

        def kind(child):
            return classify(child, depth + 1)

        if n.type in {"string", "number", "regex", "true", "false", "null"}:
            return "literal"
        if n.type in {"identifier", "shorthand_property_identifier"}:
            return types.get(_text(n), "")
        if n.type == "object":
            if all(
                p.type == "pair"
                and _field(p, "key").type in {"property_identifier", "string", "number"}
                and kind(_field(p, "value"))
                or p.type == "shorthand_property_identifier"
                and kind(p)
                for p in n.named_children
            ):
                return "table"
        if (
            n.type == "subscript_expression"
            and kind(_field(n, "object")) in {"table", "array", "value", "scalar"}
            and kind(_field(n, "index"))
        ):
            return "value"
        if n.type == "member_expression" and _text(n).startswith("this.") and _text(n) in types:
            return types[_text(n)]
        if n.type == "member_expression" and kind(_field(n, "object")) in {"table", "value", "array", "scalar"}:
            return "value"
        if (
            n.type in {"await_expression", "parenthesized_expression", "as_expression", "non_null_expression"}
            and n.named_children
        ):
            return kind(n.named_children[0])
        if n.type in {"binary_expression", "unary_expression", "ternary_expression", "array"}:
            if all(kind(v) for v in n.named_children):
                return "array" if n.type == "array" else "value"
        if n.type == "member_expression" and kind(_field(n, "object")) == "result" and _name(n) == "rows":
            return "array"
        if (
            n.type == "new_expression"
            and _text(_field(n, "constructor")) == "Date"
            and "Date" not in blocked
            and "Date" not in types
            and len(_args(n)) == 1
            and kind(_args(n)[0])
        ):
            return "date"
        if n.type != "call_expression":
            return ""
        fn = _field(n, "function")
        full = _text(fn)
        method = _name(fn)
        owner = kind(_field(fn, "object"))
        args = _args(n)
        if (
            owner == "array"
            and method in {"filter", "some", "every", "find", "map"}
            and len(args) == 1
            and args[0].type in _FUNCTION
        ):
            key = _param(args[0], 0)
            if not key or key in types:
                return ""
            types[key] = "value"
            test = kind(_field(args[0], "body"))
            del types[key]
            return ("array" if method in {"filter", "map"} else "value") if test else ""
        if not all(kind(v) for v in args):
            return ""
        if owner == "map" and method in {"get", "has"} and len(args) == 1:
            return "value"
        if owner == "set" and method == "has" and len(args) == 1:
            return "value"
        if (
            owner == "date"
            and method
            in {
                "getFullYear",
                "getMonth",
                "getDate",
                "getTime",
                "getDay",
                "getUTCFullYear",
                "getUTCMonth",
                "getUTCDate",
            }
            and not args
        ):
            return "scalar"
        if full in funcs and full not in types and full not in stack and len(args) == 1:
            helper = funcs[full]
            p = _param(helper, 0)
            if p and not _param(helper, 1):
                if full not in nested:
                    nested[full] = _closed(_field(helper, "body"), p, scope, stack + (full,), budget)
                if nested[full]:
                    return "value"
        if method == "test" and _field(fn, "object") and _field(fn, "object").type == "regex" and len(args) == 1:
            return "value"
        if (
            method in {"findMany", "findUnique", "findFirst"}
            and len(args) == 1
            and args[0].type == "object"
            and len(full.split(".")) == 3
        ):
            if types.get(full.split(".")[0]) == "prisma" and scalar_condition(args[0], depth):
                return "array"
        if full in {
            "Number",
            "Boolean",
            "String",
            "parseInt",
            "parseFloat",
            "JSON.parse",
            "JSON.stringify",
            "Math.round",
            "Math.ceil",
            "Math.floor",
            "Math.abs",
            "Math.min",
            "Math.max",
        }:
            base = full.split(".")[0]
            if base in blocked or base in types:
                return ""
            return "scalar" if full in {"Number", "String", "Boolean", "parseInt", "parseFloat"} else "value"
        if (
            method in {"query", "execute"}
            and len(args) == 2
            and kind(args[0]) == "literal"
            and args[1].type == "array"
            and fn.type == "member_expression"
        ):
            return "result"
        if owner == "scalar" and method in {"trim", "toLowerCase", "toUpperCase", "slice", "substring"}:
            return "scalar"
        if owner in {"literal", "value", "array", "scalar"} and method in {
            "trim",
            "toLowerCase",
            "toUpperCase",
            "slice",
            "replace",
            "replaceAll",
            "substring",
            "includes",
            "startsWith",
            "endsWith",
            "split",
            "join",
        }:
            return "value"
        return ""

    def outcome(expr):
        if not classify(expr):
            return ""
        if (
            expr.type == "subscript_expression"
            and _field(expr, "object").type == "identifier"
            and facts.get(_name(_field(expr, "object"))) == "table"
            and _name(_field(expr, "object")) not in sources
        ):
            return "constant"
        if expr.type == "binary_expression" and len(expr.children) == 3 and expr.children[1].type in {"||", "??"}:
            if all(outcome(side) == "constant" for side in expr.named_children):
                return "constant"
        if expr.type in {"parenthesized_expression", "await_expression"} and expr.named_children:
            return outcome(expr.named_children[0])
        if expr.type == "object" and all(
            c.type == "pair" and outcome(_field(c, "value")) == "constant" for c in expr.named_children
        ):
            return "constant"
        if expr.type == "call_expression" and _text(_field(expr, "function")) in {
            "Number",
            "Boolean",
            "parseInt",
            "parseFloat",
        }:
            return "constant"
        return (
            "input"
            if any(
                t.type in {"identifier", "shorthand_property_identifier"} and _text(t) in sources for t in _local(expr)
            )
            else "constant"
        )

    sources = {param}
    if body.type != "statement_block":
        return outcome(body)

    def flatten(stmts, depth=0):
        if depth > 24:
            yield body
            return
        for stmt in stmts:
            if stmt.type in {"statement_block", "else_clause"}:
                yield from flatten(stmt.named_children, depth + 1)
            elif stmt.type == "if_statement" and classify(_field(stmt, "condition")):
                for key in ("consequence", "alternative"):
                    arm = _field(stmt, key)
                    if arm:
                        yield from flatten([arm], depth + 1)
            elif stmt.type == "switch_statement" and classify(_field(stmt, "value")):
                for case in _field(stmt, "body").named_children:
                    test = _field(case, "value")
                    if test and classify(test) != "literal":
                        yield stmt
                    yield from flatten([x for x in case.named_children if x != test], depth + 1)
            elif stmt.type == "for_in_statement" and classify(_field(stmt, "right")) == "array":
                target = _field(stmt, "left")
                if not target or target.type != "identifier" or _name(target) in types:
                    yield stmt
                    continue
                name = _name(target)
                types[name] = "value"
                if outcome(_field(stmt, "right")) == "input":
                    sources.add(name)
                yield from flatten([_field(stmt, "body")], depth + 1)
                types.pop(name, None)
            elif stmt.type == "try_statement":
                for branch in stmt.named_children:
                    sub = branch if branch.type == "statement_block" else _field(branch, "body")
                    yield from flatten([sub or branch], depth + 1)
            elif (
                stmt.type == "throw_statement"
                and len(stmt.named_children) == 1
                and stmt.named_children[0].type == "new_expression"
                and _name(_field(stmt.named_children[0], "constructor")) in {"Error", "TypeError", "RangeError"}
                and all(v.type == "string" for v in _args(stmt.named_children[0]))
            ):
                continue
            else:
                yield stmt

    returned = ""
    for stmt in flatten(body.named_children):
        if stmt.type == "return_statement" and stmt.named_children and classify(stmt.named_children[0]):
            if outcome(stmt.named_children[0]) == "input":
                returned = "input"
            elif not returned:
                returned = "constant"
        elif stmt.type == "break_statement":
            continue
        elif stmt.type == "expression_statement" and len(stmt.named_children) == 1:
            expr = stmt.named_children[0]
            if expr.type == "assignment_expression":
                left, right = _field(expr, "left"), _field(expr, "right")
                key = _name(left)
                if not left or left.type != "identifier" or key not in types or classify(right) != "literal":
                    return False
                types[key] = "literal"
            elif expr.type == "call_expression" and _name(_field(expr, "function")) == "push":
                obj = _field(_field(expr, "function"), "object")
                if (
                    not obj
                    or obj.type != "identifier"
                    or types.get(_name(obj)) != "array"
                    or not all(classify(v) for v in _args(expr))
                ):
                    return False
                if any(outcome(v) == "input" for v in _args(expr)):
                    sources.add(_name(obj))
            else:
                return False
        elif stmt.type in {"lexical_declaration", "variable_declaration"}:
            for decl in stmt.named_children:
                target = _field(decl, "name")
                if target and target.type == "identifier" and not _field(decl, "value") and _name(target) not in types:
                    types[_name(target)] = ""
                    continue
                t = classify(_field(decl, "value"))
                if not t or not target:
                    return False
                if target.type == "identifier":
                    if _name(target) in types:
                        return False
                    if outcome(_field(decl, "value")) == "input" and t != "result":
                        sources.add(_name(target))
                    types[_name(target)] = t
                elif target.type == "object_pattern" and t == "result" and _text(target).replace(" ", "") == "{rows}":
                    types["rows"] = "array"
                elif (
                    target.type == "array_pattern"
                    and t == "result"
                    and all(v.type == "identifier" for v in target.named_children)
                ):
                    types.update({_name(v): "array" for v in target.named_children})
                else:
                    return False
        elif stmt.type != "comment":
            return False
    return returned


def summaries(root, line):
    from .request_context import declarations

    funcs = declarations(root)[1]
    libs = libraries(root)
    scope = _scope(root, funcs)
    out = {}

    created = set()
    for stmt in root.named_children:
        if stmt.type == "lexical_declaration":
            for decl in stmt.named_children:
                val = _field(decl, "value")
                if val and val.type == "new_expression":
                    created.add(_name(_field(decl, "name")))

    def save(key, v):
        if v and (
            v.type == "new_expression"
            or (v.type in {"identifier", "shorthand_property_identifier"} and _text(v) in created)
        ):
            out["@instance:" + key] = {}
        if v and v.type == "identifier":
            v = funcs.get(_name(v))
        if key and v and v.type in _FUNCTION and len(out) < 128:
            out[key] = summarize_fn(v, line, libs, scope)
            body = _field(v, "body")
            if body and (
                body.type == "new_expression"
                or any(
                    n.type == "return_statement" and n.named_children and n.named_children[0].type == "new_expression"
                    for n in _local(body)
                )
            ):
                out["@factory:" + key] = {}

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
                if v.type == "new_expression":
                    out["@instance"] = {}
                if v.type == "object":
                    for c in v.named_children:
                        k = _text(_field(c, "key") or c)
                        save(k, _field(c, "value") or funcs.get(k) or c)
    # Read only constructor properties proven to be literal data.
    exported = {}
    for stmt in root.named_children:
        if stmt.type == "expression_statement" and stmt.named_children:
            expr = stmt.named_children[0]
            rhs = _field(expr, "right")
            if _text(_field(expr, "left")) == "module.exports" and rhs and rhs.type == "object":
                for prop in rhs.named_children:
                    if prop.type == "shorthand_property_identifier":
                        exported[_text(prop)] = _text(prop)
    for stmt in root.named_children:
        cls = _field(stmt, "declaration") if stmt.type == "export_statement" else stmt
        if not cls or cls.type != "class_declaration" or any(c.type == "class_heritage" for c in cls.named_children):
            continue
        name = _text(_field(cls, "name"))
        if stmt == cls and name not in exported:
            continue
        methods = _field(cls, "body").named_children
        if not all(
            m.type == "method_definition"
            and not any(t.type in {"static", "get", "set", "decorator"} for t in m.children)
            for m in methods
        ):
            continue
        properties = {}
        for m in methods:
            if _name(_field(m, "name")) != "constructor":
                continue
            for stmt in _field(m, "body").named_children:
                expr = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else None
                left = _text(_field(expr, "left")) if expr else ""
                val = _field(expr, "right") if expr else None
                if not (
                    expr
                    and expr.type == "assignment_expression"
                    and left.startswith("this.")
                    and left.count(".") == 1
                    and val
                    and val.type == "array"
                    and all(c.type in {"string", "number", "true", "false"} for c in val.named_children)
                ):
                    properties.clear()
                    break
                properties[left] = "array"
        method_scope = ({**scope[0], **properties}, *scope[1:])
        for m in methods:
            if _name(_field(m, "name")) == "constructor":
                continue
            if len(out) >= 128:
                break
            out[name + "." + _name(_field(m, "name"))] = summarize_fn(m, line, libs, method_scope)
    return out


def handler_links(root, path):
    table = {}
    classes = {}
    for local, key, spec, mod in linked(root, path):
        if mod:
            classes[local] = (key, mod)
        table[local] = (spec, mod.transfers.get(key, {}) if mod else {})
        if mod and ("@instance:" + key in mod.transfers or key == "default" and "@instance" in mod.transfers):
            table[local + ".*"] = (spec, {})
        if key == "default" and mod:
            for member, summary in mod.transfers.items():
                if member.startswith("@instance:"):
                    table[local + "." + member.partition(":")[2] + ".*"] = (spec, {})
                elif member.startswith("@factory:"):
                    classes[local + "." + member.partition(":")[2]] = (member.partition(":")[2], mod)
                elif not member.startswith("@"):
                    table[local + "." + member] = (spec, summary)
    # Imported instances are boundaries too. Keep unproved methods under review.
    from ._ts_parse import walk

    for node in walk(root) if table else ():
        if node.type == "variable_declarator":
            value = _field(node, "value")
            if value and value.type in {"identifier", "member_expression"}:
                source = _text(value)
                if source + ".*" in table:
                    table[_name(_field(node, "name")) + ".*"] = table[source + ".*"]
            if value and value.type == "call_expression":
                factory = _text(_field(value, "function"))
                if factory in classes:
                    key, mod = classes[factory]
                    if "@factory:" + key in mod.transfers:
                        table[_name(_field(node, "name")) + ".*"] = (table[factory.partition(".")[0]][0], {})
            if value and value.type == "new_expression":
                cls = _text(_field(value, "constructor"))
                root_name = cls.partition(".")[0]
                if root_name in table:
                    receiver = _name(_field(node, "name"))
                    table[receiver + ".*"] = (table[root_name][0], {})
                    if cls in classes:
                        name, mod = classes[cls]
                        for key, summary in mod.transfers.items():
                            if key.startswith(name + "."):
                                table[receiver + key[len(name) :]] = (table[root_name][0], summary)
    session = any(spec in {"express-session", "cookie-session"} for spec, _, _ in bindings(root))
    return libraries(root), table, path, session


def transfer(n, full, args, env, req, links, path):
    from .request_context import _input

    boundary = links.get(full)
    if not boundary and "." in full:
        boundary = links.get(full.rpartition(".")[0] + ".*") or links.get(full.partition(".")[0] + ".*")
    receiver = _field(_field(n, "function"), "object")
    if not boundary and receiver and receiver.type == "new_expression":
        constructor = _text(_field(receiver, "constructor")).partition(".")[0]
        if constructor in links:
            boundary = (links[constructor][0], {})
    if not boundary:
        return
    spec, summary = boundary
    for i, arg in enumerate(args):
        if not _input(arg, env, req):
            continue
        if i not in summary:
            record("js-module-boundary", "unsupported", f"{path} {n.start_point[0] + 1}행 → {spec} · {full}")
        else:
            key, line = summary[i]
            if key and key != "@return":
                yield n, (key, f"{spec} {line}행 · {full}")


def returned_input(node, env, req, links, returned):
    """Associate a returned value with the exact imported parameter and module."""
    from .request_context import chain, _input

    if not links or not node:
        return None
    for term in _local(node):
        if term.type == "identifier" and _name(term) in returned:
            return returned[_name(term)]
        if term.type != "call_expression":
            continue
        full = chain(_field(term, "function"), env)
        if full not in links:
            continue
        spec, summary = links[full]
        for i, arg in enumerate(_args(term)):
            kind, line = summary.get(i, ("", 0))
            if kind == "@return" and _input(arg, env, req):
                return f"{spec} {line}행 · {full} 반환값"
    return None

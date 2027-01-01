"""JS module summaries for request arguments. No execution or persistent parse trees."""

import re

from .js_source_review import _string, _field, _name, _text, _args, _param, _local, _FUNCTION
from ._ts_parse import unwrap, walk
from .js_checks import Facts, Judge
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
_PRISMA_READS = {"findMany", "findUnique", "findFirst", "findUniqueOrThrow", "findFirstOrThrow", "count"}
ACTIONS = {name: key for key, names in _ACTIONS.items() for name in names}


def libraries(root):
    return {
        local: spec.removeprefix("node:") + ("" if key == "default" else "." + key)
        for spec, local, key in bindings(root)
        if spec.removeprefix("node:") in _LIBRARIES and local
    }


def _html_result(body, param):
    """A single return made of literal fragments and the parameter, with no transformations."""
    expr = body
    if body.type == "statement_block":
        statements = [n for n in body.named_children if n.type != "comment"]
        if len(statements) != 1 or statements[0].type != "return_statement" or len(statements[0].named_children) != 1:
            return ""
        expr = statements[0].named_children[0]
    parts = [unwrap(expr)]
    dynamic = markup = False
    while parts:
        part = parts.pop()
        if not part:
            return ""
        if part.type == "string":
            markup |= bool(re.search(r"<[a-zA-Z]", _string(part)))
        elif part.type == "binary_expression" and _text(_field(part, "operator")) == "+":
            parts.extend(unwrap(_field(part, key)) for key in ("left", "right"))
        elif part.type == "identifier" and _text(part) == param:
            dynamic = True
        else:
            return ""
    return ("html" if dynamic else "fixed_html") if markup else ""


def summarize_fn(fn, line, libs, scope, judge=None):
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
            if method := full.rpartition(".")[2]:
                if method in _PRISMA_READS and scope[0].get(full.partition(".")[0]) == "prisma":
                    # Only the complete, untyped filter object, not a field value.
                    if first.type == "object" and any(
                        c.type == "pair" and _text(_field(c, "key")).strip("'\"") == "where"
                        and chain(_field(c, "value"), env) == "@input" for c in first.named_children
                    ):
                        result[i] = ("QUERY", line(n))
                        break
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
                html = _html_result(body, p)
                if html:
                    result.setdefault(html, {})[i] = line(next((n for n in body.named_children
                                                               if n.type == "return_statement"), body))
        asynchronous = fn.children[0].type == "async"
        if judge and judge.helper(fn, i, awaited=asynchronous):
            field = "awaited_exact" if asynchronous else "exact"
            result[field] = (*result.get(field, ()), i)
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
            method in _PRISMA_READS
            and len(args) == 1
            and args[0].type == "object"
            and len(full.split(".")) == 3
        ):
            if types.get(full.split(".")[0]) == "prisma" and scalar_condition(args[0], depth):
                return "scalar" if method == "count" else "array"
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
            and _field(expr, "object").type in {"identifier", "member_expression"}
            and facts.get(_text(_field(expr, "object"))) == "table"
            and _text(_field(expr, "object")) not in sources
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
        if expr.type == "call_expression" and _name(_field(expr, "function")) == "count":
            return "constant"  # The number of matching rows. classify() accepted the condition.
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


_CLASSES = {"class_declaration", "class", "class_expression", "abstract_class_declaration"}
_BUILTIN = {
    "AbortController", "Array", "ArrayBuffer", "Blob", "Boolean", "Date", "Error", "FormData", "Headers", "Intl",
    "Map", "Number", "Object", "Promise", "Proxy", "RangeError", "RegExp", "Request", "Response", "Set", "String",
    "TextDecoder", "TextEncoder", "TypeError", "URL", "URLSearchParams", "Uint8Array", "WeakMap", "WeakSet", "WebSocket",
}  # fmt: skip
_READS = {"filter", "find", "some", "every", "map", "includes", "indexOf", "join", "get", "has", "hasOwnProperty"}


def _packages(root):
    """Names that come from a package rather than from this project."""
    return {local for spec, local, _ in bindings(root) if not spec.startswith((".", "/")) and local}


def _made_here(value, packages):
    """`new Store()` of a project class. Built-in and package objects keep their own rules."""
    value = _awaited(value)
    if not value or value.type != "new_expression":
        return False
    return _text(_field(value, "constructor")).partition(".")[0] not in packages | _BUILTIN


def _awaited(node):
    node = unwrap(node)
    while node and node.type == "await_expression" and node.named_children:
        node = unwrap(node.named_children[-1])
    return node


def _builds(fn, packages):
    """Does a function return an object that this project defines?"""
    body = unwrap(_field(fn, "body"))
    if not body:
        return False
    if body.type != "statement_block":
        return body.type == "new_expression"
    made, returned = set(), []
    for n in _local(body):
        if n.type == "variable_declarator" and _made_here(_field(n, "value"), packages):
            made.add(_text(_field(n, "name")))
        elif n.type == "assignment_expression" and _made_here(_field(n, "right"), packages):
            made.add(_text(_field(n, "left")))
        elif n.type == "return_statement" and n.named_children:
            returned.append(_awaited(n.named_children[0]))
    return any(
        v.type == "new_expression" or any(_text(x) in made for x in _local(v) if x.type in {"identifier", "member_expression"})
        and v.type in {"identifier", "member_expression", "binary_expression", "ternary_expression"}
        for v in returned
        if v
    )  # fmt: skip


def _assigned(body):
    """`this.name = value` of the constructor and `name = value` of the class body."""
    for m in body.named_children:
        if m.type in {"field_definition", "public_field_definition"}:
            name = _text(_field(m, "property") or _field(m, "name"))
            if name and _field(m, "value") and not any(c.type == "static" for c in m.children):
                yield "this." + name, m, _field(m, "value")
        elif m.type == "method_definition" and _name(_field(m, "name")) == "constructor":
            for stmt in _field(m, "body").named_children:
                expr = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else None
                if expr and expr.type == "assignment_expression" and _text(_field(expr, "left")).startswith("this."):
                    yield _text(_field(expr, "left")), expr, _field(expr, "right")


def _constant_fields(body):
    """Class fields that hold only literal data and never change afterwards."""

    def simple(v):
        return v and v.type in {"string", "number", "true", "false", "null"}

    fields, places = {}, {}
    for left, place, value in _assigned(body):
        kind = ""
        if simple(value):
            kind = "literal"
        elif value and value.type == "array" and all(simple(v) for v in value.named_children):
            kind = "array"
        elif value and value.type == "object":
            pairs = [p for p in value.named_children if p.type != "comment"]
            if all(p.type == "pair" and simple(_field(p, "value")) for p in pairs):
                kind = "table"
        if not kind or left in fields or left.count(".") != 1:
            fields[left] = ""
        else:
            fields[left] = kind
        places[left] = place
    for n in walk(body):
        if n.type != "this":
            continue
        read = n.parent
        if read.type != "member_expression" or _field(read, "object") != n:
            return {}  # `this` leaves the class, or its fields are chosen at run time.
        left, outer = _text(read), read.parent
        if left not in fields or outer == places.get(left) and _field(outer, "left") == read:
            continue
        top = read
        while top.parent.type in {"member_expression", "subscript_expression"} and _field(top.parent, "object") == top:
            top = top.parent
        kept = top.parent.type not in {"assignment_expression", "augmented_assignment_expression", "update_expression"}
        if top.parent.type == "assignment_expression":
            kept = _field(top.parent, "right") == top and top != read
        elif top.parent.type == "unary_expression":
            kept = top.parent.children[0].type != "delete"
        elif top.parent.type == "call_expression" and _field(top.parent, "function") == top:
            kept = _name(top) in _READS
        elif top == read and fields[left] != "literal":
            kept = False  # Another name for the object could change it.
        if not kept:
            fields[left] = ""
    return {k: v for k, v in fields.items() if v}


def _public(root):
    """Local name -> the names that other files import it by."""
    names = {}

    def add(local, key):
        if local and key:
            names.setdefault(local, []).append(key)

    for stmt in root.named_children:
        if stmt.type == "export_statement":
            value = _field(stmt, "declaration") or _field(stmt, "value")
            default = any(c.type == "default" for c in stmt.children)
            if value and value.type in {*_FUNCTION, *_CLASSES}:
                name = _text(_field(value, "name"))
                add(name or "default", "default" if default else name)
            elif value and value.type == "identifier" and default:
                add(_text(value), "default")
            for part in stmt.named_children:
                if part.type == "export_clause" and not _field(stmt, "source"):
                    for item in part.named_children:
                        name = _text(_field(item, "name"))
                        add(name, _text(_field(item, "alias")) or name)
        elif stmt.type == "expression_statement" and stmt.named_children:
            expr = stmt.named_children[0]
            left, right = _text(_field(expr, "left")), unwrap(_field(expr, "right"))
            if not right or expr.type != "assignment_expression":
                continue
            if left == "module.exports" and right.type == "object":
                for p in right.named_children:
                    if p.type == "shorthand_property_identifier":
                        add(_text(p), _text(p))
                    elif p.type == "pair" and _field(p, "value").type == "identifier":
                        add(_text(_field(p, "value")), _text(_field(p, "key")))
            elif left in {"module.exports", "exports.default"} or left.startswith(("exports.", "module.exports.")):
                key = "default" if left == "module.exports" else left.rpartition(".")[2]
                add(_text(right) if right.type == "identifier" else "=" + key, key)
    return names


def _instance_exports(root):
    """Map directly constructed exports and simple factories to the class they create."""
    aliases = {}
    exported = _public(root)
    result = {}
    for stmt in root.named_children:
        if stmt.type == "lexical_declaration" and stmt.children[0].type == "const":
            for decl in stmt.named_children:
                value = _field(decl, "value")
                if value and value.type == "new_expression":
                    local = _text(_field(decl, "name"))
                    aliases[local] = value
                    for name in exported.get(local, ()):
                        result[name] = _text(_field(value, "constructor"))
        elif stmt.type == "expression_statement" and stmt.named_children:
            assignment = stmt.named_children[0]
            left = _text(_field(assignment, "left"))
            if not left.startswith(("exports.", "module.exports.")):
                continue
            value = unwrap(_field(assignment, "right"))
            if value and value.type == "arrow_function":
                value = unwrap(_field(value, "body"))
            if value and value.type == "identifier":
                value = aliases.get(_text(value))
            if value and value.type == "new_expression":
                result[left.rpartition(".")[2]] = _text(_field(value, "constructor"))
    return result


def _classes(root):
    """(names used by importers, class node) of every exported class."""
    public = _public(root)
    for key, cls in _instance_exports(root).items():
        if cls:
            public.setdefault(cls, []).append("@object:" + key)
    for stmt in root.named_children:
        if stmt.type == "export_statement":
            stmt = _field(stmt, "declaration") or _field(stmt, "value") or stmt
        if stmt.type in _CLASSES:
            keys = public.get(_text(_field(stmt, "name")) or "default")
            if keys:
                yield keys, stmt
        elif stmt.type == "expression_statement" and stmt.named_children:
            expr = stmt.named_children[0]
            right = unwrap(_field(expr, "right"))
            if right and right.type in _CLASSES:
                left = _text(_field(expr, "left"))
                keys = public.get("=" + ("default" if left == "module.exports" else left.rpartition(".")[2]))
                if keys:
                    yield keys, right


def summaries(root, line):
    from .request_context import declarations

    funcs = declarations(root)[1]
    libs = libraries(root)
    packages = _packages(root)
    scope = _scope(root, funcs)
    judge = Judge(Facts(root))
    out = {}

    created = set()
    for stmt in root.named_children:
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            for decl in stmt.named_children:
                val = _awaited(_field(decl, "value"))
                if val and val.type == "new_expression":
                    created.add(_name(_field(decl, "name")))

    def save(key, v, depth=0):
        if v and (
            v.type == "new_expression"
            or (v.type in {"identifier", "shorthand_property_identifier"} and _text(v) in created)
        ):
            out["@instance:" + key] = {}
        if v and v.type == "object" and key != "default" and depth < 3:
            for item in v.named_children:
                inner = _text(_field(item, "key") or _field(item, "name") or item)
                if item.type in {"pair", "method_definition", "shorthand_property_identifier"} and inner.isidentifier():
                    save(key + "." + inner, _field(item, "value") or funcs.get(inner) or item, depth + 1)
                elif item.type == "spread_element":
                    out["@instance:" + key] = {}
            return
        if v and v.type == "identifier":
            v = funcs.get(_name(v))
        if key and v and v.type in _FUNCTION and len(out) < 128:
            out[key] = summarize_fn(v, line, libs, scope, judge)
            if _builds(v, packages):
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
    for keys, cls in _classes(root):
        body = _field(cls, "body")
        heritage = any(c.type == "class_heritage" for c in cls.named_children)
        # A subclass may replace fields and methods, so only its static names are recorded.
        fields = {} if heritage else _constant_fields(body)
        method_scope = ({**scope[0], **fields}, *scope[1:])
        for m in body.named_children:
            name = _name(_field(m, "name"))
            if m.type != "method_definition" or name == "constructor" or len(out) >= 128:
                continue
            marks = {t.type for t in m.children}
            fixed = "static" in marks
            if not fixed and (heritage or marks & {"get", "set", "decorator"}):
                continue
            summary = {} if marks & {"get", "set", "decorator"} else summarize_fn(m, line, libs, method_scope, judge)
            # Record only the boundary, never infer what an external SDK does.
            if not fixed and not marks & {"get", "set", "decorator"}:
                for call in _local(_field(m, "body") or m):
                    if call.type != "call_expression":
                        continue
                    callee = _text(_field(call, "function"))
                    if "." not in callee or callee.partition(".")[0] not in packages:
                        continue
                    for i in range(8):
                        param = _param(m, i)
                        if not param:
                            break
                        if i not in summary and any(_text(arg) == param for arg in _args(call)):
                            summary.setdefault("external", {})[i] = (callee, line(call))
            for key in keys:
                if key.startswith("@object:"):
                    if not fixed and summary.get("external"):
                        out[key.removeprefix("@object:") + "." + name] = {"external": summary["external"]}
                else:
                    out[("@static:" if fixed else "") + key + "." + name] = summary
    # It calls itself, which would keep the syntax tree until the next full garbage collection.
    save = None  # noqa: F811
    return out


def _objects(root, table, classes):
    """Give names in this file to the project objects that are built or received here."""

    def give(name, spec, key="", mod=None):
        if not name:
            return
        if name + ".*" in table and table[name + ".*"][0] != spec:
            for old in [k for k in table if k.startswith(name + ".") and k != name + ".*"]:
                del table[old]  # Two different objects share the name.
            table[name + ".*"] = (spec, {})
            return
        table[name + ".*"] = (spec, {})
        if mod:
            for member, summary in mod.transfers.items():
                if member.startswith(key + "."):
                    table[name + member[len(key) :]] = (spec, summary)

    def source(text):
        """The module behind `Store`, `helper.Store` or `require("./helper").Store`."""
        while text and text not in table:
            text = text.rpartition(".")[0]
        return table[text][0] if text else ""

    def instance(name, cls):
        if spec := source(cls):
            give(name, spec, *classes.get(cls, ()))

    for node in walk(root):
        if node.type == "variable_declarator":
            name, value = _name(_field(node, "name")), _awaited(_field(node, "value"))
        elif node.type == "assignment_expression":
            name, value = _text(_field(node, "left")), _awaited(_field(node, "right"))
            if not name.startswith("this.") and not name.isidentifier():
                continue
        elif node.type in {"field_definition", "public_field_definition"}:
            name = "this." + _text(_field(node, "property") or _field(node, "name"))
            value = _awaited(_field(node, "value"))
        elif node.type in {"required_parameter", "optional_parameter"}:
            # TypeScript states which project class is passed in: `private store: Store`.
            kind = _field(node, "type")
            cls = _text(kind.named_children[0]) if kind and kind.named_children else ""
            if cls in classes:
                name = _text(_field(node, "pattern"))
                instance(name, cls)
                if any(c.type in {"accessibility_modifier", "readonly"} for c in node.children):
                    instance("this." + name, cls)
            continue
        else:
            continue
        if not value:
            continue
        if value.type in {"identifier", "member_expression"}:
            other = _text(value)
            if other + ".*" in table and other != name:
                give(name, table[other + ".*"][0])
                for key in [k for k in table if k.startswith(other + ".")]:
                    table.setdefault(name + key[len(other) :], table[key])
        elif value.type == "call_expression":
            factory = _text(_field(value, "function"))
            key, mod = classes.get(factory, ("", None))
            if mod and "@factory:" + key in mod.transfers:
                give(name, source(factory), key, mod)
        elif value.type == "new_expression":
            instance(name, _text(_field(value, "constructor")))


def handler_links(root, path):
    table = {}
    classes = {}
    for local, key, spec, mod in linked(root, path):
        if mod:
            classes[local] = (key, mod)
        table[local] = (spec, mod.transfers.get(key, {}) if mod else {})
        if not mod:
            continue
        if "@instance:" + key in mod.transfers or key == "default" and "@instance" in mod.transfers:
            table[local + ".*"] = (spec, {})
        for member, summary in mod.transfers.items():
            kind, _, name = member.rpartition(":")
            if name.startswith(key + "."):
                name = name[len(key) :]
                if kind == "@static":
                    classes.setdefault(local, (key, mod))
                    table[local + name] = (spec, summary)
                    continue
                if kind == "@instance":
                    table[local + name + ".*"] = (spec, {})
                    continue
                if not kind and "@static:" + member not in mod.transfers:
                    table[local + name] = (spec, summary)
                    continue
            if key != "default":
                continue
            if kind == "@instance":
                table[local + "." + name + ".*"] = (spec, {})
            elif kind == "@factory":
                classes[local + "." + name] = (name, mod)
            elif kind == "@static":
                table[local + "." + name] = (spec, summary)
            elif not member.startswith("@"):
                table.setdefault(local + "." + member, (spec, summary))
                if "." in member:
                    classes.setdefault(local + "." + member.rpartition(".")[0], (member.rpartition(".")[0], mod))
    # Imported instances are boundaries too. Keep unproved methods under review.
    if table:
        _objects(root, table, classes)
    session = any(spec in {"express-session", "cookie-session"} for spec, _, _ in bindings(root))
    return libraries(root), table, path, session


def transfer(n, full, args, env, req, links, path):
    from .request_context import _input

    boundary = links.get(full)
    if not boundary and "." in full:
        boundary = links.get(full.rpartition(".")[0] + ".*") or links.get(full.partition(".")[0] + ".*")
    receiver = _field(_field(n, "function"), "object")
    if not boundary and receiver and receiver.type == "new_expression":
        constructor = _text(_field(receiver, "constructor"))
        root = constructor.partition(".")[0]
        if root in links:
            method = _name(_field(n, "function"))
            boundary = links.get(f"{constructor}.{method}", (links[root][0], {}))
    if not boundary:
        return
    spec, summary = boundary
    for i, arg in enumerate(args):
        if not _input(arg, env, req):
            continue
        if i not in summary:
            if (i in summary.get("exact", ()) or i in summary.get("awaited_exact", ())) and arg.type in {"identifier", "member_expression"}:
                continue  # It only compares the value with fixed ones.
            note = f"{spec} · {full}"
            if i in summary.get("external", {}):
                external, at = summary["external"][i]
                note = f"{spec} {at}행 · {full} → {external}"
                yield n, ("EXTERNAL-ARG", note)
            record("js-module-boundary", "unsupported", f"{path} {n.start_point[0] + 1}행 → {note}")
        else:
            key, line = summary[i]
            if key and key != "@return":
                yield n, (key, f"{spec} {line}행 · {full}")


def html_input(node, env, req, links, returned):
    from .request_context import chain, _input

    term = _awaited(node)
    if not term:
        return None
    if term.type == "identifier":
        return returned.get(_name(term))
    if term.type == "call_expression":
        full = chain(_field(term, "function"), env)
        spec, summary = links.get(full, ("", {}))
        for i, arg in enumerate(_args(term)):
            at = summary.get("html", {}).get(i)
            if at and _input(arg, env, req):
                return f"{spec} {at}행 · {full}에서 입력을 HTML 문자열에 결합"
    return None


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

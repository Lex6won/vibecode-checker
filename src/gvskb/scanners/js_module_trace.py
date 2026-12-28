"""Bounded ES module summaries. Retain bindings and positions, never source or ASTs."""
from __future__ import annotations

from dataclasses import dataclass, field
from posixpath import dirname, join, normpath

from ._ts_parse import LineIndex, parse, unwrap, walk

_EXT = (".js", ".jsx", ".mjs", ".ts", ".tsx", ".mts", ".cjs", ".cts")
_NETWORK = -1


@dataclass
class Module:
    transfers: dict = field(default_factory=dict)
    proofs: dict = field(default_factory=dict)
    imports: dict = field(default_factory=dict)
    exports: dict = field(default_factory=dict)
    # Each body has SSA-like slots for parameters, calls, HTML assignments and returns.
    bodies: dict = field(default_factory=dict)
    field_reads: dict = field(default_factory=dict)
    handlers: dict = field(default_factory=dict)
    registrations: list = field(default_factory=list)


def _name(node):
    if node is not None and node.end_byte - node.start_byte <= 192:
        return node.text.decode("utf8")
    return ""


def _field(node, name):
    return node.child_by_field_name(name)


def _items(node):
    return [n for n in node.named_children if n.type != "comment"] if node else []


def _decodes_response(fn):
    if fn.type != "arrow_function":
        return False
    args = _items(_field(fn, "parameters")) or [_field(fn, "parameter")]
    body = unwrap(_field(fn, "body"))
    if len(args) != 1 or not args[0] or not body or body.type != "call_expression":
        return False
    receiver = _field(fn, "parameter") or _field(args[0], "pattern") or args[0]
    call = _field(body, "function")
    return (receiver.type == "identifier" and call.type == "member_expression"
            and _name(_field(call, "object")) == _name(receiver)
            and _name(_field(call, "property")) in ("json", "text")
            and not _items(_field(body, "arguments")))


def _body(nodes, params, line_no, implicit=False):
    slots = {name: i for i, name in enumerate(params)}
    ops = []

    def expr(node, depth=0):
        node = unwrap(node)
        if not node or depth > 12:
            return None
        if node.type == "identifier":
            return slots.get(_name(node))
        if node.type == "await_expression":
            return expr(node.named_children[-1], depth+1)
        if node.type == "member_expression":
            return expr(_field(node, "object"), depth+1)
        if node.type != "call_expression":
            return None
        fn = _field(node, "function")
        args = _items(_field(node, "arguments"))
        if fn.type == "member_expression":
            obj, prop = _field(fn, "object"), _name(_field(fn, "property"))
            if prop == "then" and len(args) == 1 and _decodes_response(args[0]):
                return expr(obj, depth+1)
            if prop in ("json", "text") and not args:
                return expr(obj, depth+1)
            if obj.type != "identifier" or _name(obj) in slots:
                return None
        if fn.type not in ("identifier", "member_expression") or _name(fn) in slots or len(args) > 16:
            return None
        inputs = tuple(expr(arg, depth+1) for arg in args)
        index = len(params) + len(ops)
        ops.append(("call", _name(fn), inputs))
        return index

    if implicit:
        value = expr(nodes[0])
        ops.append(("return", None, value))
        return len(params), ops
    for n in nodes:
        if n.type in ("lexical_declaration", "variable_declaration"):
            for d in _items(n):
                name = _field(d, "name")
                if name and name.type == "identifier":
                    slots[_name(name)] = expr(_field(d, "value"))
        elif n.type == "expression_statement":
            x = n.named_children[0]
            if x.type == "assignment_expression":
                lhs, rhs = _field(x, "left"), _field(x, "right")
                value = expr(rhs)
                if lhs.type == "identifier":
                    slots[_name(lhs)] = value
                elif lhs.type == "member_expression" and _name(_field(lhs, "property")) in ("innerHTML", "outerHTML", "srcdoc"):
                    ops.append(("sink", line_no(lhs), value))
            else:
                expr(x)
        elif n.type == "return_statement":
            value = expr(n.named_children[-1]) if n.named_children else None
            ops.append(("return", None, value))
            break
        elif n.type not in ("import_statement", "function_declaration", "empty_statement",
                             "interface_declaration", "type_alias_declaration"):
            break  # No inference across branches, loops or unsupported statements.
    return len(params), ops


def _returned_field(body, params, allow_string):
    """A direct read of one parameter field, with at most a String conversion."""
    if body.type == "statement_block":
        items = _items(body)
        if len(items) != 1 or items[0].type != "return_statement" or len(_items(items[0])) != 1:
            return None
        body = _items(items[0])[0]
    value = unwrap(body)
    if value and value.type == "call_expression" and allow_string:
        args = _items(_field(value, "arguments"))
        if _name(_field(value, "function")) != "String" or len(args) != 1 or "String" in params:
            return None
        value = unwrap(args[0])
    fields = []
    while value and value.type == "member_expression" and len(fields) < 6:
        prop = _field(value, "property")
        if not prop or prop.type != "property_identifier" or not _name(prop):
            return None
        fields.append(_name(prop))
        value = unwrap(_field(value, "object"))
    if fields and value and value.type == "identifier" and _name(value) in params:
        return params.index(_name(value)), tuple(reversed(fields))
    return None


def summarize(code, path):
    if not path.endswith(_EXT) or len(code) > 512 * 1024 or not ("import" in code or "export" in code or "require" in code):
        return None
    parsed = parse(code, path)
    if not parsed or parsed[0].has_error:
        return None
    line_no = LineIndex(parsed[1])
    from .js_proofs import _exports
    from .js_transfers import summaries
    mod, top = Module(proofs=_exports(parsed[0]), transfers=summaries(parsed[0], line_no)), []
    # Treat String as the built-in only when no other binding is apparent.
    allow_string = "String" in code and all(
        n.parent.type == "call_expression" and _field(n.parent, "function") == n
        for n in walk(parsed[0]) if n.type == "identifier" and _name(n) == "String"
    )
    for node in _items(parsed[0]):
        export = node.type == "export_statement"
        default = export and any(c.type == "default" for c in node.children)
        spec = _name(_field(node, "source"))[1:-1]
        if node.type == "import_statement":
            if any(c.type == "type" for c in node.children):
                continue
            for part in _items(node.named_children[0]):
                if part.type == "identifier":
                    mod.imports[_name(part)] = (spec, "default")
                if part.type == "namespace_import":
                    mod.imports[_name(part.named_children[0])] = (spec, "*")
                if part.type == "named_imports":
                    for item in _items(part):
                        if any(c.type == "type" for c in item.children):
                            continue
                        name = _name(_field(item, "name"))
                        mod.imports[_name(_field(item, "alias")) or name] = (spec, name)
            continue
        if export:
            for part in _items(node):
                if part.type == "export_clause":
                    for item in _items(part):
                        if any(c.type == "type" for c in item.children):
                            continue
                        name = _name(_field(item, "name"))
                        mod.exports[_name(_field(item, "alias")) or name] = (spec, name)
            node = _field(node, "declaration") or _field(node, "value")
            if not node:
                continue
            if default and node.type == "identifier":
                mod.exports["default"] = ("", _name(node))
                continue
        decls = _items(node) if node.type in ("lexical_declaration", "variable_declaration") else [node]
        functions = False
        for d in decls:
            fn = _field(d, "value") if d.type == "variable_declarator" else d
            if not fn or fn.type not in ("function_declaration", "function_expression", "arrow_function"):
                continue
            functions = True
            name = _name(_field(d, "name")) or ("default" if default else "")
            params = _items(_field(fn, "parameters")) or [_field(fn, "parameter")]
            params = [_field(p, "pattern") or p for p in params if p]
            if not name or any(p.type != "identifier" for p in params):
                continue
            body = _field(fn, "body")
            if not body:
                continue
            _handler(mod, name, fn)
            if body.type == "statement_block":
                summary = _body(_items(body), [_name(p) for p in params], line_no)
            else:
                summary = _body([body], [_name(p) for p in params], line_no, implicit=True)
            read = _returned_field(body, [_name(p) for p in params], allow_string)
            if read and name not in mod.bodies and not any(c.type == "async" for c in fn.children):
                mod.field_reads[name] = read
            else:
                mod.field_reads.pop(name, None)
            mod.bodies[name] = summary
            if export:
                mod.exports["default" if default else name] = ("", name)
        if not functions:
            top.append(node)
    _registrations(mod, top)
    mod.bodies[""] = _body(top, [], line_no)
    return mod


def resolve(modules, path, name):
    seen = set()
    for _ in range(10):
        if (path, name) in seen:
            break
        seen.add((path, name))
        m = modules[path]
        if name in m.bodies:
            return path, name
        prefix, _, prop = name.partition(".")
        spec, member = m.imports.get(prefix, ("", ""))
        if prop:
            if member != "*":
                break
            member = prop
        while spec.startswith(("./", "../")):
            base = normpath(join(dirname(path), spec))
            choices = [base] if base.endswith(_EXT) else [base+s for s in _EXT] + [base+"/index"+s for s in _EXT]
            valid = [x for x in choices if x in modules]
            if len(valid) != 1 or (valid[0], member, "export") in seen or len(seen) > 12:
                return None
            path = valid[0]
            seen.add((path, member, "export"))
            spec, member = modules[path].exports.get(member, ("?", ""))
        if spec or not member:
            break
        name = member
    return None

def trace(modules):
    """Compose return and rendering summaries using positional argument numbers."""
    hits, cache = {}, {}

    def evaluate(key, stack):
        if not key or key in stack or len(stack) >= 8:
            return None, ()
        cache_key = (key, len(stack))
        if cache_key in cache:
            return cache[cache_key]
        path, name = key
        count, ops = modules[path].bodies[name]
        values, effects, result = list(range(count)), set(), None
        for kind, target, arg in ops:
            if kind == "call":
                mapped = [values[i] if i is not None else None for i in arg]

                def bind(index):
                    if index is None or index == _NETWORK:
                        return index
                    return mapped[index] if index < len(mapped) else None

                if target == "fetch" and target not in modules[path].imports and target not in modules[path].bodies:
                    values.append(_NETWORK)
                    continue
                ret, sinks = evaluate(resolve(modules, path, target), stack | {key})
                values.append(bind(ret))
                for file, line, slot in sinks:
                    if len(effects) < 256 and bind(slot) is not None:
                        effects.add((file, line, bind(slot)))
            else:
                value = values[arg] if arg is not None else None
                if kind == "return":
                    result = value
                elif value is not None:
                    effects.add((path, target, value))
                values.append(None)
        for file, line, slot in effects:
            if slot == _NETWORK:
                hits.setdefault(file, set()).add(line)
        cache[cache_key] = result, effects
        return cache[cache_key]

    for path, m in modules.items():
        for name in m.bodies:
            evaluate((path, name), set())
    return hits


def _handler(mod, name, fn):
    """Keep only source offsets for direct handlers and simple return factories."""
    body = _field(fn, "body")
    if not body:
        return
    mod.handlers[name, False] = fn.start_byte
    if body.type == "statement_block":
        items = _items(body)
        if len(items) != 1 or items[0].type != "return_statement":
            return
        values = _items(items[0])
        body = values[0] if values else None
    if body and body.type in {"arrow_function", "function_expression"}:
        mod.handlers[name, True] = body.start_byte


def _registrations(mod, nodes):
    # Require an actual Express import and an unambiguous, direct registration.
    apps = set()
    methods = {"get", "post", "put", "patch", "delete", "all"}
    for node in nodes:
        if node.type == "lexical_declaration" and node.children[0].type == "const":
            for d in _items(node):
                name = _name(_field(d, "name"))
                call = _field(d, "value")
                if not name or not call or call.type != "call_expression":
                    continue
                fn = _name(_field(call, "function"))
                args = _items(_field(call, "arguments"))
                if fn == "require" and len(args) == 1 and args[0].type == "string":
                    mod.imports[name] = (_name(args[0])[1:-1], "*")
                root, _, attr = fn.partition(".")
                if (not args and attr in ("", "Router") and mod.imports.get(root) in
                        {("express", "default"), ("express", "*"), ("express", "Router")}):
                    apps.add(name)
            continue
        if node.type != "expression_statement" or not node.named_children:
            continue
        expr = node.named_children[0]
        if expr.type == "assignment_expression":
            left, right = _name(_field(expr, "left")), _field(expr, "right")
            if left.startswith(("module.exports.", "exports.")) and right:
                key = left.split(".")[-1]
                if right.type == "identifier":
                    mod.exports[key] = ("", _name(right))
                elif right.type in ("arrow_function", "function_expression"):
                    _handler(mod, left, right)
                    mod.exports[key] = ("", left)
                    mod.bodies[left] = (0, [])
            continue
        if expr.type != "call_expression":
            continue
        owner, _, method = _name(_field(expr, "function")).partition(".")
        args = _items(_field(expr, "arguments"))
        if owner not in apps or method not in methods or len(args) != 2 or args[0].type != "string":
            continue
        ref = args[-1]
        factory = ref.type == "call_expression"
        if factory:
            if _items(_field(ref, "arguments")):
                continue
            ref = _field(ref, "function")
        if ref and ref.type in ("identifier", "member_expression"):
            mod.registrations.append((_name(ref), factory))


def registered_offsets(filename):
    from .html_sink_context import current_project
    project = current_project()
    if not project:
        return ()
    if project.route_index is None:
        index = {}
        modules = project.module_summaries
        for path, mod in modules.items():
            for name, factory in mod.registrations:
                match = resolve(modules, path, name)
                if match:
                    file, symbol = match
                    offset = modules[file].handlers.get((symbol, factory))
                    if offset is not None:
                        index.setdefault(file, set()).add(offset)
        project.route_index = index
    return project.route_index.get(filename.replace(chr(92), "/"), ())

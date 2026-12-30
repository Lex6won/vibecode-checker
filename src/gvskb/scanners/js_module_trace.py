"""Bounded ES module summaries. Retain bindings and positions, never source or ASTs."""
from __future__ import annotations

import re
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
    middleware: set = field(default_factory=set)
    installers: dict = field(default_factory=dict)
    mounts: list = field(default_factory=list)
    router_factories: dict = field(default_factory=dict)
    router_mounts: list = field(default_factory=list)
    instances: dict = field(default_factory=dict)
    wrappers: set = field(default_factory=set)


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
        if node.type=="class_declaration" and export:
            cls=_name(_field(node,"name"))
            methods=_items(_field(node,"body"))
            if cls and methods and all(m.type=="method_definition" and _name(_field(m,"name"))!="constructor"
                    and not any(c.type in {"static","get","set","decorator"} for c in m.children) for m in methods):
                mod.exports["default" if default else cls]=("",cls)
                mod.bodies[cls]=(0,[])
                for m in methods:
                    key=cls+"."+_name(_field(m,"name"))
                    _handler(mod,key,m)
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
            if not params and body.type=="statement_block":
                factory=_factory_routes(mod,body)
                if factory:
                    mod.router_factories[name]=factory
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
    _registrations(mod, top, parsed[0])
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
    if _transparent(fn):
        mod.middleware.add(name)
    params=_items(_field(fn,"parameters")) or [_field(fn,"parameter")]
    if len(params)==1 and params[0] and params[0].type=="identifier" and body.type=="statement_block":
        owner=_name(params[0])
        routes=[]
        for item in _items(body):
            if item.type=="comment":
                continue
            if item.type!="expression_statement" or not item.named_children:
                break
            call=item.named_children[0]
            if call.type!="call_expression" or _name(_field(call,"function")).partition(".")[0]!=owner:
                break
            entry=_route(call)
            if not entry:
                break
            routes.append(entry)
        else:
            if routes:
                mod.installers[name]=routes
    if body.type == "statement_block":
        items = _items(body)
        if len(items) != 1 or items[0].type != "return_statement":
            return
        values = _items(items[0])
        body = values[0] if values else None
    if body and body.type in {"arrow_function", "function_expression"}:
        outer=_items(_field(fn,"parameters")) or [_field(fn,"parameter")]
        inner=_items(_field(body,"parameters"))
        expr=_field(body,"body")
        if (len(outer)==1 and outer[0] and outer[0].type=="identifier" and len(inner) in {2,3}
                and all(x.type=="identifier" for x in inner) and expr and expr.type=="call_expression"
                and _name(_field(expr,"function"))==_name(outer[0])
                and list(map(_name,_items(_field(expr,"arguments"))))==list(map(_name,inner))):
            mod.wrappers.add(name)
        mod.handlers[name, True] = body.start_byte


def _transparent(fn):
    """Only a pass-through, optionally after a session-only early exit."""
    params = _items(_field(fn, "parameters"))
    if len(params)!=3 or not all(t.type=="identifier" for t in params):
        return False
    req, _, nxt = map(_name, params)
    body=_field(fn,"body")
    stmts=_items(body) if body.type=="statement_block" else [body]
    if len(stmts)==2 and stmts[0].type=="if_statement":
        cond=_field(stmts[0],"condition")
        exit_=_field(stmts[0],"consequence")
        if _field(stmts[0],"alternative") or not exit_ or exit_.type!="return_statement":
            return False
        if not cond or not re.fullmatch(r"\(\s*!?\s*"+re.escape(req)+r"\.(?:session|user)(?:\.\w+)*\s*\)",_name(cond)):
            return False
        stmts=stmts[1:]
    if len(stmts)!=1:
        return False
    last=stmts[0]
    if last.type in {"return_statement","expression_statement"} and len(_items(last))==1:
        last=_items(last)[0]
    return last.type=="call_expression" and _name(_field(last,"function"))==nxt and not _items(_field(last,"arguments"))


def _route(expr):
    method=_name(_field(expr,"function")).partition(".")[2]
    args=_items(_field(expr,"arguments"))
    if method not in {"get","post","put","patch","delete","all"} or len(args)<2 or args[0].type!="string":
        return None
    guards=[]
    for guard in args[1:-1]:
        if guard.type=="identifier":
            guards.append(_name(guard))
        elif guard.type not in {"arrow_function","function_expression"} or not _transparent(guard):
            return None
    ref=args[-1]
    factory=ref.type=="call_expression"
    if factory:
        inner=_items(_field(ref,"arguments"))
        if inner:
            if len(inner)!=1 or _field(ref,"function").type!="identifier":
                return None
            guards.append("@wrapper:"+_name(_field(ref,"function")))
            ref=inner[0]
            factory=ref.type=="call_expression"
            if factory:
                if _items(_field(ref,"arguments")):
                    return None
                ref=_field(ref,"function")
        else:
            ref=_field(ref,"function")
    if ref and ref.type in ("identifier","member_expression"):
        return (_name(ref),factory,tuple(guards))
    return None


def _required(call):
    if not call or call.type!="call_expression" or _name(_field(call,"function"))!="require":
        return ""
    args=_items(_field(call,"arguments"))
    return _name(args[0])[1:-1] if len(args)==1 and args[0].type=="string" else ""


def _factory_routes(mod, body, shared=()):
    statements=_items(body)
    if (len(statements)>=2 and statements[-1].type=="return_statement"
            and len(_items(statements[-1]))==1 and _name(_items(statements[-1])[0]) in shared):
        name=_name(_items(statements[-1])[0])
        actions=statements[:-1]
    else:
        name=_new_router(mod,statements)
        if not name:
            return ()
        actions=statements[1:-1]
    entries=[]
    for stmt in actions:
        if stmt.type!="expression_statement" or not _items(stmt):
            return ()
        action=_items(stmt)[0]
        if action.type!="call_expression" or _name(_field(action,"function")).partition(".")[0]!=name:
            return ()
        entry=_route(action)
        if not entry:
            return ()
        entries.append(entry)
    return entries


def _new_router(mod, statements):
    # Only a fresh router returned directly, with visible registrations.
    if len(statements)<3 or statements[0].type!="lexical_declaration" or statements[0].children[0].type!="const":
        return ()
    decls=_items(statements[0])
    if len(decls)!=1 or statements[-1].type!="return_statement":
        return ()
    name=_name(_field(decls[0],"name"))
    call=_field(decls[0],"value")
    if not name or not call or call.type!="call_expression" or _items(_field(call,"arguments")):
        return ()
    factory=_name(_field(call,"function"))
    owner,_,method=factory.partition(".")
    if not (method=="Router" and mod.imports.get(owner) in {("express","default"),("express","*")}
            or not method and mod.imports.get(owner)==("express","Router")):
        return ()
    if list(map(_name,_items(statements[-1])))!=[name]:
        return ()
    return name


def _standard_layer(mod, layer):
    if layer.type!="call_expression":
        return False
    owner,_,method=_name(_field(layer,"function")).partition(".")
    args=_items(_field(layer,"arguments"))
    binding=mod.imports.get(owner)
    if binding in {("morgan","default"),("morgan","*")} and not method:
        return len(args)==1 and args[0].type=="string"
    if binding in {("helmet","default"),("helmet","*")} and not method:
        return not args
    if binding in {("express-session","default"),("express-session","*")} and not method:
        if len(args)!=1 or args[0].type!="object":
            return False
        for item in _items(args[0]):
            if item.type!="pair":
                return False
            key=_name(_field(item,"key")).strip("'\"")
            val=_field(item,"value")
            if key in {"resave","saveUninitialized","rolling"} and val.type in {"true","false"}:
                continue
            if key=="secret" and (val.type=="string" or re.fullmatch(r"process\.env\.[a-zA-Z_]\w*",_name(val))):
                continue
            return False
        return True
    if binding in {("body-parser","default"),("body-parser","*")}:
        if method not in {"json","urlencoded","raw","text"}:
            return False
    elif binding not in {("express","default"),("express","*")}:
        return False
    if method=="static":
        return len(args)==1 and args[0].type=="string"
    if method not in {"json","urlencoded","raw","text"}:
        return False
    return not args or (len(args)==1 and args[0].type=="object" and all(
        p.type=="pair" and _field(p,"key").type in {"property_identifier","string"}
        and _field(p,"value").type in {"true","false","string","number"} for p in _items(args[0])))


def _registrations(mod, nodes, root):
    # Require an actual Express import and an unambiguous, direct registration.
    apps = set()
    shared_routers = set()
    # Resolve CommonJS bindings first. Unrecognized layers stay opaque.
    for stmt in nodes:
        if stmt.type=="lexical_declaration" and stmt.children[0].type=="const":
            for decl in _items(stmt):
                call=_field(decl,"value")
                if call and call.type=="call_expression" and not _items(_field(call,"arguments")):
                    constructor=_field(call,"function")
                    if (constructor.type=="member_expression" and _name(_field(constructor,"property"))=="Router"
                        and _required(_field(constructor,"object"))=="express"):
                        shared_routers.add(_name(_field(decl,"name")))
                if call and call.type=="call_expression" and _name(_field(call,"function"))=="require":
                    args=_items(_field(call,"arguments"))
                    if len(args)==1 and args[0].type=="string":
                        mod.imports[_name(_field(decl,"name"))]=(_name(args[0])[1:-1],"*")
    opaque=set()
    mounts={}
    for layer in walk(root):
        if layer.type!="call_expression":
            continue
        owner,_,method=_name(_field(layer,"function")).partition(".")
        if method!="use":
            continue
        args=_items(_field(layer,"arguments"))
        if args and args[0].type=="string":
            args=args[1:]
        if args and all(_standard_layer(mod,arg) for arg in args):
            continue
        if (len(args)==1 and args[0].type=="call_expression" and not _items(_field(args[0],"arguments"))
            and layer.parent.type=="expression_statement" and layer.parent.parent==root):
            callee=_field(args[0],"function")
            fn=_name(callee)
            spec=_required(callee)
            if spec.startswith(("./","../")):
                fn="@mount:"+str(callee.start_byte)
                mod.imports[fn]=(spec,"*")
            if mod.imports.get(fn,("",))[0].startswith(("./","../")) and owner not in mounts:
                mounts[owner]=fn
                continue
        opaque.add(owner)
    for node in nodes:
        if node.type == "lexical_declaration" and node.children[0].type == "const":
            for d in _items(node):
                name = _name(_field(d, "name"))
                call = _field(d, "value")
                if name and call and call.type=="new_expression":
                    mod.instances[name]=_name(_field(call,"constructor"))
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
            if (left=="module.exports" or left.startswith(("module.exports.", "exports."))) and right:
                key = "default" if left=="module.exports" else left.split(".")[-1]
                if right.type == "identifier":
                    mod.exports[key] = ("", _name(right))
                elif right.type in ("arrow_function", "function_expression"):
                    _handler(mod, left, right)
                    body=_field(right,"body")
                    if (body and body.type=="statement_block" and not _items(_field(right,"parameters"))
                        and not _field(right,"parameter")):
                        factory=_factory_routes(mod,body,shared_routers-opaque)
                        if factory:
                            mod.router_factories[left]=factory
                    mod.exports[key] = ("", left)
                    mod.bodies[left] = (0, [])
            continue
        if expr.type != "call_expression":
            continue
        owner, _, method = _name(_field(expr, "function")).partition(".")
        args = _items(_field(expr, "arguments"))
        if method=="use" and owner in mounts and owner in apps-opaque:
            if mounts[owner] not in mod.router_mounts:
                mod.router_mounts.append(mounts[owner])
        if owner in mounts:
            continue
        if not method and len(args)==1 and _name(args[0]) in apps-opaque:
            mod.mounts.append(owner)
        if owner in apps-opaque:
            entry=_route(expr)
            if entry:
                mod.registrations.append(entry)


def _target(modules, path, name):
    base,_,member=name.partition(".")
    cls=modules[path].instances.get(base)
    if member and cls and "." not in cls:
        hit=_target(modules,path,cls)
        if hit:
            file,symbol=hit
            return file,symbol+"."+member
        return None
    entry=modules[path].imports.get(name)
    if entry and entry[1]=="*":
        return resolve(modules,path,name+".default")
    return resolve(modules,path,name)


def _registered(modules):
    for path,mod in modules.items():
        for entry in mod.registrations:
            yield path,entry
        for mount in mod.router_mounts:
            target=_target(modules,path,mount)
            if target:
                file,key=target
                for entry in modules[file].router_factories.get(key,()):
                    yield file,entry
        for mount in mod.mounts:
            target=_target(modules,path,mount)
            if target:
                file,key=target
                for entry in modules[file].installers.get(key,()):
                    yield file,entry


def _pass_through(modules,path,name):
    if name.startswith("@wrapper:"):
        target=_target(modules,path,name.partition(":")[2])
        return target and target[1] in modules[target[0]].wrappers
    target=_target(modules,path,name)
    return target and target[1] in modules[target[0]].middleware


def registered_offsets(filename):
    from .html_sink_context import current_project
    project = current_project()
    if not project:
        return ()
    if project.route_index is None:
        index = {}
        modules = project.module_summaries
        for path,(name,factory,guards) in _registered(modules):
            if not all(_pass_through(modules,path,g) for g in guards):
                continue
            match=_target(modules,path,name)
            if match:
                file,symbol=match
                offset=modules[file].handlers.get((symbol,factory))
                if offset is not None:
                    index.setdefault(file,set()).add(offset)
        project.route_index = index
    return project.route_index.get(filename.replace(chr(92), "/"), ())

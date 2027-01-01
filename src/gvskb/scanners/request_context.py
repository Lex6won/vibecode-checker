"""Small, bounded AST summaries for JS/TS review, never execute a project."""

import re

from ._ts_parse import unwrap, walk
from .js_checks import Facts, Judge, request_fields
from .js_fixed import conditional_target, fixed_target, is_number, proven_redirect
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
            if name and s.children[0].type == "const" and enabled(value):
                if key in factories and _field(value, "function").type == "identifier":
                    controls[name] = factories[key]
                elif value.type == "identifier" and _name(value) in controls:
                    controls[name] = controls[_name(value)]
    return globals_, funcs, factories, controls


def enabled(value):
    for opt in _args(value):
        if opt.type != "object":
            continue
        for item in opt.named_children:
            key = _text(_field(item, "key")).strip("'\"")
            if key in {"skip", "skipFailedRequests"} and _text(_field(item, "value")) != "false":
                return False
    return True


def middleware(node, factories, controls):
    if not enabled(node):
        return None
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
                and val.split(".")[1] in {"body", "params", "query", "url", "headers", "cookies", "file", "files"}
            ):
                return True
    return False


def _bind(node, env, req):
    left, value = _field(node, "name"), unwrap(_field(node, "value"))
    if not value or not left:
        return
    origin = chain(value, env)
    if value.type == "object" and any(
        (c.type == "spread_element" or _text(_field(c, "key")).strip(chr(34) + chr(39)) == "$where")
        and _input(c, env, req)
        for c in value.named_children
    ):
        origin = "@query"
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


def _internal_query(node, encoded):
    # Only a literal same-site path with encoded values after the query marker.
    def component(term):
        return (term.type=="identifier" and _name(term) in encoded or
                term.type=="call_expression" and _text(_field(term,"function"))=="encodeURIComponent"
                and len(_args(term))==1)

    def prefix(text):
        return bool(re.fullmatch(r"/[A-Za-z0-9_.-][A-Za-z0-9_./-]*\?(?:[A-Za-z0-9_=&.-]+=)?",text))

    if node.type=="binary_expression" and len(node.children)==3 and node.children[1].type=="+":
        return prefix(_string(_field(node,"left"))) and component(_field(node,"right"))
    if node.type!="template_string" or not node.named_children:
        return False
    first,*tail=node.named_children
    return (first.type=="string_fragment" and prefix(_text(first)) and bool(tail) and
        all(c.type=="string_fragment" or (c.type=="template_substitution" and
            len(c.named_children)==1 and component(c.named_children[0])) for c in tail))


def _targets(node):
    """Return the bound names, never property keys or default expressions."""
    if not node:
        return
    if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
        yield _text(node)
    elif node.type in {"pair_pattern", "assignment_pattern", "object_assignment_pattern"}:
        yield from _targets(_field(node,"value") or _field(node,"left"))
    elif node.type in {"object_pattern","array_pattern","rest_pattern"}:
        for child in node.named_children:
            if child.type != "comment":
                yield from _targets(child)
    else:
        yield ""


def _receive(left, origin, returned, env, path):
    if not origin or not left:
        return
    for name in _targets(left):
        if name:
            returned[name]=origin
            env[name]="@input"
        else:
            from .flow_skips import record
            record("js-module-boundary","unsupported",f"{path} {left.start_point[0]+1}행 · 반환값 대입 확인 필요 · {origin}")


def _named_function(node, name):
    """The function that a name means at this place, looking outward through the blocks."""
    while node and name:
        for stmt in node.named_children if node.type in {"statement_block", "program"} else ():
            if stmt.type == "export_statement":
                stmt = _field(stmt, "declaration") or stmt
            if stmt.type == "function_declaration" and _name(_field(stmt, "name")) == name:
                return stmt
            if stmt.type in {"lexical_declaration", "variable_declaration"}:
                for item in stmt.named_children:
                    if _name(_field(item, "name")) == name:
                        value = unwrap(_field(item, "value"))
                        return value if value and value.type in _FUNCTION else None
        node = node.parent
    return None


def _replies(func, response):
    """The method of `res.send` or `res.status(201).type("html").send`, or ""."""
    if not response or not func or func.type != "member_expression":
        return ""
    base = unwrap(_field(func, "object"))
    for _ in range(8):
        if not base or base.type != "call_expression":
            break
        inner = _field(base, "function")
        base = unwrap(_field(inner, "object")) if inner and inner.type == "member_expression" else None
    return _name(func) if base and base.type == "identifier" and _name(base) == response else ""


def _callback(node, call):
    """(function, parameter pattern) of a callback written here or named here."""
    if node.type == "identifier":
        node = _named_function(call.parent, _name(node))
    if not node or node.type not in _FUNCTION:
        return None, None
    params = _field(node, "parameters")
    first = next((p for p in params.named_children if p.type != "comment"), None) if params else _field(node, "parameter")
    return node, (_field(first, "pattern") or first) if first else None


def _handler_nodes(body, waiting, path):
    """Nodes of a handler, then of each callback added to `waiting` on the way."""
    for n in _local(body):
        yield n, False
    for _ in range(32):
        if not waiting:
            return
        enter, block, leave, later = waiting.pop(0)
        enter()
        for n in _local(block):
            yield n, later
        leave()
    if waiting:
        from .flow_skips import record
        record("js-module-boundary", "unsupported", f"{path} {body.start_point[0] + 1}행 · 이어지는 함수가 많아 일부만 확인")


def _pattern(fn, idx):
    """The parameter at this place if it is destructured."""
    params = _field(fn, "parameters")
    items = [p for p in params.named_children if p.type != "comment"] if params else []
    item = (_field(items[idx], "pattern") or items[idx]) if idx < len(items) else None
    return item if item is not None and item.type == "object_pattern" else None


def receives_request(fn):
    """`(req, res)`, or `({ query }, res)` with names that only a request has."""
    if _param(fn, 0):
        return bool(_param(fn, 1))
    keys = {v.split(".")[1] for v in request_fields(_pattern(fn, 0), "@request").values()}
    return bool(keys & _RAW) and bool(re.fullmatch(r"_?res|response|reply|resp", _param(fn, 1)))


def _unproven(call, arg, key, env, facts, links):
    """Why a request value may still choose where the browser goes, or "" if a check settles it."""
    scope = call.parent
    while scope.parent and scope.type not in _FUNCTION:
        scope = scope.parent
    judge = Judge(facts, links, lambda n: chain(n, env))
    names = {_name(arg): ""} if arg.type == "identifier" else {}
    place = scope.start_byte, key, *names
    if place not in facts.judged:
        facts.judged[place] = judge.uses(_field(scope, "body") or scope, names, key=key if key != "@input" else None)
    proofs, doubts = facts.judged[place]
    if proven_redirect(call, facts, links):
        return ""
    notes = [note for node, note in doubts if node.start_byte < call.start_byte and note]
    if notes:
        return "이동 전 확인이 정확한 비교인지 확인 필요: " + notes[0]
    if proofs:
        return "허용한 값만 이동하는지 조건 분기와 변수 범위를 확인하세요."
    return "" if key == "@input" else "이동 전에 허용한 주소인지 확인하는 코드를 찾지 못함"


_RAW = {"query", "params", "body", "headers", "cookies"}


def analyze_handler(fn, shared, controls=(), *, context, route=False, native=False, registered=False, touched=(), facts=None):
    from .flow_skips import record
    from .js_transfers import ACTIONS, transfer, returned_input, html_input

    libs, links, path, has_session = context
    if route and registered and not (set(controls) - {"csrf", "rate"}):
        from .direct_request import direct
        yield from direct(fn, libs, touched)
    req = _param(fn, 0)
    fields = {}
    if not req:
        req, fields = "@request", request_fields(_pattern(fn, 0), "@request")
        if not fields:
            return
    body = _field(fn, "body")
    env, local, session, write = {**libs, **fields}, set(), False, None
    visited = {fn.start_byte}
    checked = set()
    db_handles = set()
    partial_redirect = set()
    encoded=set()
    numbers, constants = set(), {}
    native_encoder="encodeURIComponent" not in shared and not any(
        n.type in {"variable_declarator","function_declaration"} and _name(_field(n,"name"))=="encodeURIComponent"
        for n in _local(body))
    returned = {}
    html_returns = {}
    response = _param(fn, 1)
    renewed = False
    identity = None
    waiting = []

    def follow(callback, pattern, source):
        """Queue a promise callback. Its parameters hold the returned value while it is read."""
        saved = {}

        def enter():
            saved.update(env=dict(env), returned=dict(returned))
            for name in _targets(pattern):
                numbers.discard(name)
                encoded.discard(name)
                constants.pop(name, None)
            _receive(pattern, source, returned, env, path)

        def leave():
            for name, old in (("env", env), ("returned", returned)):
                old.clear()
                old.update(saved[name])

        waiting.append((enter, _field(callback, "body"), leave, True))

    def enter_helper(call, name):
        """Queue a function of this file that receives a request value. Its parameters hold that value."""
        helper = _named_function(call.parent, name)
        block = _field(helper, "body") if helper else None
        if block is None or helper.start_byte in visited or block.end_byte - block.start_byte > 16384:
            return
        given = {}
        for i, arg in enumerate(_args(call)[:8]):
            param = _param(helper, i)
            if param:
                given[param] = chain(arg, env) or ("@input" if _input(arg, env, req) else "")
        visited.add(helper.start_byte)
        saved = {}

        def enter():
            saved.update(env)
            for known in (numbers, encoded, constants):
                known.clear()  # The helper has its own names.
            for name, origin in given.items():
                if origin:
                    env[name] = origin
                else:
                    env.pop(name, None)

        def leave():
            env.clear()
            env.update(saved)

        waiting.append((enter, block, leave, False))

    for n, later in _handler_nodes(body, waiting, path):
        if n.type == "variable_declarator":
            local.add(_name(_field(n, "name")))
            _bind(n, env, req)
            value = unwrap(_field(n, "value"))
            if (value and value.type=="call_expression" and _text(_field(value,"function"))=="encodeURIComponent"
                    and len(_args(value))==1 and n.parent.children[0].type=="const"):
                encoded.add(_name(_field(n,"name")))
            if (value and value.type=="new_expression" and _text(_field(value,"constructor"))=="URLSearchParams"
                    and "URLSearchParams" not in shared | local and n.parent.children[0].type=="const"):
                encoded.add(_name(_field(n,"name")))
            if value and _name(_field(n, "name")) and n.parent.children[0].type == "const":
                if is_number(value, shared | local):
                    numbers.add(_name(_field(n, "name")))
                elif value.type in {"template_string", "binary_expression", "string"}:
                    constants[_name(_field(n, "name"))] = value
            if links and _field(n, "name").type == "identifier":
                html_returns[_name(_field(n, "name"))] = html_input(value, env, req, links, html_returns)
            origin=returned_input(value,env,req,links,returned)
            _receive(_field(n,"name"), origin, returned, env, path)
            if _name(_field(value, "function")) in {"collection", "getCollection", "model", "getRepository"}:
                db_handles.add(_name(_field(n, "name")))
        if n.type == "assignment_expression":
            left, right = _field(n, "left"), _field(n, "right")
            if links and left.type == "identifier":
                html_returns[_name(left)] = html_input(right, env, req, links, html_returns)
            qualified = chain(left, env)
            if qualified in {req + ".session." + k for k in ("user", "userId", "user_id","account","accountId","uid","principal")} and right and right.type not in {"null","false"}:
                identity = n
            target = qualified.split(".")[0]
            if target in shared - local and _input(right, env, req):
                yield n, "ENCAP-01"
            origin=returned_input(right,env,req,links,returned)
            if left and left.type in {"object_pattern","array_pattern"}:
                _receive(left,origin,returned,env,path)
            if left and left.type == "identifier":
                if origin:
                    returned[_name(left)]=origin
                else:
                    returned.pop(_name(left),None)
                if _input(right, env, req):
                    env[_name(left)] = chain(right, env) or "@input"
                else:
                    env.pop(_name(left), None)
        if n.type == "augmented_assignment_expression" and _input(_field(n, "right"), env, req):
            env[_name(_field(n, "left"))] = "@input"
        if n.type in {"member_expression", "subscript_expression", "identifier"}:
            value = chain(n, env)
            if value.startswith((req + ".session.", req + ".session[",req+".cookies.")):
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
        full = chain(func, env) or _text(func)
        method = full.split(".")[-1]
        if method in {"save","commit","delete","remove","destroy"} and "." in full:
            write=n
        if full == req + ".session.regenerate":
            renewed = True
        args = _args(n)
        if not args:
            continue
        first = args[0]
        if func.type == "identifier" and full not in links and any(_input(a, env, req) for a in args):
            enter_helper(n, _name(func))
        from .review_contexts import handler
        yield from handler(n,method,args,env,req,response)
        yield from transfer(n, full, args, env, req, links, path)
        if response and method == "then":
            source = returned_input(_field(func, "object"), env, req, links, returned)
            if source:
                callback, pattern = _callback(first, n)
                if callback is None:
                    record("js-module-boundary", "unsupported", f"{path} {n.start_point[0] + 1}행 · 비동기 응답 처리 함수 확인 필요")
                elif pattern and {*_targets(pattern)} - {response}:
                    follow(callback, pattern, source)
        reply = _replies(func, response)
        if links and reply in {"send", "write", "end"}:
            html = html_input(args[-1], env, req, links, html_returns)
            if html:
                yield n, ("RETURN-HTML", html)
        if later and reply in {"send", "write", "end"} and args[-1].type != "object":
            if source := returned_input(args[-1], env, req, links, returned):
                output = args[-1]
                if reply == "send" and output.type in {"binary_expression", "template_string"} and any(
                    v.type in {"string", "string_fragment"} and re.search(r"<[a-zA-Z]", _text(v))
                    for v in _local(output)
                ):
                    yield n, ("ASYNC-HTML", f"{source} → HTML 응답")
                record("js-module-boundary", "unsupported", f"{path} {n.start_point[0] + 1}행 · 비동기 응답의 출력 형식 확인 필요")
        if reply == "redirect":
            source=returned_input(args[-1],env,req,links,returned)
            choice = conditional_target(args[-1])
            if choice and route and facts and any(
                _input(_field(choice, side), env, req) for side in ("consequence", "alternative")
            ):
                if not proven_redirect(n, facts, links):
                    yield n, ("CHECK-REDIRECT", "조건에 따라 허용하지 않은 주소로 이동할 수 있는지 확인하세요.")
            elif source and not (native_encoder and _internal_query(args[-1],encoded)):
                yield n,("REDIRECT",source)
            elif (not registered or touched) and route and args[-1].type in {"member_expression","subscript_expression"}:
                # The call is visible but an unverified mount or middleware
                # prevents claiming confirmed request provenance.
                field=chain(args[-1],env)
                kinds=[k for k in ("query","params","body") if not registered or k in touched]
                if field.startswith(tuple(req+"."+k+"." for k in kinds)):
                    yield n, "UNVERIFIED-REDIRECT"
            elif route and facts and args[-1].type in {"identifier", "member_expression", "subscript_expression"}:
                # The path is visible, but a check on the way decides whether it is safe.
                key = chain(args[-1], env)
                if key in partial_redirect:
                    pass  # Reported below as a partial comparison.
                elif key == "@input" or key.startswith(tuple(f"{req}.{k}." for k in _RAW)):
                    note = _unproven(n, args[-1], key, env, facts, links)
                    if note:
                        yield n, ("CHECK-REDIRECT", note)
        if links and full not in links:
            mapped=ACTIONS.get(full)
            if method in {"query","execute","raw"}:
                mapped="QUERY"
            if response and full in {response+".sendFile",response+".download"}:
                mapped="PATH"
            if mapped:
                source=returned_input(first,env,req,links,returned)
                if source:
                    yield n,(mapped,source)
        if full in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"} and len(args) == 2:
            key = args[0 if full == "argon2.verify" else 1]
            account = _name(_field(key, "object"))
            if account:
                checked.add(account)
        if (
            response
            and full in {response + ".json", response + ".send"}
            and first.type == "identifier"
            and _name(first) in checked
        ):
            yield n, "ACCOUNT-OUTPUT"
        if (
            response
            and full in {response + ".setHeader", response + ".header", response + ".set"}
            and len(args) == 2
            and _string(first).lower() == "location"
            and _input(args[1], env, req)
        ):
            yield n, "REDIRECT"
        receiver = _field(func, "object")
        origin = _name(_field(receiver, "function"))
        if (
            method in {"includes", "startsWith", "indexOf", "endsWith"}
            and _input(receiver, env, req)
            and _string(first)
        ):
            partial_redirect.add(chain(receiver, env))
        if (
            method == "redirect"
            and response
            and _name(receiver) == response
            and chain(args[-1], env) in partial_redirect
            and _input(args[-1], env, req)
        ):
            yield n, "REDIRECT"
        if (
            method == "update"
            and len(args) > 1
            and (
                origin in {"collection", "getCollection", "model", "getRepository"}
                or _name(receiver) in db_handles
                or re.match(r"^(?:db|database|models|collections)\.", full)
            )
        ):
            if _input(first, env, req) and (
                first.type == "object" or chain(first, env) in {"@query", req + ".body", req + ".query"}
            ):
                if not (
                    first.type == "object"
                    and all(
                        p.type == "pair"
                        and _name(_field(_field(p, "value"), "function")) in {"String", "Number", "parseInt"}
                        for p in first.named_children
                    )
                ):
                    yield n, "QUERY"
        if method in {"update", "updateOne", "deleteOne", "destroy", "save", "insert", "create",
                      "deleteMany", "insertOne", "insertMany", "updateMany", "findOneAndUpdate", "findByIdAndDelete"}:
            write = n
        if full in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"} and route and "rate" not in controls:
            if any(_input(v, env, req) for v in args):
                yield n, "SEC-16"
        if full in {"util.format", "util.formatWithOptions"} and len(args) >= 2:
            if _input(args[int(method == "formatWithOptions")], env, req):
                yield n, "INPUT-17"
        if method in {"find", "findOne", "updateOne", "deleteOne", "deleteMany", "updateMany"}:
            direct = chain(first, env) in {req + ".body", req + ".query", "@query"}
            spread = first.type == "object" and any(
                (p.type == "spread_element" or _text(_field(p, "key")).strip("'\"") == "$where") and _input(p, env, req)
                for p in first.named_children
            )
            nested = first.type == "object" and any(
                t.type == "pair"
                and _text(_field(t, "key")).strip("'\"") in {"$where", "$expr", "$regex"}
                and _input(t, env, req)
                for t in _local(first)
            )
            if direct or spread or nested:
                yield n, "QUERY"
        if native or route:
            if method in {"parseXml", "parseXmlString", "parseXmlAsync"} and _input(first, env, req):
                if any(
                    _name(_field(t, "key")) in {"noent", "dtdload"} and _text(_field(t, "value")) == "true"
                    for opt in args[1:]
                    for t in _local(opt)
                    if t.type == "pair"
                ):
                    yield n, "XML-INPUT-13"
            risk = ACTIONS.get(full)
            if method in {"unserialize", "deserialize"}:
                risk = "DESERIALIZE-CODE-03"
            if risk == "PATH" and chain(first, env) == "@input" and not native:
                continue
            idx = 1 if full == "needle.request" else 0
            if risk and len(args) > idx and _input(args[idx], env, req):
                if risk == "OUTBOUND" and facts and fixed_target(args[idx], numbers, encoded, constants, facts, shared | local):
                    continue
                yield n, risk
    if identity and not renewed and has_session and (checked or route):
        yield identity, "SESSION-ID"
    if session and write and "csrf" not in controls:
        yield write, "INPUT-11"


def extra_nodes(root, src, path):
    from .js_module_trace import inline_offsets, registered_offsets

    from .js_proofs import imported
    from .js_transfers import handler_links

    context = handler_links(root, path)
    registered, inline = registered_offsets(path), inline_offsets(path)
    shared, funcs, factories, controls = declarations(root)
    facts = Facts(root)
    controls.update(imported(root, path))
    analyzed = set()
    active = {}
    opaque = set()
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
            touched, known = registered[n.start_byte]
            yield from analyze_handler(
                n, shared, known, context=context, route=True, registered=True, touched=touched, facts=facts
            )
        if n.type == "call_expression":
            lib = chain(_field(n, "function"), context[0])
            if lib == "Math.random":
                parent = n.parent
                for _ in range(10):
                    if not parent or parent.type == "statement_block":
                        break
                    if parent.type in {"variable_declarator", "assignment_expression", "pair"}:
                        name = _name(_field(parent, "name") or _field(parent, "left") or _field(parent, "key"))
                        if re.search(r"token|reset|otp|nonce|password|sessionId", name, re.I):
                            yield n, "WEAK-TOKEN"
                        break
                    parent = parent.parent
            if _name(_field(n, "function")) == "setAttribute" and len(_args(n)) == 2:
                key, value = _args(n)
                if _string(key).lower() in {"src", "href", "action", "formaction"} and any(
                    chain(_field(op, "function"), scope(n)) in {"localStorage.getItem", "sessionStorage.getItem"}
                    for op in _local(value)
                    if op.type == "call_expression"
                ):
                    yield n, "CONTEXT"
            if (
                lib in {"cors", "errorhandler", "serve-index", "serveIndex"}
                and (lib != "cors" or not _args(n))
                and n.parent.type == "arguments"
                and _name(_field(n.parent.parent, "function")) == "use"
            ):
                yield n, "TRUST-CONFIG"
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
        if n.type == "pair":
            key = _text(_field(n, "key")).strip(chr(34) + chr(39))
            if _text(_field(n, "value")) == "false":
                obj = n.parent
                if (
                    key == "autoescape"
                    and obj.parent
                    and obj.parent.type == "arguments"
                    and _name(_field(obj.parent.parent, "function")) in {"setDefaults", "configure", "Environment"}
                ):
                    yield n, "TEMPLATE-INPUT-04"
                if key == "secure" and _name(_field(obj.parent, "key")) == "cookie":
                    yield n, "COOKIE"
            if (
                re.fullmatch("crypto_?key|cookie_?secret|session_?secret", key, re.I)
                and len(_string(_field(n, "value"))) >= 8
            ):
                yield n, "KEY"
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
        if method in {"register", "use", "param", "addHook", "all"}:
            # An unmodelled hook can validate or replace the input before the handler.
            transparent = len(args)==1 and (_text(_field(args[0],"function")) in {
                "express.json", "express.urlencoded", "bodyParser.json", "bodyParser.urlencoded"
            } or middleware(args[0], factories, controls))
            if not transparent:
                opaque.add(router)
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
                    guards = {None}
                if router in opaque:
                    guards.add(None)
                touched = ()
                if target.start_byte in inline:
                    # Every layer before this route is known.
                    touched, known = inline[target.start_byte]
                    guards = (guards - {None}) | known
                if not guards and re.search(r"(?:^|/)admin(?:/|$)",_string(args[0]),re.I):
                    body=_field(target,"body")
                    if body and body.end_byte-body.start_byte<=8192 and not re.search(
                            r"\b(?:if|switch|role|roles|isAdmin|authorize|permit|permissions|canAccess)\b",_text(body),re.I):
                        for op in _local(body):
                            if op.type=="call_expression" and _name(_field(op,"function")) in {
                                    "findAll","findMany","destroy","deleteOne","deleteMany","updateMany"}:
                                yield op,"ADMIN-SCOPE"
                                break
                marker = (target.start_byte, method == "createServer", frozenset(guards))
                if marker in analyzed:
                    continue
                analyzed.add(marker)
                handled.add(target.start_byte)
                yield from analyze_handler(
                    target,
                    shared,
                    guards,
                    context=context,
                    registered=True,
                    route=method != "createServer",
                    native=method == "createServer",
                    touched=touched,
                    facts=facts,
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
            if n.type in _FUNCTION and n.start_byte not in handled and receives_request(n):
                if n.parent.type in {
                    "assignment_expression",
                    "pair",
                    "export_statement",
                    "return_statement",
                    "variable_declarator",
                }:
                    yield from analyze_handler(n, shared, context=context, route=True, facts=facts)

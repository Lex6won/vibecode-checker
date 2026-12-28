"""Syntax-backed JS/TS review. Match operations, not text in examples or logs."""
import re

from ._ts_parse import LineIndex, parse, unwrap, walk
from .flow_skips import record
from .source_review import credential_comment, signal

_FUNCTION = {"arrow_function", "function_expression", "function_declaration", "method_definition"}
_ROUTE = {"post", "put", "patch", "delete"}
_VALUE = {"identifier", "property_identifier", "string_fragment"}
_TRIGGER = re.compile(r"session|compare|cookies|format|setItem|createHash|createWriteStream|existsSync|"
                      r"catch|\.find\b|openSync|release|\+=|-=|\.body\b|reverse|Buffer|"
                      r"계정|로그인|credentials?|account|login|username|user\s*[:=]", re.I)


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _text(node):
    return node.text.decode("utf8") if node and node.end_byte - node.start_byte <= 256 else ""


def _name(node):
    node = unwrap(node)
    if not node:
        return ""
    if node.type == "member_expression":
        return _text(_field(node, "property"))
    return _text(node) if node.type in _VALUE else ""


def _args(call):
    args = _field(call, "arguments")
    return [unwrap(n) for n in args.named_children if n.type != "comment"] if args else []


def _string(node):
    if node and node.type == "string":
        return _text(node)[1:-1]
    return ""


def _local(root):
    stack = [root] if root else []
    while stack:
        n = stack.pop()
        if n.type not in _FUNCTION:
            yield n
            stack.extend(reversed(n.named_children))


def _calls(nodes):
    for n in nodes:
        if n.type == "call_expression":
            fn = _field(n, "function")
            yield n, _name(fn), _text(fn)


def _param(fn, idx):
    params = _field(fn, "parameters")
    names = params.named_children if params else [_field(fn, "parameter")]
    if idx >= len(names):
        return ""
    return _name(_field(names[idx], "pattern") or names[idx])


def _request(node, req):
    return _text(node).startswith(tuple(req + x for x in (".body.", ".query.", ".params.")))


def _handler(call, args, shared, protections):
    if len(args) < 2 or args[-1].type not in _FUNCTION:
        return
    req = _param(args[-1], 0)
    if not req:
        return
    guards = protections | {_name(_field(n, "function") or n).lower() for n in args[1:-1]}
    nodes = list(_local(_field(args[-1], "body")))
    writes = False
    session = False
    for node in nodes:
        if node.type == "member_expression" and _text(node).startswith(req + ".session."):
            session = True
        if node.type == "assignment_expression":
            left, right = _field(node, "left"), _field(node, "right")
            if left and left.type == "identifier" and _name(left) in shared and any(
                    _request(v, req) or _text(v) == req + ".body" for v in _local(right)):
                if not any(_name(_field(n, "name")) == _name(left) for n in nodes if n.type == "variable_declarator"):
                    yield node, "ENCAP-01"
    for n, method, full in _calls(nodes):
        if not writes:
            guards.add(method.lower())
        if method in {"update", "updateOne", "deleteOne", "destroy", "save", "insert", "create"}:
            writes = True
        if full in {"bcrypt.compare", "bcrypt.compareSync", "argon2.verify"} and re.search(
                r"/(?:login|sign[-_]?in|authenticate)/?$", _string(args[0]), re.I):
            if any(_request(v, req) for v in _args(n)) and not any(
                    re.search(r"limiter|ratelimit|throttle|limitlogin", k) for k in guards):
                yield n, "SEC-16"
    if writes and session and not any(re.fullmatch(r"(?:verify|check|validate|require)?(?:csrf|xsrf)(?:token|protection)?|verifyorigin|checkorigin|csurf", k) for k in guards):
        yield call, "INPUT-11"


def _branch(node):
    condition = _field(node, "condition")
    consequence = _field(node, "consequence")
    for c in _local(condition):
        if c.type == "member_expression" and re.fullmatch(
                r"\w+\.cookies\.(?:is_?admin|admin|role|permissions?|privilege)", _text(c), re.I):
            yield c, "INPUT-15"
        if c.type == "call_expression" and _text(_field(c, "function")) == "fs.existsSync":
            args = _args(c)
            if not args or not _text(args[0]):
                continue
            for n, _, name in _calls(_local(consequence)):
                if name in {"fs.readFileSync", "fs.openSync", "fs.writeFileSync", "fs.unlinkSync"}:
                    if _args(n) and _text(_args(n)[0]) == _text(args[0]):
                        yield n, "TIME-01"


def _dns(args):
    if len(args) < 2 or args[-1].type not in _FUNCTION:
        return
    answer = _param(args[-1], 1)
    if not answer:
        return
    for n in _local(_field(args[-1], "body")):
        if n.type != "if_statement":
            continue
        if any(v.type == "identifier" and _name(v) == answer for v in _local(_field(n, "condition"))):
            if any(method in {"sendFile", "send", "json", "next", "download"}
                   for _, method, _ in _calls(_local(_field(n, "consequence")))):
                yield n, "API-01"


def _download(args):
    if not args or args[-1].type not in _FUNCTION:
        return
    stream = _param(args[-1], 0)
    if not stream:
        return
    for n, method, name in _calls(_local(_field(args[-1], "body"))):
        if name != stream + ".pipe":
            continue
        args = _args(n)
        if not args or _text(_field(args[0], "function")) != "fs.createWriteStream":
            continue
        paths = _args(args[0])
        target = _string(paths[0]) if paths else ""
        event = n.parent.parent if n.parent else None
        handlers = _args(event)
        if not target or len(handlers) < 2 or _string(handlers[0]) not in {"finish", "close"}:
            continue
        for op, _, name in _calls(_local(_field(handlers[1], "body"))):
            if name in {"require", "import"} and _args(op) and _string(_args(op)[0]) == target:
                yield op, "SEC-15"


def _block(block):
    # Handles are tracked along direct statements, never across function boundaries.
    opened, released = {}, set()
    pending = uninit = ""
    for stmt in block.named_children:
        if stmt.type == "comment":
            continue
        if stmt.type == "return_statement" and pending and stmt.named_children:
            obj = unwrap(stmt.named_children[0])
            while obj and obj.type == "member_expression":
                if _field(obj, "optional_chain"):
                    break
                obj = unwrap(_field(obj, "object"))
            if obj and obj.type == "identifier" and _name(obj) == pending:
                yield stmt, "CODE-01"
        pending = ""
        if uninit:
            for n in _local(stmt):
                if n.type == "assignment_expression" and _name(_field(n, "left")) == uninit:
                    break
                if n.type == "augmented_assignment_expression" and _name(_field(n, "left")) == uninit:
                    yield n, "CODE-04"
                    break
        uninit = ""
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            for decl in stmt.named_children:
                name, val = _name(_field(decl, "name")), unwrap(_field(decl, "value"))
                if not name:
                    continue
                released.discard(name)
                if not val:
                    uninit = name
                elif _name(_field(val, "function")) == "find" and _args(val) and _args(val)[0].type in _FUNCTION:
                    pending = name
                elif _text(_field(val, "function")) == "fs.openSync":
                    opened[name] = decl
        if stmt.type == "return_statement" and stmt.named_children:
            opened.pop(_name(stmt.named_children[0]), None)
        if stmt.type not in {"expression_statement", "lexical_declaration", "variable_declaration",
                            "return_statement", "try_statement"}:
            continue
        for n in _local(stmt):
            if n.type == "assignment_expression":
                released.discard(_name(_field(n, "left")))
            if n.type != "call_expression":
                continue
            fn = _field(n, "function")
            if _text(fn) == "fs.closeSync" and _args(n):
                opened.pop(_name(_args(n)[0]), None)
            obj, method = _field(fn, "object"), _name(fn)
            if not obj or obj.type != "identifier" or stmt.type == "try_statement":
                continue
            if method == "release" and stmt.type == "expression_statement":
                released.add(_name(obj))
            if method in {"execute", "query", "beginTransaction", "commit"} and _name(obj) in released:
                yield n, "CODE-03"
    for decl in opened.values():
        yield decl, "CODE-02"


def _inspect(root, src):
    shared, protections = set(), set()
    for stmt in root.named_children:
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            shared.update(_name(_field(d, "name")) for d in stmt.named_children)
        if stmt.type == "expression_statement" and stmt.named_children:
            call = stmt.named_children[0]
            if _name(_field(call, "function")) == "use" and len(_args(call)) == 1:
                for n in _args(call):
                    if _name(_field(n, "function")) == "rateLimit" or _name(n) == "limiter":
                        protections.add((_text(_field(_field(call, "function"), "object")), call.start_byte, "ratelimit"))
                    if _name(_field(n, "function") or n).lower() in {"csrf", "csurf", "csrfprotection"}:
                        protections.add((_text(_field(_field(call, "function"), "object")), call.start_byte, "csrf"))
    handles = any(word in src for word in (b"openSync", b"release", b".find", b"+=", b"-="))
    for n in walk(root):
        if n.type == "comment" and credential_comment(src[n.start_byte:n.start_byte+4096].decode("utf8", "ignore")):
            yield n, "SEC-13"
        elif n.type == "new_expression" and _name(_field(n, "constructor")) == "Buffer":
            yield n, "API-02"
        elif n.type == "catch_clause":
            body = _field(n, "body")
            statements = [s for s in body.named_children if s.type != "comment"] if body else []
            if len(statements) == 1 and statements[0].type == "throw_statement" and statements[0].named_children:
                err = statements[0].named_children[0]
                if _name(_field(err, "constructor")) == "Error" and len(_args(err)) == 1 and _string(_args(err)[0]):
                    yield err, "ERR-03"
        elif n.type == "if_statement":
            yield from _branch(n)
        elif handles and n.type in {"statement_block", "program"}:
            yield from _block(n)
        elif n.type == "call_expression":
            fn = _field(n, "function")
            name, method = _text(fn), _name(fn)
            if method in _ROUTE:
                router = _text(_field(fn, "object"))
                guards = {k for obj, offset, k in protections if router and obj == router and offset < n.start_byte}
                yield from _handler(n, _args(n), shared, guards)
            elif name in {"http.get", "https.get"}:
                yield from _download(_args(n))
            elif name == "dns.reverse":
                yield from _dns(_args(n))
            elif name in {"util.format", "util.formatWithOptions"}:
                args = _args(n)[int(method == "formatWithOptions"):]
                if len(args) > 1 and re.fullmatch(r"\w+\.(query|body|params)\.\w+", _text(args[0])):
                    yield n, "INPUT-17"
            elif name in {"localStorage.setItem", "sessionStorage.setItem",
                          "window.localStorage.setItem", "window.sessionStorage.setItem"}:
                args = _args(n)
                if len(args) == 2 and re.search(r"password|passwd|passphrase|^pw$", _string(args[0]), re.I):
                    if args[1].type == "identifier" and not re.search(r"encrypted|masked|hash|cipher", _text(args[1]), re.I):
                        yield n, "SEC-05"
            elif method == "update" and _text(_field(_field(fn, "object"), "function")) == "crypto.createHash":
                args = _args(n)
                if len(args) == 1 and re.fullmatch(r"(?:user|new|raw)?_?(password|passwd|passphrase|pw)", _name(args[0]), re.I):
                    yield n, "SEC-14"


def review(code, path):
    if not _TRIGGER.search(code):
        return
    if len(code) > 1024 * 1024:
        record("js-source-review", "too_large", path)
        return
    parsed = parse(code, path)
    if not parsed:
        record("js-source-review", "unsupported", path)
        return
    root, src = parsed
    line = LineIndex(src)
    for node, key in _inspect(root, src):
        yield signal(path, line(node), key, "ts-structure")

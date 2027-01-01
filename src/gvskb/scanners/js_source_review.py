"""Syntax-backed JS/TS review. Match operations, not text in examples or logs."""
import re

from ._ts_parse import LineIndex, parse, unwrap, walk
from .flow_skips import record
from .source_review import credential_comment, signal

_FUNCTION = {"arrow_function", "function_expression", "function_declaration", "method_definition"}
_VALUE = {"identifier", "property_identifier", "string_fragment"}
_TRIGGER = re.compile(r"verify\(|/admin|href|\.includes|digest|\.now\(|btoa|\.from\(|random|setAttribute|cors|serveIndex|errorhandler|secure|cookie|autoescape|crypto_?key|unserialize|deserialize|\.file|eval|innerHTML|outerHTML|createServer|query|params|\.url|update\(|\.post|\.put|\.patch|session|compare|cookies|format|setItem|createHash|createWriteStream|existsSync|"
                      r"catch|\.find\b|openSync|release|\+=|-=|\.body\b|reverse|Buffer|"
                      r"계정|아이디|로그인|credentials?|account|login|username|user\s*[:=]", re.I)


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
        if pending and any(t.type == "identifier" and _name(t) == pending for t in _local(stmt)):
            pending = ""
        if uninit:
            for n in _local(stmt):
                if n.type == "assignment_expression" and _name(_field(n, "left")) == uninit:
                    break
                if n.type == "augmented_assignment_expression" and _name(_field(n, "left")) == uninit:
                    yield n, "CODE-04"
                    break
            if any(t.type == "identifier" and _name(t) == uninit for t in _local(stmt)):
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


def _bound_read(handler):
    """A fixed outward error for a bound read is not an empty catch."""
    parent=handler.parent
    if not parent or parent.type!="try_statement":
        return False
    calls=[n for n in _local(_field(parent,"body")) if n.type=="call_expression"]
    if len(calls)!=1:
        return False
    call=calls[0]
    args=_args(call)
    return (_name(_field(call,"function")) in {"query","execute"} and len(args)==2
            and re.match(r"\s*select\b",_string(args[0]),re.I)
            and args[1].type=="array" and bool(args[1].named_children)
            and any(symbol in _string(args[0]) for symbol in ("?","$1",":","%s")))


def _inspect(root, src, path):
    from .request_context import extra_nodes
    yield from extra_nodes(root, src, path)
    from .review_contexts import browser
    handles = any(word in src for word in (b"openSync", b"release", b".find", b"+=", b"-="))
    for n in walk(root):
        yield from browser(n)
        if n.type == "comment" and credential_comment(src[n.start_byte:n.start_byte+4096].decode("utf8", "ignore")):
            yield n, "SEC-13"
        elif n.type == "new_expression" and _name(_field(n, "constructor")) == "Buffer":
            yield n, "API-02"
        elif n.type == "catch_clause":
            body = _field(n, "body")
            statements = [s for s in body.named_children if s.type != "comment"] if body else []
            if len(statements) == 1 and statements[0].type == "throw_statement" and statements[0].named_children:
                err = statements[0].named_children[0]
                if _name(_field(err, "constructor")) == "Error" and len(_args(err)) == 1 and _string(_args(err)[0]) and not _bound_read(n):
                    yield err, "ERR-03"
        elif n.type == "if_statement":
            yield from _branch(n)
        elif handles and n.type in {"statement_block", "program"}:
            yield from _block(n)
        elif n.type == "call_expression":
            fn = _field(n, "function")
            name, method = _text(fn), _name(fn)
            if name in {"http.get", "https.get"}:
                yield from _download(_args(n))
            elif name == "dns.reverse":
                yield from _dns(_args(n))
            elif name in {"util.format", "util.formatWithOptions"}:
                args = _args(n)[int(method == "formatWithOptions"):]
                if len(args) > 1 and re.fullmatch(r"\w+\.(query|body|params)\.\w+", _text(args[0])):
                    yield n, "INPUT-17"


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
    from .regex_scanner import InlineIgnores
    ignores = InlineIgnores(code, "javascript")
    destinations = None
    for node, key in _inspect(root, src, path):
        if isinstance(key, tuple) and key[0] == "RETURN-HTML":
            from .regex_scanner import build_finding, lookup_rule
            entry = lookup_rule("KISA-JS-INPUT-13")
            if entry and not ignores.suppresses(line(node), "KISA-JS-INPUT-13"):
                yield build_finding(entry, filename=path, line_no=line(node), engine="ts-structure",
                                    evidence=f"{path} {line(node)}행 → {key[1]}", confidence="likely")
            continue
        if key == "UNVERIFIED-REDIRECT":
            # The two handler parameters are identified by position. An unknown
            # middleware still prevents us from confirming input provenance.
            from .regex_scanner import build_finding, lookup_rule
            entry = lookup_rule("KISA-JS-INPUT-07")
            if entry:
                yield build_finding(
                    entry, filename=path, line_no=line(node), engine="ts-structure",
                    evidence="이동 주소에 요청 필드 사용 · 라우트 등록과 공통 입력 처리 확인 필요",
                    confidence="pattern-only",
                )
            yield signal(path, line(node), "REDIRECT", "ts-structure")
            continue
        elif isinstance(key,tuple) and len(key)==5:
            from .direct_request import finding
            row=finding(path, line(node), key)
            if row and not ignores.suppresses(line(node), row.rule_id):
                if row.rule_id == "KISA-JS-INPUT-02":
                    row.location.column = node.start_point[1] + 1
                yield row
            continue
        elif isinstance(key,tuple):
            key,dest=key
            if key == "CHECK-REDIRECT":
                from collections import Counter
                row = signal(path, line(node), "REDIRECT", "ts-structure")
                if destinations is None:
                    destinations = Counter(
                        line(c) for c in walk(root) if c.type == "call_expression"
                        and _name(_field(c, "function")) in {"redirect", "setHeader", "header", "assign", "replace"}
                    )
                if destinations[line(node)] == 1:
                    row.location.column = node.start_point[1] + 1
            else:
                row = signal(path, line(node), key, "ts-structure")
            row.evidence=f"{path} {line(node)}행 → {dest}"
        else:
            row = signal(path, line(node), key, "ts-structure")
        if key == "MATH-CODE":
            row.location.column = node.start_point[1] + 1
        yield row

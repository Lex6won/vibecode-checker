"""Review-only signals. No inference of authorization or server-side execution."""

import ast
import re

from .js_source_review import _args, _field, _name, _string, _text, _FUNCTION

_CREDENTIAL = re.compile(r"(?:password|passwd|pwd|passphrase)(?:_?hash)?$", re.I)
_TOKEN = re.compile(r"token|reset|otp|nonce|session_?id|access_?key|jwt|auth", re.I)


def handler(call, method, args, env, req, response):
    from .request_context import chain, _input

    def raw(v):
        return chain(v, env).startswith((req + ".body.", req + ".query.", req + ".params."))

    def entries(v):
        return (
            [
                (_text(_field(x, "key") or x).strip("'\""), _field(x, "value") or x)
                for x in v.named_children
                if x.type in {"pair", "shorthand_property_identifier"}
            ]
            if v.type == "object"
            else []
        )

    receiver = chain(_field(_field(call, "function"), "object"), env)
    first = args[0]
    if chain(_field(call, "function"), env) == "jsonwebtoken.verify" and len(args) >= 2 and _input(first, env, req):
        if (
            len(args) == 2
            or args[2].type in _FUNCTION
            or (
                args[2].type == "object"
                and not any(k == "algorithms" for k, _ in entries(args[2]))
                and all(prop.type == "pair" for prop in args[2].named_children)
            )
        ):
            yield call, "JWT-ALGORITHM"
    if response and receiver == response:
        if method == "render" and len(args) > 1:
            opts = args[1]
            if (
                chain(opts, env) in {req + ".body", req + ".query"}
                or any(
                    k in {"layout", "view", "filename", "partials"} and _input(v, env, req) for k, v in entries(opts)
                )
                or (
                    opts.type == "object"
                    and any(x.type == "spread_element" and _input(x, env, req) for x in opts.named_children)
                )
            ):
                yield call, "VIEW-OPTIONS"
        if method in {"send", "json"} and any(
            _CREDENTIAL.fullmatch(k) and v.type not in {"null", "string", "false"} for k, v in entries(first)
        ):
            yield call, "ACCOUNT-OUTPUT"
    if method in {"create", "save", "insertOne", "insert", "update", "updateOne"}:
        if any(_CREDENTIAL.fullmatch(k) and raw(v) for arg in args for k, v in entries(arg)):
            yield call, "PLAIN-PASSWORD"
        if any(
            _CREDENTIAL.fullmatch(k) and chain(v, env).startswith(req + ".query.")
            for arg in args
            for k, v in entries(arg)
        ):
            yield call, "CREDENTIAL-URL"
    if method in {
        "findById",
        "findByPk",
        "findOneById",
        "findByIdAndUpdate",
        "findByIdAndDelete",
        "findByIdAndRemove",
    } and raw(first):
        yield call, "RECORD-SCOPE"
    if method in {"find", "findOne", "updateOne", "deleteOne", "deleteMany", "updateMany"}:
        if any(raw(v) and chain(v, env).startswith(req + ".body.") for k, v in entries(first) if not k.startswith("$")):
            yield call, "SCALAR-QUERY"


def browser(n):
    if n.type == "assignment_expression":
        left, right = _field(n, "left"), _field(n, "right")
        if (
            _name(left) in {"href", "src", "action"}
            and right
            and (
                _text(_field(right, "function")) in {"localStorage.getItem", "sessionStorage.getItem"}
                or right.type == "member_expression"
                and _name(right) in {"url", "link", "href", "redirectUrl"}
            )
        ):
            yield n, "CONTEXT"
    if n.type != "call_expression":
        return
    args = _args(n)
    fn = _field(n, "function")
    if (
        _text(fn)
        in {
            "localStorage.setItem",
            "sessionStorage.setItem",
            "window.localStorage.setItem",
            "window.sessionStorage.setItem",
        }
        and len(args) == 2
    ):
        if _TOKEN.search(_string(args[0])) and args[1].type not in {"string", "null", "false", "true", "number"}:
            yield n, "BROWSER-TOKEN"
    if (
        _name(fn) == "includes"
        and args
        and _string(args[0])
        and _field(fn, "object")
        and re.search(r"url|redirect|target|destination", _name(_field(fn, "object")), re.I)
    ):
        if re.search(r"https?://|[\w-]+\.[a-z]{2,}", _string(args[0]), re.I):
            yield n, "PARTIAL-URL"
    if _name(fn) in {"digest", "random", "now", "btoa", "from"}:
        parent = n.parent
        for _ in range(12):
            if not parent:
                break
            if parent.type in {"variable_declarator", "assignment_expression", "pair", "binary_expression"}:
                target = _name(_field(parent, "name") or _field(parent, "left") or _field(parent, "key"))
                if _TOKEN.search(target):
                    value = _text(n)[:512]
                    if value in {"Math.random()", "Date.now()"} or re.search(
                        r"(?:update|btoa|from)\(\s*(?:\w+\.)?(?:user_?name|login|email|userId)\s*\)", value, re.I
                    ):
                        yield n, "WEAK-TOKEN"
                    break
            if parent.type in _FUNCTION:
                if _TOKEN.search(_name(_field(parent, "name")) or _name(_field(parent.parent, "name"))) and _text(
                    n
                ) in {"Math.random()", "Date.now()"}:
                    yield n, "WEAK-TOKEN"
                break
            parent = parent.parent


def python_hints(fn, server_session):
    from .boundary_review import _path
    from .python_source_review import _call

    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]

    def external(v):
        return any(
            isinstance(c, ast.Attribute)
            and _path(c).startswith(("request.args", "request.form", "request.json", "request.view_args"))
            for c in ast.walk(v)
        )

    def credentials(node):
        return isinstance(node, ast.Dict) and any(
            isinstance(k, ast.Constant) and _CREDENTIAL.fullmatch(str(k.value)) and not isinstance(v, ast.Constant)
            for k, v in zip(node.keys, node.values)
        )

    for call in calls:
        name = _call(call)
        if (
            name.endswith(".set_cookie")
            and len(call.args) >= 2
            and isinstance(call.args[0], ast.Constant)
            and (
                call.args[0].value in {"session", "account", "auth", "user", "identity"}
                and _call(call.args[1]) == "json.dumps"
            )
        ):
            yield call, "SESSION-COOKIE"
        if name.endswith((".query.get", ".get_or_404", ".find_by_id")) and call.args and external(call.args[0]):
            yield call, "RECORD-SCOPE"
        if name.endswith("jsonify") and (
            any(credentials(a) for a in call.args)
            or any(_CREDENTIAL.fullmatch(k.arg or "") and not isinstance(k.value, ast.Constant) for k in call.keywords)
        ):
            yield call, "ACCOUNT-OUTPUT"
        if name.endswith(".extractall") and not any(
            k.arg == "filter" and isinstance(k.value, ast.Constant) and k.value.value == "data" for k in call.keywords
        ):
            yield call, "ARCHIVE-OUTPUT"
    renewed = any(
        _call(n)
        in {
            "session.clear",
            "session.regenerate",
            "session.cycle_key",
            "session.flush",
            "session_interface.regenerate",
            "app.session_interface.regenerate",
        }
        for n in calls
    )
    for n in ast.walk(fn):
        if isinstance(n, ast.Return) and credentials(n.value):
            yield n, "ACCOUNT-OUTPUT"
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if (
                    server_session
                    and not renewed
                    and isinstance(t, ast.Subscript)
                    and _path(t.value) == "session"
                    and isinstance(t.slice, ast.Constant)
                    and t.slice.value in {"user_id", "user", "uid", "account_id"}
                ):
                    yield n, "SESSION-ID"
                if _TOKEN.search(_path(t)) and any(
                    _call(x) in {"time.time", "time.time_ns", "random.random"} for x in ast.walk(n.value)
                ):
                    yield n, "WEAK-TOKEN"

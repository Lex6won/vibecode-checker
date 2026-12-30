"""Keep unescaped text and explicitly trusted markup distinct at HTML outputs."""

import ast
import re

from .boundary_review import _path, _python_signal
from .html_sink_context import current_project
from .flow_skips import record

RAW, TRUSTED, UNRESOLVED, HTML = 1, 2, 4, 8
_TEXT = {
    "str",
    "format",
    "format_map",
    "join",
    "strip",
    "lstrip",
    "rstrip",
    "lower",
    "upper",
    "replace",
    "decode",
    "casefold",
    "title",
    "split",
    "rsplit",
    "partition",
    "rpartition",
    "splitlines",
    "list",
    "tuple",
    "sorted",
}
_HTML = {"make_response", "Response", "HTMLResponse"}
_MARK = {"Markup", "mark_safe"}


def _data_type(n):
    if not isinstance(n, ast.Constant) or not isinstance(n.value, str):
        return False
    mime = n.value.partition(";")[0].strip().lower()
    return mime in {
        "text/plain",
        "text/csv",
        "text/event-stream",
        "application/pdf",
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "audio/mpeg",
        "audio/ogg",
        "audio/wav",
        "font/woff",
        "font/woff2",
        "font/ttf",
        "font/otf",
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "application/json",
        "application/octet-stream",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }


def _format_owner(n):
    if isinstance(n, ast.Attribute) and n.attr in {"content_type", "mimetype"}:
        return _path(n.value)
    if (
        isinstance(n, ast.Subscript)
        and isinstance(n.value, ast.Attribute)
        and n.value.attr == "headers"
        and isinstance(n.slice, ast.Constant)
        and str(n.slice.value).lower() == "content-type"
    ):
        return _path(n.value.value)
    return ""


def response_context(tree):
    """Build file facts once. Never share mutable route bindings."""
    modules = {
        a.asname or a.name: (n.module or "") + "." + a.name
        for n in tree.body
        if isinstance(n, ast.ImportFrom)
        for a in n.names
    }
    flask = any(value.startswith("flask.") for value in modules.values()) or any(
        isinstance(n, ast.Import) and any(a.name == "flask" for a in n.names) for n in tree.body
    )
    requests = {"request"} | {k for k, v in modules.items() if v.endswith(".request")}
    helpers = {s.name: s for s in tree.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
    writes = {}
    assignments = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            assignments[node.id] = assignments.get(node.id, 0) + 1
            writes[node.id] = writes.get(node.id, 0) + 1
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
        ):
            writes[node.func.value.id] = 2
    constants = {
        s.targets[0].id: s.value
        for s in tree.body
        if isinstance(s, ast.Assign)
        and len(s.targets) == 1
        and isinstance(s.targets[0], ast.Name)
        and writes.get(s.targets[0].id) == 1
    }

    # Only trust typed transforms with a visible binding and literal options.
    imported_modules = {a.asname or a.name: a.name for s in tree.body if isinstance(s, ast.Import) for a in s.names}
    names = {x.name for x in tree.body if isinstance(x, (ast.FunctionDef, ast.ClassDef))}
    top = tuple(s for s in tree.body if isinstance(s, ast.Assign))
    compiled_patterns = {
        s.targets[0].id: s.value
        for s in top
        if len(s.targets) == 1
        and isinstance(s.targets[0], ast.Name)
        and assignments.get(s.targets[0].id) == 1
        and isinstance(s.value, ast.Call)
        and isinstance(s.value.func, ast.Attribute)
        and s.value.func.attr == "compile"
        and len(s.value.args) == 1
        and not s.value.keywords
    }
    return modules, flask, requests, helpers, assignments, constants, imported_modules, names, top, compiled_patterns


def response_flows(tree, fn, path, context=None):
    modules, flask, seeds, helpers, assignments, constants, imported_modules, names, top, compiled_patterns = (
        context or response_context(tree)
    )
    requests = seeds.copy()
    active = set()
    imported = getattr(current_project(), "python_returns", {}).get(path, {})
    shadowed = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    shadowed.update(names)
    shadowed.update(x.id for x in ast.walk(fn) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store))
    env = {}
    if not flask:
        for a in fn.args.args + fn.args.kwonlyargs:
            if _path(a.annotation).endswith("Request"):
                requests.add(a.arg)
            elif _path(a.annotation) in {"str", ""}:
                env[a.arg] = RAW
    default_html = flask or any(
        isinstance(d, ast.Call)
        and any(k.arg == "response_class" and _path(k.value).endswith("HTMLResponse") for k in d.keywords)
        for d in fn.decorator_list
    )
    seen = set()
    steps = 0

    typed = {}
    for s in (*top, *fn.body):
        if not isinstance(s, ast.Assign) or len(s.targets) != 1 or not isinstance(s.targets[0], ast.Name):
            continue
        key = s.targets[0].id
        call = s.value
        if not isinstance(call, ast.Call) or assignments.get(key) != 1:
            continue
        owner, _, method = _path(call.func).partition(".")
        if owner in shadowed and owner not in typed:
            continue
        if modules.get(owner) in {"datetime.date", "datetime.datetime"} and method == "fromisoformat":
            typed[key] = "date"
        if (
            modules.get(owner) == "jinja2.Environment"
            and not method
            and any(
                kw.arg == "autoescape" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in call.keywords
            )
        ):
            typed[key] = "autoescape"
        if (
            typed.get(owner) == "autoescape"
            and method == "get_template"
            and call.args
            and isinstance(call.args[0], ast.Constant)
        ):
            typed[key] = "template"

    def typed_output(n):
        if not isinstance(n.func, ast.Attribute):
            return False
        base = n.func.value
        name = _path(base)
        if (
            typed.get(name) == "date"
            and n.func.attr == "strftime"
            and len(n.args) == 1
            and isinstance(n.args[0], ast.Constant)
        ):
            return True
        if typed.get(name) == "template" and n.func.attr == "render":
            return not any(value(x) & TRUSTED for x in [*n.args, *(k.value for k in n.keywords)])
        if not isinstance(base, ast.Call):
            return False
        owner, _, attr = _path(base.func).partition(".")
        if owner in shadowed:
            return False
        if n.func.attr == "hexdigest" and imported_modules.get(owner) == "hashlib":
            return attr in {"sha1", "sha224", "sha256", "sha384", "sha512", "md5", "blake2b", "blake2s"}
        return (
            n.func.attr == "count"
            and not n.args
            and not n.keywords
            and attr in {"query.filter_by", "query.filter"}
            and owner in getattr(current_project(), "python_models", {}).get(path, ())
        )

    def safe_pattern(node):
        # Parse a small positive grammar only. Never run a pattern supplied by a project.
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str) or len(node.value) > 256:
            return False
        return bool(
            re.fullmatch(
                r"(?:(?:\\[wd]|\[(?:a-z|A-Z|0-9|[A-Za-z0-9_])+\]|[A-Za-z0-9_-])(?:[+*?]|\{\d+(?:,\d*)?\})?)+",
                node.value,
            )
        )

    def regex_module(expr):
        return isinstance(expr, ast.Name) and expr.id not in shadowed and imported_modules.get(expr.id) == "re"

    def guard(test):
        positive = True
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            test, positive = test.operand, False
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Is, ast.IsNot))
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
        ):
            if not (
                isinstance(test.left, ast.Call)
                and isinstance(test.left.func, ast.Attribute)
                and test.left.func.attr == "fullmatch"
            ):
                return None
            positive = positive == isinstance(test.ops[0], ast.IsNot)
            test = test.left
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and not test.keywords:
            receiver = test.func.value
            if (
                test.func.attr in {"isalnum", "isalpha", "isdecimal", "isdigit"}
                and not test.args
                and isinstance(receiver, ast.Name)
            ):
                return receiver.id, positive
            if test.func.attr == "fullmatch" and test.args and isinstance(test.args[-1], ast.Name):
                if len(test.args) == 2 and regex_module(receiver) and safe_pattern(test.args[0]):
                    return test.args[-1].id, positive
                if len(test.args) == 1 and isinstance(receiver, ast.Name) and receiver.id not in shadowed:
                    compiled = compiled_patterns.get(receiver.id)
                    if compiled and regex_module(compiled.func.value) and safe_pattern(compiled.args[0]):
                        return test.args[0].id, positive
        if not (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.left, ast.Name)
            and isinstance(test.ops[0], (ast.In, ast.NotIn))
        ):
            return None
        choices = test.comparators[0]
        if isinstance(choices, ast.Name):
            choices = None if choices.id in shadowed else constants.get(choices.id)
        if isinstance(choices, ast.Dict) and all(isinstance(v, ast.Constant) for v in choices.values):
            choices = ast.Tuple(elts=choices.keys)
        if (
            isinstance(choices, (ast.Tuple, ast.List, ast.Set))
            and choices.elts
            and all(
                isinstance(x, ast.Constant) and isinstance(x.value, str) and re.fullmatch(r"[\w .-]+", x.value)
                for x in choices.elts
            )
        ):
            return test.left.id, positive == isinstance(test.ops[0], ast.In)
        return None

    def assign(target, flags):
        if isinstance(target, ast.Name):
            env[target.id] = flags
        elif isinstance(target, ast.Starred):
            assign(target.value, flags)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                assign(t, flags)

    def transparent_cache(decorator):
        name = decorator.func if isinstance(decorator, ast.Call) else decorator
        return (
            isinstance(name, ast.Name)
            and name.id not in shadowed
            and modules.get(name.id) in {"functools.cache", "functools.lru_cache"}
        )

    def local_call(helper, call):
        # Reuse the expression and branch interpreter in a fresh lexical frame.
        nonlocal env
        if helper.name in active or len(active) >= 5 or any(not transparent_cache(d) for d in helper.decorator_list):
            return RAW
        params = helper.args.posonlyargs + helper.args.args
        inputs = {a.arg: value(v) for a, v in zip(params, call.args)}
        inputs.update({k.arg: value(k.value) for k in call.keywords})
        if (
            None in inputs
            or any(isinstance(a, ast.Starred) for a in call.args)
            or helper.args.vararg
            or helper.args.kwarg
        ):
            return RAW
        previous, env = env, inputs
        active.add(helper.name)
        output = []
        try:
            block(helper.body, output)
            return merge(output)
        finally:
            active.remove(helper.name)
            env = previous

    def merge(items):
        result = 0
        for x in items:
            result |= x
        return result

    # A literal response map can be projected only if it is never mutated
    # or passed to another function. Dynamic keys keep the joined evidence.
    choices = {}
    for stmt in fn.body:
        if not (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Dict)
            and all(isinstance(k, ast.Constant) for k in stmt.value.keys)
        ):
            continue
        key = stmt.targets[0].id
        if assignments.get(key) == 1:
            choices[key] = dict(zip((k.value for k in stmt.value.keys), stmt.value.values))
    if choices:
        for parent in ast.walk(fn):
            for child in ast.iter_child_nodes(parent):
                if not isinstance(child, ast.Name) or not isinstance(child.ctx, ast.Load) or child.id not in choices:
                    continue
                if isinstance(parent, ast.Subscript) and parent.value is child and isinstance(parent.ctx, ast.Load):
                    continue
                if isinstance(parent, ast.Attribute) and parent.attr == "get":
                    continue
                choices.pop(child.id, None)

    def projection(base, index):
        if isinstance(base, ast.Name) and isinstance(index, ast.Constant):
            slot = ("@slot", base.id, index.value)
            if slot in env:
                return env[slot]
        return None

    def value(n):
        nonlocal steps
        steps += 1
        if steps > 40000:
            raise RecursionError
        if n is None or isinstance(n, (ast.Constant, ast.Compare)):
            return 0
        if isinstance(n, ast.Name):
            return env.get(n.id, 0)
        if isinstance(n, ast.Attribute):
            name = _path(n).split(".")
            if (
                name[0] in requests
                and len(name) > 1
                and name[1]
                in {"args", "form", "values", "json", "query_params", "cookies", "headers", "GET", "POST", "data"}
            ):
                return RAW
            return value(n.value)
        if isinstance(n, ast.Dict):
            # Do not treat ordinary JSON fields as explicit HTML responses.
            return merge(flags for item in n.values if (flags := value(item)) & HTML)
        if isinstance(n, ast.Subscript):
            selected = projection(n.value, n.slice)
            return value(n.value) if selected is None else selected
        if isinstance(n, ast.IfExp):
            return value(n.body) | value(n.orelse)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            old = env.copy()
            try:
                for gen in n.generators:
                    assign(gen.target, value(gen.iter))
                return value(n.elt)
            finally:
                env.clear()
                env.update(old)
        if isinstance(n, ast.Call):
            path_name = _path(n.func)
            name = modules.get(path_name, path_name).split(".")[-1]
            first = n.args[0] if n.args else None
            args = [*n.args, *(k.value for k in n.keywords)]
            returned = imported.get((n.lineno, n.col_offset))
            if returned:
                positions, keys = returned
                return merge(value(n.args[i]) for i in positions) | merge(
                    value(k.value) for k in n.keywords if k.arg in keys
                )
            if path_name in helpers and isinstance(n.func, ast.Name):
                return local_call(helpers[path_name], n)
            if name in _HTML:
                if any(
                    kw.arg in {"mimetype", "content_type", "media_type"} and _data_type(kw.value) for kw in n.keywords
                ):
                    return 0
                payload = value(
                    first or next((kw.value for kw in n.keywords if kw.arg in {"response", "content"}), None)
                )
                return payload | HTML if payload else 0
            if name == "get" and isinstance(n.func, ast.Attribute):
                selected = projection(n.func.value, first)
                if selected is not None:
                    return selected
            if name in {"get", "getlist", "get_json"} and isinstance(n.func, ast.Attribute):
                if any(kw.arg == "type" and _path(kw.value) in {"int", "float"} for kw in n.keywords):
                    return 0
                if name == "get_json" and _path(n.func.value) in requests:
                    return RAW
                return value(n.func.value) | merge(value(x) for x in n.args[1:])
            if name in {"render_template_string", "render_template"}:
                result = merge(value(x) for x in args[1:])
                if (
                    name == "render_template_string"
                    and isinstance(first, ast.Constant)
                    and re.search(r"\|\s*safe\b|autoescape\s+false", str(first.value), re.I)
                ):
                    return result
                return result & TRUSTED
            if name in _MARK:
                return TRUSTED if merge(value(x) for x in args) else 0
            if name in {"escape", "int", "float", "bool", "len"}:
                if path_name in shadowed:
                    return merge(value(x) for x in args)
                return 0
            if name in _TEXT:
                return merge(value(x) for x in args) | (value(n.func.value) if isinstance(n.func, ast.Attribute) else 0)
            if name in {
                "jsonify",
                "redirect",
                "url_for",
                "send_file",
                "send_from_directory",
                "JSONResponse",
                "PlainTextResponse",
                "FileResponse",
                "RedirectResponse",
                "abort",
                "Response",
            }:
                return 0
            # Process, parser, file and DB operations have separate sink checks.
            # Treat opaque transforms as review boundaries at the return site.
            if path_name in {"subprocess.run", "subprocess.Popen", "ast.literal_eval", "eval", "open", "io.open"}:
                return 0
            if name == "fromstring" and isinstance(n.func, ast.Attribute):
                parser = _path(n.func.value)
                if modules.get(parser, parser) in {"lxml.etree", "defusedxml.ElementTree", "xml.etree.ElementTree"}:
                    return 0
            if name in {"execute", "executemany"} and isinstance(n.func, ast.Attribute) and first:
                prefix = first
                while isinstance(prefix, ast.BinOp) and isinstance(prefix.op, ast.Add):
                    prefix = prefix.left
                if (
                    isinstance(prefix, ast.Constant)
                    and isinstance(prefix.value, str)
                    and re.match(r"\s*(?:select|update|insert|delete|with)\b", prefix.value, re.I)
                ):
                    return 0
            if (
                path_name in {"check_password", "check_password_hash", "verify_password"}
                and len(args) == 2
                and path_name not in shadowed
                and not n.keywords
            ):
                return 0
            if typed_output(n):
                return 0
            raw = merge(value(x) for x in args) | (value(n.func.value) if isinstance(n.func, ast.Attribute) else 0)
            return (raw if raw & HTML else UNRESOLVED) if raw else 0
        if isinstance(
            n,
            (
                ast.BinOp,
                ast.BoolOp,
                ast.FormattedValue,
                ast.JoinedStr,
                ast.Await,
                ast.NamedExpr,
                ast.List,
                ast.Tuple,
                ast.Starred,
            ),
        ):
            return merge(value(x) for x in ast.iter_child_nodes(n) if isinstance(x, ast.expr))
        return 0

    def block(stmts, output=None):
        for stmt in stmts:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                expr = stmt.value
                flags = value(expr)
                response = isinstance(expr, ast.Call) and _path(expr.func).split(".")[-1] in _HTML
                for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                    owner = _format_owner(target)
                    if isinstance(target, ast.Attribute) and target.attr in {"data", "body", "response"}:
                        obj = _path(target.value)
                        if ("@body", obj) in env:
                            env[("@body", obj)] = flags
                            env[obj] = flags | HTML
                    if owner and ("@body", owner) in env:
                        env[owner] = 0 if _data_type(expr) else env[("@body", owner)] | HTML
                    if isinstance(target, ast.Name):
                        if target.id in choices and isinstance(expr, ast.Dict) and output is None:
                            for key, item in choices[target.id].items():
                                env["@slot", target.id, key] = value(item)
                        env.pop(("@body", target.id), None)
                        if response:
                            env[("@body", target.id)] = (
                                value(expr.args[0])
                                if expr.args
                                else merge(value(k.value) for k in expr.keywords if k.arg in {"response", "content"})
                            )
                        elif isinstance(expr, ast.Name) and ("@body", expr.id) in env:
                            env[("@body", target.id)] = env[("@body", expr.id)]
                        if isinstance(stmt, ast.AugAssign):
                            flags |= env.get(target.id, 0)
                    assign(target, flags)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if isinstance(call.func, ast.Attribute):
                    receiver = _path(call.func.value)
                    if call.func.attr == "set_data" and ("@body", receiver) in env and call.args:
                        env[("@body", receiver)] = value(call.args[0])
                        env[receiver] = env[("@body", receiver)] | HTML
                    if (
                        receiver.endswith(".headers")
                        and call.func.attr == "set"
                        and len(call.args) == 2
                        and isinstance(call.args[0], ast.Constant)
                        and str(call.args[0].value).lower() == "content-type"
                    ):
                        owner = receiver.removesuffix(".headers")
                        if ("@body", owner) in env:
                            env[owner] = 0 if _data_type(call.args[1]) else env[("@body", owner)] | HTML
                    if receiver.endswith(".headers") and call.func.attr == "update":
                        owner = receiver.removesuffix(".headers")
                        if (
                            ("@body", owner) in env
                            and len(call.args) == 1
                            and not call.keywords
                            and isinstance(call.args[0], ast.Dict)
                        ):
                            items = call.args[0]
                            safe = all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in items.keys)
                            types = [
                                v
                                for k, v in zip(items.keys, items.values)
                                if safe and k.value.lower() == "content-type"
                            ]
                            if types:
                                env[owner] = (
                                    0 if len(types) == 1 and _data_type(types[0]) else env[("@body", owner)] | HTML
                                )
                if (
                    isinstance(call.func, ast.Attribute)
                    and call.func.attr in {"append", "insert", "extend"}
                    and call.args
                ):
                    key = _path(call.func.value)
                    env[key] = env.get(key, 0) | value(call.args[-1])
            elif isinstance(stmt, ast.Return):
                expr = stmt.value
                if output is not None:
                    output.append(value(expr))
                    continue
                if isinstance(expr, ast.Tuple) and expr.elts:
                    expr = expr.elts[0]
                if isinstance(expr, (ast.List, ast.Dict)):
                    continue
                explicit = (
                    isinstance(expr, ast.Call)
                    and _path(expr.func).split(".")[-1] in _HTML
                    or isinstance(expr, ast.Name)
                    and ("@body", expr.id) in env
                )
                flags = value(expr)
                if default_html or explicit or flags & HTML:
                    if flags & (RAW | TRUSTED):
                        seen.add(stmt.lineno)
                    elif flags & UNRESOLVED:
                        record(
                            "python-html-return",
                            "unsupported",
                            f"{path} {stmt.lineno}행",
                        )
            elif isinstance(stmt, ast.Match):
                initial = env.copy()
                ends = [initial]
                for case in stmt.cases:
                    env.clear()
                    env.update(initial)
                    for pattern in ast.walk(case.pattern):
                        if isinstance(pattern, ast.MatchAs) and pattern.name:
                            env[pattern.name] = value(stmt.subject)
                    block(case.body, output)
                    ends.append(env.copy())
                for branch in ends:
                    for k, v in branch.items():
                        env[k] = env.get(k, 0) | v
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)):
                start = env.copy()
                paths = [stmt.body, stmt.orelse]
                if isinstance(stmt, ast.Try):
                    paths = [stmt.body + stmt.orelse, *(h.body for h in stmt.handlers)]
                checked = guard(stmt.test) if isinstance(stmt, ast.If) else None
                ends = []
                for branch in paths:
                    env.clear()
                    env.update(start)
                    if checked and ((branch is stmt.body) == checked[1]):
                        env[checked[0]] = 0
                    if isinstance(stmt, (ast.For, ast.AsyncFor)) and branch is stmt.body:
                        assign(stmt.target, value(stmt.iter))
                    block(branch, output)
                    if checked and branch:
                        last = branch[-1]
                        if isinstance(last, (ast.Return, ast.Raise)) or (
                            isinstance(last, ast.Expr)
                            and isinstance(last.value, ast.Call)
                            and modules.get(_path(last.value.func)) == "flask.abort"
                            and _path(last.value.func) not in shadowed
                        ):
                            continue
                    ends.append(env.copy())
                env.clear()
                for branch in ends:
                    for k, v in branch.items():
                        env[k] = env.get(k, 0) | v
                if isinstance(stmt, ast.Try):
                    block(stmt.finalbody, output)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                block(stmt.body, output)

    try:
        block(fn.body)
    except RecursionError:
        record("python-flow", "too_large", path)
    for line in sorted(seen):
        f = _python_signal(
            path,
            line,
            "KISA-PY-INPUT-04",
            "input_validation",
            "HTML 응답에 요청 값 사용",
            "요청 값이 HTML로 해석될 수 있습니다. 출력 위치와 공통 이스케이프 처리를 확인하세요.",
            "자동 이스케이프를 유지하고 사용자 입력을 안전한 HTML로 직접 지정하지 마세요.",
        )
        f.cwe = ["CWE-79"]
        f.confidence = "likely"
        yield f

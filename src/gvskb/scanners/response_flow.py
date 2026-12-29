"""Keep unescaped text and explicitly trusted markup distinct at HTML outputs."""

import ast
import re

from .boundary_review import _path, _python_signal
from .html_sink_context import current_project
from .flow_skips import record

RAW, TRUSTED, UNRESOLVED = 1, 2, 4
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


def response_flows(tree, fn, path):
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
    imported = getattr(current_project(), "python_returns", {}).get(path, {})
    shadowed = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    shadowed.update(x.name for x in tree.body if isinstance(x, (ast.FunctionDef, ast.ClassDef)))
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

    helpers = {s.name: s for s in tree.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
    active = set()
    writes = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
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

    def guard(test):
        if not (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.left, ast.Name)
            and isinstance(test.ops[0], (ast.In, ast.NotIn))
        ):
            return None
        choices = test.comparators[0]
        if isinstance(choices, ast.Name):
            choices = constants.get(choices.id)
        if (
            isinstance(choices, (ast.Tuple, ast.List, ast.Set))
            and choices.elts
            and all(
                isinstance(x, ast.Constant) and isinstance(x.value, str) and re.fullmatch(r"[\w .-]+", x.value)
                for x in choices.elts
            )
        ):
            return test.left.id
        return None

    def assign(target, flags):
        if isinstance(target, ast.Name):
            env[target.id] = flags
        elif isinstance(target, ast.Starred):
            assign(target.value, flags)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                assign(t, flags)

    def local_call(helper, call):
        # Reuse the expression and branch interpreter in a fresh lexical frame.
        nonlocal env
        if helper.name in active or len(active) >= 5 or helper.decorator_list:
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
        if isinstance(n, ast.Subscript):
            return value(n.value)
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
                return value(first or next((kw.value for kw in n.keywords if kw.arg in {"response", "content"}), None))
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
            raw = merge(value(x) for x in args) | (value(n.func.value) if isinstance(n.func, ast.Attribute) else 0)
            return UNRESOLVED if raw else 0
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
                    if owner and ("@body", owner) in env:
                        env[owner] = 0 if _data_type(expr) else env[("@body", owner)]
                    if isinstance(target, ast.Name):
                        env.pop(("@body", target.id), None)
                        if response:
                            env[("@body", target.id)] = (
                                value(expr.args[0])
                                if expr.args
                                else merge(value(k.value) for k in expr.keywords if k.arg in {"response", "content"})
                            )
                        if isinstance(stmt, ast.AugAssign):
                            flags |= env.get(target.id, 0)
                    assign(target, flags)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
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
                if default_html or explicit:
                    flags = value(expr)
                    if flags & (RAW | TRUSTED):
                        seen.add(stmt.lineno)
                    elif flags & UNRESOLVED:
                        record(
                            "python-html-return",
                            "unsupported",
                            f"{path} {stmt.lineno}행 · HTML 응답의 함수 반환값 확인 필요",
                        )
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
                    if checked and ((branch is stmt.body) == isinstance(stmt.test.ops[0], ast.In)):
                        env[checked] = 0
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

"""Keep unescaped text and explicitly trusted markup distinct at HTML outputs."""

import ast
import re

from .boundary_review import _path, _python_signal
from .html_sink_context import current_project

RAW, TRUSTED = 1, 2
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
}
_HTML = {"make_response", "Response", "HTMLResponse"}
_MARK = {"Markup", "mark_safe"}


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
            if name in _HTML:
                for kw in n.keywords:
                    if (
                        kw.arg in {"mimetype", "content_type", "media_type"}
                        and isinstance(kw.value, ast.Constant)
                        and str(kw.value.value).partition(";")[0].strip().lower()
                        in {"text/plain", "application/json", "application/octet-stream"}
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
            return 0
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

    def block(stmts):
        for stmt in stmts:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                flags = value(stmt.value)
                for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                    if isinstance(target, ast.Name):
                        env[target.id] = flags | (env.get(target.id, 0) if isinstance(stmt, ast.AugAssign) else 0)
                if isinstance(stmt.value, ast.Call) and _path(stmt.value.func).split(".")[-1] in _HTML:
                    if flags:
                        seen.add(stmt.lineno)
            elif isinstance(stmt, ast.Return):
                expr = stmt.value
                if isinstance(expr, ast.Tuple) and expr.elts:
                    expr = expr.elts[0]
                if isinstance(expr, (ast.List, ast.Dict)):
                    continue
                explicit = isinstance(expr, ast.Call) and _path(expr.func).split(".")[-1] in _HTML
                if (default_html or explicit) and value(expr):
                    seen.add(stmt.lineno)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)):
                start = env.copy()
                paths = [stmt.body, stmt.orelse]
                if isinstance(stmt, ast.Try):
                    paths = [stmt.body + stmt.orelse, *(h.body for h in stmt.handlers)]
                ends = []
                for branch in paths:
                    env.clear()
                    env.update(start)
                    if (
                        isinstance(stmt, (ast.For, ast.AsyncFor))
                        and branch is stmt.body
                        and isinstance(stmt.target, ast.Name)
                    ):
                        env[stmt.target.id] = value(stmt.iter)
                    block(branch)
                    ends.append(env.copy())
                env.clear()
                for branch in ends:
                    for k, v in branch.items():
                        env[k] = env.get(k, 0) | v
                if isinstance(stmt, ast.Try):
                    block(stmt.finalbody)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                block(stmt.body)

    try:
        block(fn.body)
    except RecursionError:
        from .flow_skips import record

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

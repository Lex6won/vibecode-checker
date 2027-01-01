"""Keep unescaped text and explicitly trusted markup distinct at HTML outputs."""

import ast
import re

from ._ast_walk import walk_tree
from .boundary_review import _path, _python_signal
from .html_sink_context import current_project
from .flow_skips import record
from .value_checks import Facts, proven, stops

RAW, TRUSTED, UNRESOLVED, HTML = 1, 2, 4, 8
# The same three facts about a value held inside a dictionary. A dictionary is
# sent as JSON, but its values are text again once they are taken out.
_BOX = 4
_TEXT_BITS = RAW | TRUSTED | UNRESOLVED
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
_HTML = {
    "make_response",
    "Response",
    "HTMLResponse",
    "HttpResponse",
    "HttpResponseBadRequest",
    "HttpResponseForbidden",
    "HttpResponseNotFound",
    "HttpResponseServerError",
}
_MARK = {"Markup", "mark_safe"}
_DJANGO_RENDER = {"django.shortcuts.render", "django.template.loader.render_to_string"}


def _data_type(n):
    if not isinstance(n, ast.Constant) or not isinstance(n.value, str):
        return False
    # Only types that a browser renders as a document, or guesses at, are a risk.
    mime = n.value.partition(";")[0].strip().lower()
    return bool(re.fullmatch(r"[\w.+-]+/[\w.+-]+", mime)) and not (
        mime.endswith("+xml")
        or mime.startswith("multipart/")
        or mime
        in {
            "text/html",
            "text/xml",
            "text/xsl",
            "application/xml",
            "application/unknown",
            "unknown/unknown",
        }
    )


def _box(flags):
    """Facts about a dictionary from the facts about one of its values."""
    return (flags & ~_TEXT_BITS) | ((flags & _TEXT_BITS) << _BOX)


def _unbox(flags):
    """Facts about a value taken out of a dictionary."""
    return (flags & (_TEXT_BITS | HTML)) | (flags >> _BOX)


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


def view_inputs(tree, fn, path):
    """Client arguments of a handler that has no route decorator, or None if it is not one."""
    inputs = getattr(current_project(), "response_inputs", {}).get(path, {}).get(fn.lineno)
    if inputs:
        return inputs
    handlers = getattr(current_project(), "python_handlers", {}).get(path)
    if handlers is not None:
        return handlers.get(fn.lineno)
    # Without a project, a Django view is recognised by its shape.
    args = [a.arg for a in fn.args.posonlyargs + fn.args.args if a.arg not in {"self", "cls"}]
    django = any(
        isinstance(n, ast.ImportFrom)
        and (n.module or "").partition(".")[0] in {"django", "rest_framework"}
        or isinstance(n, ast.Import)
        and any(a.name.partition(".")[0] == "django" for a in n.names)
        for n in tree.body
    )
    return set(args) if django and args[:1] == ["request"] else None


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
    for node in walk_tree(tree):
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
    return modules, flask, requests, helpers, assignments, constants, imported_modules, names, top, Facts(tree)


def response_flows(tree, fn, path, context=None, given=None):
    modules, flask, seeds, helpers, assignments, constants, imported_modules, names, top, file_facts = (
        context or response_context(tree)
    )
    facts = file_facts.within(fn)
    requests = seeds.copy()
    active = set()
    imported = getattr(current_project(), "python_returns", {}).get(path, {})
    shadowed = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    shadowed.update(names)
    shadowed.update(x.id for x in walk_tree(fn) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store))
    env = {}
    if given is not None:
        first = next((a.arg for a in fn.args.posonlyargs + fn.args.args if a.arg not in {"self", "cls"}), "")
        helper = getattr(current_project(), "response_inputs", {}).get(path, {}).get(fn.lineno)
        if not helper and first in given and (first in {"request", "req"} or not flask):
            requests.add(first)
        env.update(dict.fromkeys(given - requests, RAW))
    elif not flask:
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

    def loads_template(call):
        """`get_template()` of Django, whose templates escape values unless told otherwise."""
        owner, _, method = _path(call.func).partition(".")
        origin = ".".join(filter(None, (modules.get(owner, ""), method)))
        return owner not in shadowed and origin == "django.template.loader.get_template"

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
        if loads_template(call):
            typed[key] = "template"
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
        loaded = typed.get(name) == "template" or isinstance(base, ast.Call) and loads_template(base)
        if loaded and n.func.attr == "render":
            return not any(_unbox(value(x)) & TRUSTED for x in [*n.args, *(k.value for k in n.keywords)])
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

    def narrowed(test, outcome):
        """Values that passed a check keep nothing a browser would parse as markup."""
        return dict.fromkeys(proven(test, outcome, facts), 0)

    def assign(target, flags):
        if isinstance(target, ast.Name):
            env[target.id] = flags
        elif isinstance(target, ast.Starred):
            assign(target.value, flags)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                assign(t, flags)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            env[target.value.id] = env.get(target.value.id, 0) | _box(flags)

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
        for parent in walk_tree(fn):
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
            if name[0] == "self" and len(name) > 1:
                if name[1] == "kwargs":
                    return UNRESOLVED << _BOX
                name = name[1:] if name[1] == "request" else name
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
            return merge(
                flags if (flags := value(item)) & HTML else flags if key is None else _box(flags)
                for key, item in zip(n.keys, n.values)
            )
        if isinstance(n, ast.Subscript):
            selected = projection(n.value, n.slice)
            return _unbox(value(n.value)) if selected is None else selected
        if isinstance(n, ast.IfExp):
            old = env.copy()
            result = 0
            for branch, outcome in ((n.body, True), (n.orelse, False)):
                env.update(narrowed(n.test, outcome))
                result |= value(branch)
                env.clear()
                env.update(old)
            return result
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
            spread = [k.value for k in n.keywords if k.arg is None]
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
                return _unbox(value(n.func.value)) | merge(value(x) for x in n.args[1:])
            if name == "dict" and name not in shadowed:
                return merge(value(x) for x in [*n.args, *spread]) | merge(
                    _box(value(k.value)) for k in n.keywords if k.arg
                )
            if name in {"values", "items", "pop"} and isinstance(n.func, ast.Attribute):
                return _unbox(value(n.func.value))
            if name == "copy" and isinstance(n.func, ast.Attribute) and not args:
                return value(n.func.value)
            origin = modules.get(path_name, "")
            if name in {"render_template_string", "render_template"} or origin in _DJANGO_RENDER:
                result = _unbox(merge(value(x) for x in args[1:]))
                if (
                    name == "render_template_string"
                    and isinstance(first, ast.Constant)
                    and re.search(r"\|\s*safe\b|autoescape\s+false", str(first.value), re.I)
                ):
                    return result
                return result & TRUSTED
            if origin in {"django.utils.html.format_html", "django.utils.html.conditional_escape"}:
                return merge(value(x) for x in args) & TRUSTED
            if name in _MARK:
                return TRUSTED if merge(value(x) for x in args) else 0
            if name in {"escape", "int", "float", "bool", "len"}:
                if path_name in shadowed:
                    return merge(value(x) for x in args)
                return 0
            if name in {"str", "format", "format_map", "join"}:
                return _unbox(
                    merge(value(x) for x in args) | (value(n.func.value) if isinstance(n.func, ast.Attribute) else 0)
                )
            if name in _TEXT:
                return merge(value(x) for x in args) | (value(n.func.value) if isinstance(n.func, ast.Attribute) else 0)
            if name in {
                "jsonify",
                "redirect",
                "url_for",
                "send_file",
                "send_from_directory",
                "JSONResponse",
                "JsonResponse",
                "HttpResponseRedirect",
                "HttpResponsePermanentRedirect",
                "reverse",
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
            raw &= _TEXT_BITS | HTML
            return (raw if raw & HTML else UNRESOLVED) if raw else 0
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) or isinstance(n, (ast.FormattedValue, ast.JoinedStr)):
            return _unbox(merge(value(x) for x in ast.iter_child_nodes(n) if isinstance(x, ast.expr)))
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
                if isinstance(call.func, ast.Attribute) and call.func.attr in {"update", "setdefault"}:
                    key = _path(call.func.value)
                    if not key.endswith("headers"):
                        env[key] = (
                            env.get(key, 0)
                            | merge(_box(value(k.value)) for k in call.keywords if k.arg)
                            | merge(value(k.value) for k in call.keywords if not k.arg)
                            | merge(
                                _box(value(x)) if call.func.attr == "setdefault" else value(x) for x in call.args[-1:]
                            )
                        )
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
                    for pattern in walk_tree(case.pattern):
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
                ends = []
                for branch in paths:
                    env.clear()
                    env.update(start)
                    if isinstance(stmt, (ast.If, ast.While)):
                        env.update(narrowed(stmt.test, branch is stmt.body))
                    if isinstance(stmt, (ast.For, ast.AsyncFor)) and branch is stmt.body:
                        assign(stmt.target, _unbox(value(stmt.iter)))
                    block(branch, output)
                    if isinstance(stmt, ast.If) and stops(branch, facts):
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
    # Functions that call themselves would keep this syntax tree until the next full garbage collection.
    block = value = local_call = None  # noqa: F811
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

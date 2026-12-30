"""Index inter-module calls before scanning, so file order does not affect taint."""

import ast
import re
from contextlib import contextmanager
from pathlib import Path


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + "." + node.attr
    return ""


def _imports(tree):
    for n in ast.walk(tree):
        if isinstance(n, (ast.ImportFrom, ast.Import)):
            for a in n.names:
                if isinstance(n, ast.ImportFrom):
                    yield a.asname or a.name, (n.module or "", a.name, n.level)
                else:
                    yield a.asname or a.name.split(".")[0], (a.name, "", 0)


def _path_inputs(pattern):
    return {
        name
        for converter, name in re.findall(r"<(?:(\w+):)?(\w+)>", pattern)
        if converter not in {"int", "float", "uuid"}
    }


def _django_routes(callers, references, modules):
    routes = {}
    for file, tree in callers:
        imports = references[file]
        paths = {local for local, (mod, name, _) in imports.items() if mod == "django.urls" and name == "path"}
        if not paths:
            continue
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or _name(call.func) not in paths or len(call.args) < 2:
                continue
            route, view = call.args[:2]
            alias, _, attr = _name(view).partition(".")
            module, member, _ = imports.get(alias, ("", "", 0))
            target = modules.get(module) if module else file
            if target and isinstance(route, ast.Constant) and isinstance(route.value, str):
                routes.setdefault((target, attr or member or alias), set()).update(_path_inputs(route.value))
    return routes


def _route_bindings(file, tree, imports, modules, classes, routes, project):
    """Keep path, request and dependency bindings local to a single handler."""
    frameworks = {item[0].partition(".")[0] for item in imports.values()}
    params, instances = {}, {}
    apps = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            ctor = _name(stmt.value.func)
            alias = ctor.partition(".")[0]
            mod, symbol, _ = imports.get(alias, ("", "", 0))
            kind = symbol or ctor.rpartition(".")[2]
            if mod.partition(".")[0] in {"fastapi", "flask", "starlette"} and kind in {
                "FastAPI",
                "APIRouter",
                "Flask",
                "Blueprint",
                "Starlette",
            }:
                for t in stmt.targets:
                    apps[_name(t)] = mod.partition(".")[0]
    for handler in tree.body:
        if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = handler.args.posonlyargs + handler.args.args + handler.args.kwonlyargs
        if not args:
            continue
        names = {arg.arg for arg in args}
        inputs = set()
        deps = {}
        if "django" in frameworks and (file, handler.name) in routes:
            inputs.update(routes[file, handler.name] & names)
            inputs.add(args[0].arg)
        for dec in handler.decorator_list:
            if (
                not isinstance(dec, ast.Call)
                or not isinstance(dec.func, ast.Attribute)
                or dec.func.attr
                not in {"get", "post", "put", "patch", "delete", "route", "api_route", "options", "head"}
            ):
                continue
            framework = apps.get(_name(dec.func.value))
            if framework == "flask":
                route = dec.args[0] if dec.args else next((k.value for k in dec.keywords if k.arg == "rule"), None)
                if isinstance(route, ast.Constant) and isinstance(route.value, str):
                    inputs.update(_path_inputs(route.value) & names)
                continue
            if framework not in {"fastapi", "starlette"}:
                continue
            defaults = [None] * (len(handler.args.posonlyargs) + len(handler.args.args) - len(handler.args.defaults))
            defaults += handler.args.defaults + handler.args.kw_defaults
            for arg, default in zip(args, defaults):
                hint = arg.annotation
                markers = [default]
                if (
                    isinstance(hint, ast.Subscript)
                    and _name(hint.value).split(".")[-1] == "Annotated"
                    and isinstance(hint.slice, ast.Tuple)
                    and hint.slice.elts
                ):
                    markers.extend(hint.slice.elts[1:])
                    hint = hint.slice.elts[0]
                if any(
                    isinstance(m, ast.Call) and _name(m.func).split(".")[-1] in {"Depends", "Security"} for m in markers
                ):
                    module, sym, _ = imports.get(_name(hint), ("", "", 0))
                    key = modules.get(module), sym
                    if key in classes:
                        deps[arg.arg] = key
                elif _name(hint) not in {"int", "float", "bool", "Response", "BackgroundTasks"}:
                    inputs.add(arg.arg)
        if not inputs:
            continue
        nodes = []
        stack = list(handler.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            nodes.append(node)
            stack.extend(ast.iter_child_nodes(node))
        bindings = _bindings(nodes)

        def supplied(expr):
            return any(isinstance(n, ast.Name) and n.id in inputs for n in ast.walk(expr))

        for _ in range(12):
            before = len(inputs)
            for targets, expr in bindings:
                if supplied(expr):
                    inputs.update(targets)
            if len(inputs) == before:
                break
        else:
            project.boundaries.add(f"{file} {handler.lineno}행 · 인자 전달 분석 깊이 한도")
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            params[call] = inputs
            instances[call] = deps
            if (
                _name(call.func) in {"open", "io.open", "os.remove", "os.unlink"}
                and call.args
                and supplied(call.args[0])
            ):
                project.boundaries.add(f"{file} {call.lineno}행 · 요청 인자의 파일 접근 범위 확인 필요")
    return params, instances


def build(files, project, read):
    modules = {}
    definitions = {}
    classes = {}
    references = {}
    constants = {}
    models = set()
    summaries = {}
    helpers = {}
    callers = []
    remaining = 12_000_000
    for path, rel in files:
        bits = Path(rel).with_suffix("").parts
        if bits[-1] == "__init__":
            bits = bits[:-1]
        for i in range(max(0, len(bits) - 32), len(bits)):
            key = ".".join(bits[i:])
            modules[key] = rel if key not in modules else None
        text, _ = read(path)
        if not text:
            continue
        if len(text) > 1_000_000 or len(text) > remaining:
            project.boundaries.add(f"{rel} · 파일 간 분석 크기 한도")
            continue
        remaining -= len(text)
        try:
            tree = ast.parse(text)
        except (SyntaxError, RecursionError, TypeError, ValueError, OverflowError):
            continue
        imports = dict(_imports(tree))
        references[rel] = imports
        constants[rel] = _constants(tree)
        for fn in tree.body:
            if isinstance(fn, ast.ClassDef):
                key = rel, fn.name
                classes[key] = fn if key not in classes else None
            if isinstance(fn, ast.ClassDef) and any(_name(b).endswith(".Model") for b in fn.bases):
                models.add((rel, fn.name))
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                key = rel, fn.name
                definitions[key] = fn if key not in definitions else None
                helpers.setdefault(rel, {})[fn.name] = definitions[key]
        if any(n[0].partition(".")[0] in {"flask", "fastapi", "django", "starlette"} for n in imports.values()):
            callers.append((rel, tree))
    orm = {
        file: {alias for alias, (module, symbol, _) in refs.items() if (modules.get(module), symbol) in models}
        for file, refs in references.items()
    }
    project.python_models.update(orm)
    routes = _django_routes(callers, references, modules)
    pending = []
    for file, tree in callers:
        seeds = {"request"} | {k for k, v in references[file].items() if v[1] == "request"}
        pending.append((file, tree, seeds, 0, file))
    visited = set()

    def factory_class(key):
        fn = definitions.get(key)
        if not fn or fn.decorator_list or len(fn.body) > 64:
            return None
        local = {}
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                local[stmt.targets[0].id] = stmt.value
            elif isinstance(stmt, ast.Return):
                out = stmt.value
                if isinstance(out, ast.Name):
                    out = local.get(out.id)
                if isinstance(out, ast.Call) and isinstance(out.func, ast.Name) and (key[0], out.func.id) in classes:
                    return key[0], out.func.id
                break
            elif not isinstance(stmt, (ast.Expr, ast.Pass)):
                break
        return None

    while pending:
        file, node, tainted, depth, origin = pending.pop()
        imports = references.get(file, {})
        nodes = list(ast.walk(node))

        parameters, injected = (
            _route_bindings(file, node, imports, modules, classes, routes, project) if not depth else ({}, {})
        )

        def reaches(expr):
            return any(isinstance(x, ast.Name) and x.id in tainted for x in ast.walk(expr))

        # Comprehension bodies precede their generators in AST walk order.
        # Propagate to a fixed point, including destructuring and with bindings.
        propagate = _bindings(nodes)
        for _ in range(12):
            before = len(tainted)
            for names, source in propagate:
                if reaches(source):
                    tainted.update(names)
            if len(tainted) == before:
                break
        else:
            project.boundaries.add(f"{file} · 입력 전달 분석 깊이 한도")

        def imported_class(expr):
            if not isinstance(expr, ast.Call):
                return None
            alias, _, attr = _name(expr.func).partition(".")
            if alias not in imports:
                key = file, alias
                if not attr and key in classes:
                    return key
                return factory_class(key) if not attr else None
            module, symbol, _ = imports[alias]
            key = modules.get(module), attr or symbol
            return key if key in classes else factory_class(key)

        instances = {}
        for names, expr in propagate:
            key = imported_class(expr)
            if key:
                for alias in names:
                    instances[alias] = key if alias not in instances else (None, alias)

        for stmt in nodes:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Attribute) and (key := imported_class(stmt.value)):
                        instances[_name(target)] = key

        bound_methods = {}
        indexed = {}
        for stmt in nodes:
            if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1:
                continue
            name = _name(stmt.targets[0])
            if isinstance(stmt.value, (ast.List, ast.Tuple)):
                for index, entry in enumerate(stmt.value.elts):
                    if key := imported_class(entry):
                        indexed[name, index] = key
            if isinstance(stmt.value, ast.Attribute):
                key = instances.get(_name(stmt.value.value)) or imported_class(stmt.value.value)
                if key and name:
                    bound_methods[name] = (key, stmt.value.attr)
            if isinstance(stmt.targets[0], ast.Attribute) and _name(stmt.targets[0].value) in instances:
                if reaches(stmt.value):
                    project.boundaries.add(f"{file} {stmt.lineno}행 · 객체 속성 {name}의 이후 사용 위치 확인 필요")

        def plain_model(expr):
            if not isinstance(expr, ast.Call) or _name(expr.func) not in orm[file]:
                return False
            model = classes.get(imported_class(expr))
            if not model or model.decorator_list or expr.args or not expr.keywords:
                return False
            fields = {
                _name(s.targets[0])
                for s in model.body
                if isinstance(s, ast.Assign)
                and len(s.targets) == 1
                and isinstance(s.value, ast.Call)
                and _name(s.value.func).endswith(".Column")
            }
            return all(k.arg in fields for k in expr.keywords) and not any(
                isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) for s in model.body
            )

        entities = {
            name: imports[_name(expr.func)][0] for names, expr in propagate if plain_model(expr) for name in names
        }
        for row in nodes:
            if not isinstance(row, ast.Call):
                continue
            callee = _name(row.func)
            base, _, member = callee.partition(".")
            instance = None
            if isinstance(row.func, ast.Attribute):
                owner = row.func.value
                instance = (
                    injected.get(row, {}).get(_name(owner)) or instances.get(_name(owner)) or imported_class(owner)
                )
                if isinstance(owner, ast.Subscript) and isinstance(owner.slice, ast.Constant):
                    instance = indexed.get((_name(owner.value), owner.slice.value))
            method_name = row.func.attr if isinstance(row.func, ast.Attribute) else ""
            if callee in bound_methods:
                instance, method_name = bound_methods[callee]
            if not instance and base not in imports:
                continue
            if (base in orm[file] and _model_query(row)) or plain_model(row):
                continue
            if (
                member == "session.add"
                and base in imports
                and len(row.args) == 1
                and not row.keywords
                and entities.get(_name(row.args[0])) == imports[base][0]
                and imports[base][0]
            ):
                continue
            mod, symbol, level = imports.get(base, ("", "", 1))
            if (
                not instance
                and mod not in modules
                and not level
                and ".".join(filter(None, [mod, symbol])) not in modules
            ):
                continue

            def supplied(arg):
                return reaches(arg) or (
                    row in parameters
                    and any(isinstance(x, ast.Name) and x.id in parameters[row] for x in ast.walk(arg))
                )

            idx = [i for i, arg in enumerate(row.args) if supplied(arg)]
            keys = [k.arg for k in row.keywords if supplied(k.value)]
            if not idx and not keys:
                continue
            target = modules.get(mod)
            if member and symbol and ".".join(filter(None, [mod, symbol])) in modules:
                target = modules[".".join(filter(None, [mod, symbol]))]
            name = member or symbol
            fn = definitions.get((target, name))
            if instance:
                target, cls = instance
                group = classes.get(instance)
                name = cls + "." + method_name
                callee = name
                methods = (
                    [
                        m
                        for m in group.body
                        if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name == method_name
                    ]
                    if group and not group.bases and not group.decorator_list
                    else []
                )
                fn = methods[0] if len(methods) == 1 else None
            place = f"{file} {row.lineno}행 → {target or mod or '상대 모듈'} · {callee}"
            if not fn or fn.decorator_list or depth >= 5 or len(visited) >= 512:
                project.boundaries.add(place)
                continue
            args = fn.args.posonlyargs + fn.args.args
            if instance:
                args = args[1:]
            params = {args[i].arg for i in idx if i < len(args)} | {k for k in keys if k}
            if len(params) != len(idx) + len(keys) or any(isinstance(n, ast.Starred) for n in row.args):
                project.boundaries.add(place)
                continue
            key = (target, name, tuple(sorted(params)))
            project.python_inputs.setdefault(target, {}).setdefault(name, set()).update(params)
            project.origins.setdefault(target, []).append((fn.lineno, fn.end_lineno, place))
            if key not in summaries:
                try:
                    scope = constants[target]
                    if instance:
                        # Only literal attributes initialized by a plain constructor.
                        attrs = {}
                        init = [m for m in group.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"]
                        if len(init) == 1 and not init[0].decorator_list:
                            for statement in init[0].body:
                                if not (
                                    isinstance(statement, ast.Assign)
                                    and len(statement.targets) == 1
                                    and isinstance(statement.targets[0], ast.Attribute)
                                    and _name(statement.targets[0].value) == "self"
                                    and (
                                        isinstance(statement.value, ast.Constant)
                                        or isinstance(statement.value, (ast.List, ast.Tuple, ast.Dict))
                                        and all(
                                            isinstance(v, ast.Constant)
                                            for v in ast.iter_child_nodes(statement.value)
                                            if not isinstance(v, ast.expr_context)
                                        )
                                        and not (isinstance(statement.value, ast.Dict) and None in statement.value.keys)
                                    )
                                ):
                                    attrs.clear()
                                    break
                                attrs[_name(statement.targets[0])] = (
                                    "literal" if isinstance(statement.value, ast.Constant) else "table"
                                )
                        scope = ({**scope[0], **attrs}, *scope[1:])
                    summaries[key] = _summary(fn, params, scope, orm[target], helpers.get(target, {}))
                except RecursionError:
                    summaries[key] = "unknown"
            result = summaries[key]
            if result == "unknown":
                project.boundaries.add(place)
            elif result == "input":
                project.python_returns.setdefault(file, {})[(row.lineno, row.col_offset)] = (idx, keys)
            if key not in visited:
                visited.add(key)
                pending.append((target, fn, params, depth + 1, origin))


def _bindings(nodes):
    pairs = []
    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            expr = n.value
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            targets, expr = [n.target], n.iter
        elif isinstance(n, ast.withitem) and n.optional_vars:
            targets, expr = [n.optional_vars], n.context_expr
        else:
            continue
        if expr is not None:
            names = {
                a.id for t in targets for a in ast.walk(t) if isinstance(a, ast.Name) and isinstance(a.ctx, ast.Store)
            }
            if names:
                pairs.append((names, expr))
    return pairs


def _constants(tree):
    # Only single assignments of literals. A later write or method call can
    # invalidate a table even if it appears after the handler definition.
    from collections import Counter

    names = Counter(n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
    shadowed = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    shadowed.update(dict(_imports(tree)))
    for n in ast.walk(tree):
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store):
            shadowed.add(_name(n.value))
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr not in {"get", "items", "keys", "values"}
        ):
            shadowed.add(_name(n.func.value))
    facts = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1:
            name = _name(n.targets[0])
            if names[name] != 1 or name in shadowed:
                continue
            try:
                v = ast.literal_eval(n.value)
            except (ValueError, TypeError, RecursionError, OverflowError):
                continue
            facts[name] = "table" if isinstance(v, (dict, list, tuple, set)) else "literal"
    imports = {
        key: ".".join(filter(None, (mod, sym)))
        for key, (mod, sym, level) in _imports(tree)
        if not level and key not in names
    }
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.value, ast.Call):
            obj = _name(stmt.targets[0])
            if (
                names[obj] == 1
                and _name(stmt.value.func) == "re.compile"
                and imports.get("re") == "re"
                and stmt.value.args
                and isinstance(stmt.value.args[0], ast.Constant)
            ):
                facts[obj] = "regexp"
    for cls in tree.body:
        if (
            isinstance(cls, ast.ClassDef)
            and not cls.bases
            and not cls.keywords
            and cls.name not in names
            and len(cls.decorator_list) == 1
            and imports.get(_name(cls.decorator_list[0])) == "dataclasses.dataclass"
            and all(
                isinstance(a, ast.AnnAssign)
                and (a.value is None or isinstance(a.value, ast.Constant))
                and isinstance(a.target, ast.Name)
                for a in cls.body
            )
        ):
            facts[cls.name] = "record-class"
    return facts, shadowed | set(names), imports


def _model_query(n):
    member = _name(n.func).partition(".")[2]
    if member == "query.filter_by":
        return bool(n.keywords) and not n.args and all(k.arg for k in n.keywords)
    return (
        member == "query.filter"
        and bool(n.args)
        and not n.keywords
        and all(
            isinstance(a, ast.Compare)
            and isinstance(a.left, ast.Attribute)
            and len(a.ops) == 1
            and isinstance(a.ops[0], ast.Eq)
            for a in n.args
        )
    )


def _summary(fn, params, scope, orm, helpers, depth=0, budget=None):
    """Prove a limited body. A string transformation never sanitizes a value."""
    if budget is None:
        budget = [96]
    if depth > 5 or not budget[0]:
        return "unknown"
    budget[0] -= 1
    constants, blocked, imports = scope
    nested = {}
    values = dict(constants)
    for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs:
        values[a.arg] = "input" if a.arg in params else "unknown"
    if any(
        isinstance(
            n,
            (
                ast.Lambda,
                ast.NamedExpr,
                ast.AugAssign,
                ast.While,
                ast.Match,
                ast.Import,
                ast.ImportFrom,
                ast.Global,
                ast.Nonlocal,
                ast.ClassDef,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
            ),
        )
        for stmt in fn.body
        for n in ast.walk(stmt)
    ):
        return "unknown"

    def combine(kinds):
        if "unknown" in kinds:
            return "unknown"
        return "input" if "input" in kinds else "known"

    @contextmanager
    def row_scope(name):
        saved = values.get(name)
        values[name] = "row"
        try:
            yield
        finally:
            if saved is None:
                values.pop(name)
            else:
                values[name] = saved

    def row_generator(n):
        if isinstance(n, ast.ListComp) and len(n.generators) == 1:
            gen = n.generators[0]
            if isinstance(gen.target, ast.Name) and kind(gen.iter) in {"table", "rows"}:
                return gen
        return None

    def pairs(n):
        if isinstance(n, (ast.ListComp, ast.DictComp)) and len(n.generators) == 1:
            gen = n.generators[0]
            if (
                isinstance(gen.target, ast.Tuple)
                and len(gen.target.elts) == 2
                and all(isinstance(x, ast.Name) for x in gen.target.elts)
            ):
                source = kind(gen.iter)
                if source in {"enumerated", "frequency"}:
                    return gen, source

    @contextmanager
    def pair_scope(gen, source):
        first, second = (x.id for x in gen.target.elts)
        with row_scope(first), row_scope(second):
            values[first], values[second] = ("known", "known") if source == "enumerated" else ("input", "known")
            yield

    def kind(n):
        if isinstance(n, ast.Attribute) and _name(n) in values:
            return values[_name(n)]
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and values.get(n.value.id) == "record":
            return "input"
        if pair := pairs(n):
            with pair_scope(*pair):
                return combine([kind(n.key), kind(n.value)]) if isinstance(n, ast.DictComp) else kind(n.elt)
        if isinstance(n, ast.Constant):
            return "literal"
        if isinstance(n, ast.Name):
            return values.get(n.id, "unknown")
        if isinstance(n, ast.Dict):
            k = combine([kind(x) for x in (*n.keys, *n.values)])
            return "table" if k == "known" else k
        if isinstance(n, ast.Attribute) and _name(n.value) in orm:
            return "column"
        if isinstance(n, ast.Attribute) and kind(n.value) == "entity":
            return "known" if n.attr == "id" else "input"
        if isinstance(n, ast.Attribute) and kind(n.value) == "row":
            return "known"
        if isinstance(n, ast.Subscript):
            base = kind(n.value)
            if base in {"table", "row", "rows"} and kind(n.slice) != "unknown":
                return "known"
            if base == "input":
                return base
        if isinstance(n, ast.IfExp):
            return combine([kind(n.body), kind(n.orelse)])
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            k = combine([kind(x) for x in n.elts])
            return "table" if k == "known" else k
        if isinstance(n, (ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.JoinedStr, ast.FormattedValue)):
            return combine([kind(x) for x in ast.iter_child_nodes(n) if isinstance(x, ast.expr)])
        if isinstance(n, ast.Compare):
            return "known"
        if gen := row_generator(n):
            with row_scope(gen.target.id):
                return kind(n.elt)
        if isinstance(n, ast.Call):
            name = _name(n.func)
            method = n.func.attr if isinstance(n.func, ast.Attribute) else ""
            args = [*n.args, *(k.value for k in n.keywords)]
            types = [kind(a) for a in args]
            if "unknown" in types or any(not k.arg for k in n.keywords):
                return "unknown"
            if (
                name in {"str", "int", "float", "bool", "len", "list", "tuple", "min", "max", "sum", "sorted"}
                and name not in blocked
                and name not in values
                and types
            ):
                return combine(types) if name in {"str", "list", "tuple", "min", "max", "sum", "sorted"} else "known"
            base, _, rest = name.partition(".")
            standard = ".".join(filter(None, (imports.get(base, ""), rest)))
            if base in imports and base not in values:
                if standard == "dataclasses.asdict" and types == ["record"]:
                    return "input"
                if standard == "sqlite3.connect" and types == ["literal"]:
                    return "connection"
                if standard in {
                    "re.match",
                    "re.fullmatch",
                    "re.search",
                    "datetime.datetime.strptime",
                    "datetime.date.fromisoformat",
                    "datetime.datetime.fromisoformat",
                }:
                    return "known"
                if standard in {"json.loads", "json.dumps", "re.sub", "re.findall"}:
                    return combine(types)
            if values.get(name) == "record-class" and types:
                return "record"
            if standard == "collections.Counter" and base not in values and len(types) == 1:
                return "counter"
            if name == "enumerate" and name not in blocked and name not in values and types == ["table"]:
                return "enumerated"
            helper = helpers.get(name)
            if helper and not helper.decorator_list and name not in values and not n.keywords:
                argspec = helper.args.posonlyargs + helper.args.args
                if len(argspec) == len(types) and not helper.args.vararg and not helper.args.kwarg:
                    inputs = frozenset(p.arg for p, t in zip(argspec, types) if t == "input")
                    key = name, inputs
                    if key not in nested:
                        nested[key] = _summary(helper, inputs, scope, orm, helpers, depth + 1, budget)
                    return nested[key]
            if name in orm and n.keywords and not n.args and all(k.arg for k in n.keywords):
                return "entity"
            if (
                rest == "session.add"
                and base in imports
                and types == ["entity"]
                and any(imports.get(k, "").rpartition(".")[0] == imports[base].rpartition(".")[0] for k in orm)
            ):
                return "known"
            if not method:
                return "unknown"
            if method in {"execute", "executemany"} and len(types) == 2 and types[0] == "literal":
                return "rows"
            if name.partition(".")[0] in orm and _model_query(n):
                return "rows"
            owner = kind(n.func.value)
            if owner == "counter" and method == "most_common" and types in ([], ["literal"]):
                return "frequency"
            if (
                owner in {"known", "literal", "row", "input"}
                and method in {"startswith", "endswith"}
                and len(types) == 1
            ):
                return "known"
            if owner == "connection" and method == "close" and not types:
                return "known"
            if (
                owner == "known"
                and method == "strftime"
                and types == ["literal"]
                and isinstance(n.func.value, ast.Call)
            ):
                module, _, attr = _name(n.func.value.func).partition(".")
                if imports.get(module, "") + "." + attr in {
                    "datetime.date.fromisoformat",
                    "datetime.datetime.fromisoformat",
                    "datetime.datetime.strptime",
                }:
                    return "known"
            if owner == "connection" and method == "cursor" and not types:
                return "cursor"
            if owner == "cursor" and method in {"fetchall", "fetchone", "fetchmany"} and not types:
                return "row" if method == "fetchone" else "rows"
            if (
                owner in {"literal", "input", "known"}
                and method in {"isdigit", "isnumeric", "isdecimal", "isalpha", "isalnum"}
                and not types
            ):
                return "known"
            if owner == "regexp" and method in {"fullmatch", "search", "match"}:
                return "known"
            if owner == "column" and method in {"asc", "desc"} and not types:
                return "column"
            if owner == "column" and method in {"contains", "startswith", "endswith"} and len(types) == 1:
                return "known"
            if (
                owner == "rows"
                and method in {"order_by", "limit", "offset"}
                and all(t in {"literal", "column", "known"} for t in types)
            ):
                return "rows"
            if owner == "rows" and method in {"first", "fetchone", "fetchall", "fetchmany", "all"}:
                return "row" if method in {"first", "fetchone"} else "rows"
            if owner == "table" and method == "get" and types:
                return combine(types[1:])
            if owner == "table" and method == "append" and len(types) == 1 and types[0] in {"known", "literal", "row"}:
                return "known"
            if owner in {"literal", "input", "known"} and method in {
                "strip",
                "lstrip",
                "rstrip",
                "lower",
                "upper",
                "casefold",
                "replace",
                "split",
                "join",
                "title",
                "capitalize",
            }:
                return combine([owner, *types])
        return "unknown"

    # Track possible input separately from known result types. A loop variable
    # can be an input even when its element type is not known.
    potential = set(params)
    bindings = _bindings(ast.walk(fn))
    for _ in range(12):
        before = len(potential)
        for names, expr in bindings:
            if any(isinstance(a, ast.Name) and a.id in potential for a in ast.walk(expr)):
                potential.update(names)
        if len(potential) == before:
            break
    else:
        return "unknown"

    def statements(node):
        yield node
        if pair := pairs(node):
            gen, source = pair
            yield from statements(gen.iter)
            with pair_scope(gen, source):
                for cond in gen.ifs:
                    yield from statements(cond)
                if isinstance(node, ast.DictComp):
                    yield from statements(node.key)
                    yield from statements(node.value)
                else:
                    yield from statements(node.elt)
            return
        # The iterable sees the enclosing scope. Filters and the projection
        # see the local row, including during the second pass over calls.
        if gen := row_generator(node):
            yield from statements(gen.iter)
            with row_scope(gen.target.id):
                for cond in gen.ifs:
                    yield from statements(cond)
                yield from statements(node.elt)
            return
        for child in ast.iter_child_nodes(node):
            yield from statements(child)

    returns = []
    for stmt in fn.body:
        for n in statements(stmt):
            if isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
                expr = n.context_expr
                if isinstance(expr, ast.Call):
                    root, _, attr = _name(expr.func).partition(".")
                    if (
                        imports.get(root) == "sqlite3"
                        and attr == "connect"
                        and root not in values
                        and expr.args
                        and isinstance(expr.args[0], ast.Constant)
                    ):
                        values[n.optional_vars.id] = "connection"
            if isinstance(n, (ast.Assign, ast.AnnAssign)):
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if not isinstance(t, ast.Name):
                        return "unknown"
                    k = kind(n.value)
                    if t.id in values and values[t.id] != k:
                        k = combine([values[t.id], k])
                        if k == "unknown":
                            return "unknown"
                    values[t.id] = k
            if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and kind(n.iter) in {"table", "rows"}:
                values[n.target.id] = "row"
            if isinstance(n, ast.Return) and n.value:
                returns.append(kind(n.value))
            if (
                isinstance(n, ast.Call)
                and kind(n) == "unknown"
                and any(isinstance(x, ast.Name) and x.id in potential for x in ast.walk(n))
            ):
                return "unknown"
    return combine(returns)

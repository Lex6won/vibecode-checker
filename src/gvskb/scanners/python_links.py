"""Index inter-module calls before scanning, so file order does not affect taint."""

import ast
from contextlib import contextmanager

from ._ast_walk import walk_tree
from .python_routes import WEB, Flow, Modules, Routes


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + "." + node.attr
    return ""


def _imports(tree):
    for n in walk_tree(tree):
        if isinstance(n, (ast.ImportFrom, ast.Import)):
            for a in n.names:
                if isinstance(n, ast.ImportFrom):
                    yield a.asname or a.name, (n.module or "", a.name, n.level)
                else:
                    yield a.asname or a.name.split(".")[0], (a.name, "", 0)


# Application attributes that hold objects by name, such as `app.extensions["mail"]`.
_REGISTRIES = {"extensions", "config", "state"}


class _Objects:
    """Which project classes an expression may produce, through names, factories and containers."""

    def __init__(self, modules, trees, classes):
        self.modules, self.trees, self.classes = modules, trees, classes
        self.names, self.functions = {}, {}
        self.attributes = {}
        self.stores = {}
        for file, tree in trees.items():
            table = self.names[file] = {}
            for names, expr in _bindings(walk_tree(tree)):
                for name in names:
                    table.setdefault(name, []).append(expr)
            for node in walk_tree(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions.setdefault((file, node.name), []).append(node)
                for store, key, value in _stored(node):
                    owner = next(
                        (
                            (file, c.name)
                            for c in tree.body
                            if isinstance(c, ast.ClassDef) and c.lineno <= node.lineno <= c.end_lineno
                        ),
                        None,
                    )
                    self.stores.setdefault(store, []).append((file, key, value, owner))
                if isinstance(node, ast.Assign):
                    for t in node.targets:
                        if isinstance(t, ast.Subscript) and _name(t.value):
                            table.setdefault(_name(t.value) + "[]", []).append(node.value)
                        elif isinstance(t, ast.Attribute) and _name(t.value) != "self":
                            self.attributes.setdefault(t.attr, []).append((file, node.value))

    def _key(self, file, node):
        """The text of a key written here or in a constant. None if it is not fixed."""
        if isinstance(node, ast.Constant):
            return node.value
        name = _name(node)
        known, target, symbol = self.modules.locate(file, name) if name else (False, None, "")
        if not known:
            target, symbol = file, name
        values = self.names.get(target, {}).get(symbol, ())
        return values[0].value if len(values) == 1 and isinstance(values[0], ast.Constant) else None

    def _registered(self, file, node, key, seen):
        """Project objects that some file stored under this key of an application registry."""
        if isinstance(node, ast.Name):
            bound = self.names[file].get(node.id, ())
            node = bound[0] if len(bound) == 1 else node
        store = node.attr if isinstance(node, ast.Attribute) else ""
        found, wanted = set(), self._key(file, key)
        for where, name, value, owner in self.stores.get(store, ())[:64]:
            stored = self._key(where, name)
            if wanted is None or stored is None or stored == wanted:
                found |= self.of(where, value, owner, seen)
        return found

    def of(self, file, expr, owner=None, seen=frozenset()):
        """Pairs of (is an instance, class key). An empty set means data or a library object."""
        mark = file, id(expr), owner
        if expr is None or mark in seen or len(seen) > 24:
            return set()
        seen = seen | {mark}

        def sub(node, where=file, cls=owner):
            return self.of(where, node, cls, seen)

        def union(nodes, where=file, cls=owner):
            return set().union(*(sub(n, where, cls) for n in nodes))

        if isinstance(expr, (ast.Await, ast.Starred, ast.NamedExpr)):
            return sub(expr.value)
        if isinstance(expr, ast.IfExp):
            return sub(expr.body) | sub(expr.orelse)
        if isinstance(expr, ast.BoolOp):
            return union(expr.values)
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return union(expr.elts)
        if isinstance(expr, ast.Dict):
            return union(expr.values)
        if isinstance(expr, ast.Subscript):
            found = sub(expr.value)
            if name := _name(expr.value):
                found |= union(self.names[file].get(name + "[]", ()))
            return found or self._registered(file, expr.value, expr.slice, seen)
        if isinstance(expr, ast.Name) and owner and expr.id in {"self", "cls"}:
            return {(expr.id == "self", owner)}
        if isinstance(expr, (ast.Name, ast.Attribute)):
            name = _name(expr)
            known, target, symbol = self.modules.locate(file, name) if name else (False, None, "")
            if known and target:
                if (target, symbol) in self.classes:
                    return {(False, (target, symbol))}
                if target != file or isinstance(expr, ast.Name):
                    if symbol and "." not in symbol:
                        return union(self.names.get(target, {}).get(symbol, ()), target, None)
            if not isinstance(expr, ast.Attribute):
                return set()
            found = set()
            for _, key in sub(expr.value):
                cls = self.classes.get(key)
                for node in walk_tree(cls) if cls else ():
                    if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                        for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                            if _name(t) in {"self." + expr.attr, expr.attr}:
                                found |= sub(node.value, key[0], key)
            if not found and _name(expr.value).split(".")[-1] in {"g", "app", "current_app", "state", "extensions"}:
                for where, value in self.attributes.get(expr.attr, ())[:16]:
                    found |= sub(value, where, None)
            return found
        if isinstance(expr, ast.Call):
            func = expr.func
            if isinstance(func, ast.Attribute):
                found = set()
                receivers = sub(func.value)
                for _, key in receivers:
                    cls = self.classes.get(key)
                    for m in cls.body if cls else ():
                        if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name == func.attr:
                            found |= self._returned(key[0], m, key, seen)
                if found:
                    return found
                if func.attr in {"get", "pop", "setdefault"} and receivers:
                    # A table of project objects, or an object that hides one.
                    name = _name(func.value)
                    table = self.names[file].get(name, [])
                    if any(isinstance(x, (ast.Dict, ast.List, ast.Tuple)) for x in table):
                        return receivers
                if func.attr in {"get", "pop"} and _name(func.value):
                    found = union(self.names[file].get(_name(func.value) + "[]", ()))
                    if not found and expr.args:
                        found = self._registered(file, func.value, expr.args[0], seen)
                    if found:
                        return found
            classes = {(True, key) for made, key in sub(func) if not made}
            if classes:
                return classes
            name = _name(func)
            known, target, symbol = self.modules.locate(file, name) if name else (False, None, "")
            if known and target:
                for fn in self.functions.get((target, symbol), ()):
                    classes |= self._returned(target, fn, None, seen)
            return classes
        return set()

    def _returned(self, file, fn, owner, seen):
        found = set()
        stack = list(fn.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, (ast.Return, ast.Yield)) and node.value is not None:
                found |= self.of(file, node.value, owner, seen)
            stack.extend(ast.iter_child_nodes(node))
        return found


def _stored(node):
    """(registry, key, value) for each object that a statement puts into an application registry."""
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute) and t.value.attr in _REGISTRIES:
                yield t.value.attr, t.slice, node.value
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return
    table = node.func.value
    if not isinstance(table, ast.Attribute) or table.attr not in _REGISTRIES:
        return
    if node.func.attr == "setdefault" and len(node.args) == 2:
        yield table.attr, node.args[0], node.args[1]
    elif node.func.attr == "update":
        for item in node.args:
            if isinstance(item, ast.Dict):
                yield from ((table.attr, k, v) for k, v in zip(item.keys, item.values) if k is not None)
        yield from ((table.attr, ast.Constant(k.arg), k.value) for k in node.keywords if k.arg)


def _attributes(cls):
    """What each constructor attribute holds. Unknown ones are left out one by one."""
    init = [m for m in cls.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"]
    if len(init) != 1 or init[0].decorator_list:
        return {}
    found, lost = {}, set()
    for method in cls.body:
        for node in walk_tree(method):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                name = _name(node)
                if name in found or method is not init[0]:
                    lost.add(name)
                found.setdefault(name, None)
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                lost.add(_name(node.value))
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr not in {"get", "items", "keys", "values", "count"}:
                    lost.add(_name(func.value))
                # Passing the object or a table on lets other code change it.
                for arg in [*node.args, *(k.value for k in node.keywords)]:
                    if isinstance(arg, ast.Name) and arg.id == "self":
                        return {}
                    if method is init[0]:
                        lost.add(_name(arg))
    kinds = {}
    for stmt in init[0].body:
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
            continue
        value = stmt.value
        for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
            name = _name(target)
            if not name.startswith("self.") or name in lost:
                continue
            if isinstance(value, ast.Constant):
                kinds[name] = "literal"
            elif isinstance(value, (ast.List, ast.Tuple, ast.Dict, ast.Set)):
                try:
                    ast.literal_eval(value)
                except (ValueError, TypeError, RecursionError, SyntaxError):
                    continue
                kinds[name] = "table"
    return kinds


def _field_calls(nodes, file, instances, classes, reaches, project):
    for owner in nodes:
        if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fields = {}
        for stmt in owner.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                lhs = stmt.targets[0]
                if isinstance(lhs, ast.Attribute) and isinstance(lhs.value, ast.Name):
                    key = lhs.value.id, lhs.attr
                    if reaches(stmt.value):
                        fields[key] = stmt.lineno
                    else:
                        fields.pop(key, None)
                    continue
                fields.clear()
            if not fields:
                continue
            call = getattr(stmt, "value", None)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
                receiver = _name(call.func.value)
                cls = classes.get(instances.get(receiver))
                if cls and not cls.bases and not cls.decorator_list:
                    methods = [m for m in cls.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                               and m.name == call.func.attr and not m.decorator_list and m.args.args]
                    if len(methods) == 1:
                        method = methods[0]
                        target, class_name = instances[receiver]
                        name = f"{class_name}.{method.name}"
                        for (obj, field), line in fields.items():
                            if obj == receiver:
                                inputs = project.python_inputs.setdefault(target, {}).setdefault(name, set())
                                inputs.add(f"{method.args.args[0].arg}.{field}")
                                place = f"{file} {line}행 · {obj}.{field} → {name}"
                                project.origins.setdefault(target, []).append((method.lineno, method.end_lineno, place))
            fields.clear()


def build(files, project, read):
    modules = Modules()
    trees = {}
    definitions = {}
    classes = {}
    references = {}
    constants = {}
    models = set()
    summaries = {}
    policies = {}
    helpers = {}
    callers = []
    remaining = 12_000_000
    for path, rel in files:
        modules.add(rel)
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
        references[rel] = modules.refs[rel] = imports
        trees[rel] = tree
        modules.defs[rel] = _defined(tree)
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
    nothing = frozenset()  # Shared by every file that uses no model.
    orm = {
        file: {alias for alias in refs if modules.locate(file, alias)[1:] in models} if models else nothing
        for file, refs in references.items()
    }
    project.python_models.update(orm)
    routes = Routes(modules, trees, classes, definitions)
    for rel, tree in trees.items():
        if rel in routes.files or any(n[0].partition(".")[0] in WEB for n in references[rel].values()):
            callers.append((rel, tree))
    for rel, name, names in routes.supplied():
        project.python_inputs.setdefault(rel, {}).setdefault(name, set()).update(names)
    objects = None
    pending = []
    for file, tree in callers:
        seeds = {"request"} | {k for k, v in references[file].items() if v[1] == "request"}
        pending.append((file, tree, seeds, 0, file, False))
    visited = set()
    local_seen = set()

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
        file, node, tainted, depth, origin, local = pending.pop()
        imports = references.get(file, {})
        nodes = list(walk_tree(node))

        # Values of route arguments at each call, followed in statement order.
        parameters, injected, narrowed = {}, {}, set()
        flows = []
        try:
            if not depth:
                known = project.python_handlers.setdefault(file, {})
                for fn, inputs, sources in routes.handlers(file):
                    known[fn.lineno] = inputs - routes.words.get((file, fn.lineno), set())
                    flows.append((fn, Flow(fn, inputs, routes.context(file)), sources))
                narrowed = _narrowed(node, file, routes)
            elif local:
                flows.append((node, Flow(node, tainted, routes.context(file)), {}))
        except RecursionError:
            project.boundaries.add(f"{file} · 인자 전달 분석 깊이 한도")
        for fn, flow, sources in flows:
            for call, state in flow.calls.items():
                if state:
                    parameters[call] = (flow, state)
                if sources:
                    injected[call] = sources
            for call in flow.opened(modules, file):
                project.value_boundaries.add(f"{file} {call.lineno}행 · 파일 접근 범위 확인")

        def reaches(expr):
            return any(
                isinstance(x, ast.Name)
                and x.id in tainted
                or not depth
                and isinstance(x, ast.Attribute)
                and x.attr in {"request", "kwargs"}
                and isinstance(x.value, ast.Name)
                and x.value.id == "self"
                and x not in narrowed
                for x in walk_tree(expr)
            )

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
            name = _name(expr.func)
            known, target, symbol = modules.locate(file, name) if name else (False, None, "")
            if not known or not target:
                return None
            key = target, symbol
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

        # A direct field write followed by a method call in the same block
        # supplies only that field, not all attributes on the instance.
        if not depth and instances:
            _field_calls(nodes, file, instances, classes, reaches, project)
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
                    project.value_boundaries.add(f"{file} {stmt.lineno}행 · 객체 속성 {name}")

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

            def supplied(arg):
                if reaches(arg):
                    return True
                flow, state = parameters.get(row, (None, None))
                return bool(state) and bool(flow.level(arg, state))

            idx = [i for i, arg in enumerate(row.args) if supplied(arg)]
            keys = [k.arg for k in row.keywords if supplied(k.value)]
            if not idx and not keys:
                continue
            base, _, member = callee.partition(".")
            instance = None
            if isinstance(row.func, ast.Attribute):
                owner = row.func.value
                instance = instances.get(_name(owner)) or imported_class(owner)
                if isinstance(owner, ast.Subscript) and isinstance(owner.slice, ast.Constant):
                    instance = indexed.get((_name(owner.value), owner.slice.value))
            method_name = row.func.attr if isinstance(row.func, ast.Attribute) else ""
            if callee in bound_methods:
                instance, method_name = bound_methods[callee]
            if (base in orm[file] and _model_query(row)) or plain_model(row):
                continue
            uncertain = False
            if not instance and isinstance(row.func, ast.Attribute):
                if objects is None:
                    objects = _Objects(modules, trees, classes)
                source, hint = injected.get(row, {}).get(_name(row.func.value), (None, None))
                if source is not None:
                    # FastAPI calls the dependency, so follow what it builds.
                    made = objects.of(file, ast.Call(func=source, args=[], keywords=[]))
                    made = made or {(True, key) for new, key in objects.of(file, hint) if not new}
                else:
                    made = objects.of(file, row.func.value)
                if len(made) == 1 and next(iter(made))[0]:
                    instance = next(iter(made))[1]
                elif made:
                    uncertain = True
            if uncertain:
                project.boundaries.add(f"{file} {row.lineno}행 → {next(iter(made))[1][0]} · {callee or method_name}")
                continue
            if not instance and base not in imports:
                helper = definitions.get((file, callee))
                if helper and not helper.decorator_list:
                    args = helper.args.posonlyargs + helper.args.args
                    params = {args[i].arg for i in idx if i < len(args)} | {k for k in keys if k}
                    key = (file, callee, tuple(sorted(params)))
                    if params and key not in local_seen and len(local_seen) < 4096:
                        local_seen.add(key)
                        pending.append((file, helper, params, max(depth, 1), origin, True))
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
            mod = imports.get(base, ("", "", 1))[0]
            known, target, name = modules.locate(file, callee) if not instance else (True, None, "")
            if not known:
                continue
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
            if not instance and any(isinstance(term, ast.Call) and _name(term.func).split(".")[-1] in {
                "HTMLResponse", "HttpResponse"
            } for term in walk_tree(fn)):
                project.response_inputs.setdefault(target, {}).setdefault(fn.lineno, set()).update(params)
            if key not in summaries:
                try:
                    scope = constants[target]
                    if instance:
                        attrs = _attributes(group)
                        scope = ({**scope[0], **attrs}, *scope[1:])
                    summaries[key] = _summary(fn, params, scope, orm[target], helpers.get(target, {}))
                except RecursionError:
                    summaries[key] = "unknown"
            result = summaries[key]
            if not instance and len(args) == 1 and len(row.args) == 1 and not row.keywords:
                from .policy_checks import Policies

                if target not in policies:
                    policies[target] = Policies(trees[target])
                policy = policies[target].helper(fn)
                if policy is not None:
                    project.python_policies.setdefault(file, {})[(row.lineno, row.col_offset)] = policy
            if result == "unknown":
                project.boundaries.add(place)
            elif result == "input":
                project.python_returns.setdefault(file, {})[(row.lineno, row.col_offset)] = (idx, keys)
            if key not in visited:
                visited.add(key)
                pending.append((target, fn, params, depth + 1, origin, False))


def _defined(tree):
    """Names a module creates itself, as opposed to names it only imports."""
    names = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(stmt.name)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            for t in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                names.update(x.id for x in walk_tree(t) if isinstance(x, ast.Name))
    return names


def _narrowed(tree, file, routes):
    """`self.kwargs["id"]` nodes whose route only allows a number or an id."""
    found = set()
    for cls in walk_tree(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        closed = routes.closed_kwargs(file, cls.name)
        for n in walk_tree(cls) if closed else ():
            key = n.slice if isinstance(n, ast.Subscript) else n.args[0] if isinstance(n, ast.Call) and n.args else None
            owner = n.value if isinstance(n, ast.Subscript) else getattr(getattr(n, "func", None), "value", None)
            if isinstance(key, ast.Constant) and key.value in closed and _name(owner) == "self.kwargs":
                found.add(owner)
    return found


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
                a.id for t in targets for a in walk_tree(t) if isinstance(a, ast.Name) and isinstance(a.ctx, ast.Store)
            }
            if names:
                pairs.append((names, expr))
    return pairs


def _constants(tree):
    # Only single assignments of literals. A later write or method call can
    # invalidate a table even if it appears after the handler definition.
    from collections import Counter

    names = Counter(n.id for n in walk_tree(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
    shadowed = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    shadowed.update(dict(_imports(tree)))
    for n in walk_tree(tree):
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
        for n in walk_tree(stmt)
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
    bindings = _bindings(walk_tree(fn))
    for _ in range(12):
        before = len(potential)
        for names, expr in bindings:
            if any(isinstance(a, ast.Name) and a.id in potential for a in walk_tree(expr)):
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
                and any(isinstance(x, ast.Name) and x.id in potential for x in walk_tree(n))
            ):
                return "unknown"
    return combine(returns)

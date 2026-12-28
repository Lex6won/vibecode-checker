"""Index inter-module calls before scanning, so file order does not affect taint."""

import ast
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


def build(files, project, read):
    modules = {}
    definitions = {}
    references = {}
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
        for fn in tree.body:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                key = rel, fn.name
                definitions[key] = fn if key not in definitions else None
        if any(n[0] in {"flask", "fastapi", "django", "starlette"} for n in imports.values()):
            callers.append((rel, tree))
    pending = []
    for file, tree in callers:
        seeds = {"request"} | {k for k, v in references[file].items() if v[1] == "request"}
        pending.append((file, tree, seeds, 0, file))
    visited = set()
    while pending:
        file, node, tainted, depth, origin = pending.pop()
        imports = references.get(file, {})
        nodes = list(ast.walk(node))

        def reaches(expr):
            return any(isinstance(x, ast.Name) and x.id in tainted for x in ast.walk(expr))

        for row in nodes:
            if isinstance(row, (ast.Assign, ast.AnnAssign)) and row.value and reaches(row.value):
                tainted.update(_name(t) for t in (row.targets if isinstance(row, ast.Assign) else [row.target]))
        for row in nodes:
            if not isinstance(row, ast.Call):
                continue
            callee = _name(row.func)
            base, _, member = callee.partition(".")
            if base not in imports:
                continue
            mod, symbol, level = imports[base]
            if mod not in modules and not level and ".".join(filter(None, [mod, symbol])) not in modules:
                continue
            idx = [i for i, arg in enumerate(row.args) if reaches(arg)]
            keys = [k.arg for k in row.keywords if reaches(k.value)]
            if not idx and not keys:
                continue
            target = modules.get(mod)
            if member and symbol and ".".join(filter(None, [mod, symbol])) in modules:
                target = modules[".".join(filter(None, [mod, symbol]))]
            name = member or symbol
            fn = definitions.get((target, name))
            place = f"{file} {row.lineno}행 → {target or mod or '상대 모듈'} · {callee}"
            if not fn or fn.decorator_list or depth >= 5 or len(visited) >= 512:
                project.boundaries.add(place)
                continue
            args = fn.args.posonlyargs + fn.args.args
            params = {args[i].arg for i in idx if i < len(args)} | {k for k in keys if k}
            if len(params) != len(idx) + len(keys) or any(isinstance(n, ast.Starred) for n in row.args):
                project.boundaries.add(place)
                continue
            key = (target, name, tuple(sorted(params)))
            project.python_inputs.setdefault(target, {}).setdefault(name, set()).update(params)
            project.origins.setdefault(target, []).append((fn.lineno, fn.end_lineno, place))
            if key in visited:
                continue
            visited.add(key)
            # A function that hands input to an unknown operation, or returns it
            # untyped across the module boundary, still needs human review.
            if not closed(fn, params, references.get(target, {}), modules):
                project.boundaries.add(place)
            pending.append((target, fn, params, depth + 1, origin))


def closed(fn, params, imports, modules):
    from .ast_scanner import _expr_builds_dynamic_sql

    values = {p: "input" for p in params}

    def classify(n):
        if isinstance(n, ast.Constant):
            return "known"
        if isinstance(n, ast.Name):
            return values.get(n.id, "unknown")
        if isinstance(n, ast.IfExp):
            return "known" if classify(n.body) == classify(n.orelse) == "known" else "unknown"
        if isinstance(n, ast.Call):
            name = _name(n.func)
            if name in {"int", "float", "bool", "len"} and name not in imports and name not in values and n.args:
                return "known"
            if isinstance(n.func, ast.Attribute) and n.func.attr in {"fetchall", "fetchone", "fetchmany"}:
                return classify(n.func.value)
            if name.endswith((".execute", ".executemany")) and n.args:
                if isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and len(n.args) > 1:
                    return "bound"
                if _expr_builds_dynamic_sql(n.args[0], set(params)):
                    return "sink"
            if name in imports and imports[name][0] in modules:
                return "linked"
        if isinstance(n, (ast.BinOp, ast.UnaryOp, ast.Compare)):
            fields = [a for a in ast.iter_child_nodes(n) if isinstance(a, ast.expr)]
            if fields and all(classify(x) == "known" for x in fields):
                return "known"
        return "unknown"

    for stmt in ast.walk(fn):
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                values[_name(t)] = classify(stmt.value)
        if isinstance(stmt, ast.Return) and stmt.value and classify(stmt.value) in ("unknown", "input"):
            return False
        if isinstance(stmt, ast.Call) and any(isinstance(x, ast.Name) and x.id in params for x in ast.walk(stmt)):
            if classify(stmt) == "unknown" and _name(stmt.func) not in {"str"}:
                return False
    return True

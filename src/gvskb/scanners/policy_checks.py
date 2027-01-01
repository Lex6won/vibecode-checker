"""Require a successful membership check on every path to a web destination."""

import ast
from collections import defaultdict

from ._ast_walk import walk_tree
from .value_checks import Facts, _strings, stops


def _body_nodes(fn):
    # The same identifier inside a comprehension or closure is a different binding.
    stack = list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.ClassDef,
                ast.ListComp,
                ast.DictComp,
                ast.SetComp,
                ast.GeneratorExp,
            ),
        ):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _fixed_assignment(stmt, name):
    return (
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
        and stmt.targets[0].id == name
        and isinstance(stmt.value, ast.Constant)
    )


def _rejects_path_parts(test, name, facts):
    """Reject dot components and separators, or require an unchanged basename."""
    if not isinstance(test, ast.BoolOp) or not isinstance(test.op, ast.Or):
        return False
    dots = basename = False
    excluded = set()
    for node in test.values:
        if _membership(node, name) and isinstance(node.ops[0], ast.In):
            dots |= {".", ".."} <= set(_strings(node.comparators[0], facts) or ())
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        lhs, rhs = node.left, node.comparators[0]
        if not isinstance(rhs, ast.Name) or rhs.id != name:
            continue
        if isinstance(node.ops[0], ast.In) and isinstance(lhs, ast.Constant):
            excluded.add(lhs.value)
        if (
            isinstance(node.ops[0], ast.NotEq)
            and isinstance(lhs, ast.Call)
            and facts.module(lhs.func, "os.path.basename")
        ):
            basename |= len(lhs.args) == 1 and isinstance(lhs.args[0], ast.Name) and lhs.args[0].id == name
    return dots and (basename or {"/", "\\"} <= excluded)


def _changed_tables(tree):
    """A write through another name invalidates the original policy too."""
    aliases = defaultdict(set)
    changed = set()
    for node in walk_tree(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [n.id for n in [*targets, node.value] if isinstance(n, ast.Name)]
            for a, b in zip(names, names[1:]):
                aliases[a].add(b)
                aliases[b].add(a)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.attr in {
                "add",
                "append",
                "insert",
                "extend",
                "update",
                "setdefault",
                "symmetric_difference_update",
                "__setitem__",
                "__iadd__",
                "__ior__",
            }:
                changed.add(node.func.value.id)
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name):
            changed.add(node.value.id)
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            changed.add(node.target.id)
    queue = list(changed)
    while queue:
        for name in aliases.get(queue.pop(), ()):
            if name not in changed:
                changed.add(name)
                queue.append(name)
    return changed


def _membership(node, name):
    return (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], (ast.In, ast.NotIn))
        and isinstance(node.left, ast.Name)
        and node.left.id == name
    )


class Policies:
    """A predicate summary lists the boolean outcomes that guarantee membership.

    None means unrelated. An empty set means a check was seen but proves nothing.
    """

    def __init__(self, tree):
        self.facts = Facts(tree)
        self.changed = _changed_tables(tree)
        self.functions = {}
        for fn in tree.body:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[fn.name] = fn if fn.name not in self.functions else None
        self.cache = {}
        self.scopes = {}
        self.policies = set()
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
                if isinstance(target, ast.Tuple) and isinstance(stmt.value, ast.Tuple):
                    for key, value in zip(target.elts, stmt.value.elts):
                        if isinstance(key, ast.Name) and _strings(value, self.facts):
                            self.policies.add(key.id)
                if (
                    isinstance(target, ast.Name)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Name)
                    and stmt.value.func.id == "set"
                    and not stmt.value.args
                ):
                    self.policies.add(target.id)

    def helper(self, fn):
        if not fn:
            return None
        if fn not in self.cache:
            self.cache[fn] = self._helper(fn)
        return self.cache[fn]

    def _helper(self, fn):
        args = fn.args.posonlyargs + fn.args.args
        if len(args) != 1 or fn.args.vararg or fn.args.kwarg or fn.decorator_list:
            return None
        name = args[0].arg
        if not any(_membership(n, name) for n in walk_tree(fn)):
            return None
        if isinstance(fn, ast.AsyncFunctionDef):
            return set()
        body = fn.body
        if len(body) == 1 and isinstance(body[0], ast.Return):
            return self.outcomes(body[0].value, name, self.facts.within(fn), {}) or set()
        return set()

    def outcomes(self, test, name, facts, known, depth=0):
        if depth > 14:
            return set()

        def sub(n):
            return self.outcomes(n, name, facts, known, depth + 1)

        if test in known:
            return known[test]
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            child = sub(test.operand)
            return None if child is None else {not b for b in child}
        if isinstance(test, ast.BoolOp):
            terms = [sub(item) for item in test.values]
            if all(t is None for t in terms):
                return None
            # A true conjunction or false disjunction requires every operand.
            return {
                b
                for b in (True, False)
                if (any if isinstance(test.op, ast.And) == b else all)(b in (t or ()) for t in terms)
            }
        if _membership(test, name):
            table = test.comparators[0]
            if isinstance(table, ast.Name) and table.id in self.changed:
                return set()
            source = facts.value(table.id) if isinstance(table, ast.Name) else table
            if (
                isinstance(source, ast.Call)
                and len(source.args) == 1
                and isinstance(source.func, ast.Name)
                and source.func.id == "set"
            ):
                source = source.args[0]
            if (
                isinstance(source, ast.SetComp)
                and len(source.generators) == 1
                and isinstance(source.elt, ast.Attribute)
                and source.elt.attr == "name"
            ):
                source = source.generators[0].iter
            directory = isinstance(source, ast.Call) and any(
                facts.module(source.func, f"os.{m}") for m in ("listdir", "scandir")
            )
            if not (
                _strings(table, facts)
                or directory
                or (isinstance(table, ast.Name) and table.id in self.policies and table.id not in facts.local)
            ):
                return set()
            return {isinstance(test.ops[0], ast.In)}
        if isinstance(test, ast.Name) and test.id != name and test.id in facts.local:
            value = facts.local[test.id]
            if value and value.lineno < test.lineno:
                # A cached bool describes the object at evaluation, not a later binding.
                if name in facts.local and facts.local[name] is None:
                    return set()
                return sub(value)
        return None

    def insufficient(self, fn, call, arg, parents, imported, *, path=False):
        if not isinstance(arg, ast.Name) or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        name = arg.id
        if fn not in self.scopes:
            self.scopes[fn] = self.facts.within(fn), list(_body_nodes(fn))
        facts, nodes = self.scopes[fn]
        known = {}
        relevant = False
        for node in nodes:
            if _membership(node, name):
                relevant = True
                table = node.comparators[0]
                owner = parents.get(fn)
                if (
                    isinstance(table, ast.Attribute)
                    and isinstance(table.value, ast.Name)
                    and isinstance(owner, ast.ClassDef)
                    and fn.args.args
                    and table.value.id == fn.args.args[0].arg
                ):
                    values = [
                        stmt.value
                        for stmt in owner.body
                        if isinstance(stmt, ast.Assign)
                        and any(isinstance(key, ast.Name) and key.id == table.attr for key in stmt.targets)
                    ]
                    if len(values) == 1 and _strings(values[0], facts):
                        known[node] = {isinstance(node.ops[0], ast.In)}
            if not isinstance(node, ast.Call) or len(node.args) != 1 or node.keywords:
                continue
            item = node.args[0]
            if not isinstance(item, ast.Name) or item.id != name:
                continue
            result = imported.get((node.lineno, node.col_offset))
            if isinstance(node.func, ast.Name) and node.func.id not in facts.local and node.func.id not in facts.params:
                if node.func.id in self.functions:
                    result = self.helper(self.functions[node.func.id])
            if result is not None:
                relevant = True
                known[node] = result
        if not relevant:
            return False
        writes = [
            n
            for n in nodes
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store) and n.lineno <= call.lineno
        ]

        writes.sort(key=lambda n: (n.lineno, n.col_offset))

        def permits(test, outcome):
            if any(
                (w.lineno, w.col_offset) > (test.lineno, test.col_offset)
                and not _fixed_assignment(parents.get(w), name)
                for w in writes
            ):
                return False
            if path and not outcome and _rejects_path_parts(test, name, facts):
                return True
            return outcome in (self.outcomes(test, name, facts, known) or ())

        def controlled(block):
            if not block:
                return False
            if stops(block, facts) or _fixed_assignment(block[-1], name):
                return True
            last = block[-1]
            if isinstance(last, ast.If):
                return (permits(last.test, True) or controlled(last.body)) and (
                    permits(last.test, False) or controlled(last.orelse)
                )
            if (
                isinstance(last, ast.Assign)
                and isinstance(last.value, ast.IfExp)
                and writes
                and last.targets == [writes[-1]]
            ):
                item = last.value
                return (
                    isinstance(item.body, ast.Name)
                    and item.body.id == name
                    and isinstance(item.orelse, ast.Constant)
                    and permits(item.test, True)
                )
            return False

        child = call
        while child in parents:
            parent = parents[child]
            if isinstance(parent, (ast.If, ast.IfExp)):
                if isinstance(parent, ast.IfExp):
                    if child != parent.test and permits(parent.test, child is parent.body):
                        return False
                elif child in parent.body + parent.orelse and permits(parent.test, child in parent.body):
                    return False
            if isinstance(child, ast.stmt):
                for _, statements in ast.iter_fields(parent):
                    if not isinstance(statements, list) or child not in statements:
                        continue
                    for previous in statements:
                        if previous is child:
                            break
                        if isinstance(previous, ast.If) and controlled([previous]):
                            return False
                        if (
                            isinstance(previous, ast.Assign)
                            and isinstance(previous.value, ast.IfExp)
                            and controlled([previous])
                        ):
                            return False
            if parent is fn:
                break
            child = parent
        return True

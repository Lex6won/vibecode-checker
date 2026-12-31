"""What a passed or failed test proves about a value. Shared by HTML and file checks.

A name is reported as proven only if every way to reach the branch leaves it with
harmless characters. Unknown tests prove nothing.
"""

import ast
import re
import warnings
from re import _constants as _op
from re import _parser

from ._ast_walk import walk_tree

MARKUP = "<>\"'&"
PATH = "/\\."
_WORDS = {"isalnum", "isalpha", "isdecimal", "isdigit", "isnumeric", "isidentifier"}
_FLAGS = {"I", "IGNORECASE", "A", "ASCII", "U", "UNICODE", "M", "MULTILINE", "S", "DOTALL"}


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return base + "." + node.attr if base else ""
    return ""


def _category(code, char):
    if code in {_op.CATEGORY_DIGIT, _op.CATEGORY_WORD}:
        return char.isalnum() or code == _op.CATEGORY_WORD and char == "_"
    if code == _op.CATEGORY_SPACE:
        return char.isspace()
    if code in {_op.CATEGORY_NOT_DIGIT, _op.CATEGORY_NOT_WORD}:
        return not _category(_op.CATEGORY_DIGIT if code == _op.CATEGORY_NOT_DIGIT else _op.CATEGORY_WORD, char)
    return not char.isspace() if code == _op.CATEGORY_NOT_SPACE else True


def _member(items, char):
    negate = bool(items) and items[0][0] == _op.NEGATE
    found = False
    for op, arg in items[1:] if negate else items:
        if op == _op.LITERAL:
            found |= arg == ord(char)
        elif op == _op.RANGE:
            found |= arg[0] <= ord(char) <= arg[1]
        elif op == _op.CATEGORY:
            found |= _category(arg, char)
        else:
            return True
    return found != negate


def _accepts(tree, char):
    """Can any position of a parsed pattern consume this character?"""
    for op, arg in tree:
        if op == _op.LITERAL:
            hit = arg == ord(char)
        elif op == _op.NOT_LITERAL:
            hit = arg != ord(char)
        elif op == _op.IN:
            hit = _member(arg, char)
        elif op == _op.CATEGORY:
            hit = _category(arg, char)
        elif op == _op.BRANCH:
            hit = any(_accepts(x, char) for x in arg[1])
        elif op == _op.SUBPATTERN:
            hit = _accepts(arg[-1], char)
        elif op in {_op.MAX_REPEAT, _op.MIN_REPEAT, _op.POSSESSIVE_REPEAT}:
            hit = _accepts(arg[2], char)
        elif op == _op.ATOMIC_GROUP:
            hit = _accepts(arg, char)
        elif op in {_op.AT, _op.ASSERT, _op.ASSERT_NOT, _op.GROUPREF}:
            hit = False  # Consumes nothing new.
        else:
            hit = True
        if hit:
            return True
    return False


def pattern_excludes(pattern, forbidden, whole=True):
    """True if a match of the pattern can never contain a forbidden character.

    The pattern is parsed, never run. `whole` is False for re.match, where only
    a pattern that is itself anchored at the end covers the complete value.
    """
    if not isinstance(pattern, str) or len(pattern) > 512:
        return False
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = _parser.parse(pattern)
    except (re.error, RecursionError, OverflowError, ValueError):
        return False
    if tree.state.flags & re.VERBOSE:
        return False
    if not whole and not (tree and tree[-1][0] == _op.AT and tree[-1][1] in {_op.AT_END, _op.AT_END_STRING}):
        return False
    return not any(_accepts(tree, char) for char in forbidden)


class Facts:
    """Bindings visible to one function. `calls` maps an alias to a dotted import."""

    def __init__(self, tree, fn=None):
        self.imports = {}
        for node in walk_tree(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[a.asname or a.name.partition(".")[0]] = a.name if a.asname else a.name.partition(".")[0]
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    self.imports[a.asname or a.name] = (node.module or "") + "." + a.name
        self.tree = _single(tree.body)
        self.local, self.params = {}, set()
        if fn is not None:
            self.bind(fn)

    def bind(self, fn):
        spec = fn.args
        self.params = {a.arg for a in spec.posonlyargs + spec.args + spec.kwonlyargs}
        self.params.update(a.arg for a in (spec.vararg, spec.kwarg) if a)
        self.local = _single(fn.body)
        return self

    def within(self, fn):
        """The same file seen from inside another function."""
        inner = Facts.__new__(Facts)
        inner.imports, inner.tree = self.imports, self.tree
        return inner.bind(fn)

    def value(self, name):
        """The only expression bound to a name, or None if there may be another."""
        if name in self.params:
            return None
        if name in self.local:
            return self.local[name]
        return None if name in self.imports else self.tree.get(name)

    def module(self, node, wanted):
        name = _dotted(node)
        head, _, rest = name.partition(".")
        if not name or head in self.params or head in self.local or head in self.tree:
            return False
        return (self.imports.get(head, "") + ("." + rest if rest else "")) == wanted


def _single(body):
    """Names bound exactly once to an expression, and never changed in place."""
    found = {}
    lost = set()
    stack = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            lost.add(node.name)
            for sub in walk_tree(node):
                if isinstance(sub, (ast.Global, ast.Nonlocal)):
                    lost.update(sub.names)
                _mutation(sub, lost)
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    if t.id in found:
                        lost.add(t.id)
                    found[t.id] = node.value
                else:
                    lost.update(x.id for x in walk_tree(t) if isinstance(x, ast.Name))
            stack.append(node.value)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            lost.add(node.id)
        _mutation(node, lost)
        stack.extend(ast.iter_child_nodes(node))
    return {k: (None if k in lost else v) for k, v in found.items()} | {k: None for k in lost if k not in found}


def _mutation(node, lost):
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
        lost.add(_dotted(node.value))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"append", "add", "extend", "insert", "update", "setdefault", "__setitem__", "union_update"}
    ):
        lost.add(_dotted(node.func.value))


def _strings(node, facts, depth=0):
    if isinstance(node, ast.Name) and depth < 4:
        return _strings(facts.value(node.id), facts, depth + 1)
    if isinstance(node, ast.Call) and _dotted(node.func) in {"set", "frozenset", "tuple", "list"} and len(node.args) == 1:
        if facts.value(node.func.id) is None and node.func.id not in facts.params | set(facts.local) | set(facts.tree):
            return _strings(node.args[0], facts, depth + 1)
    if isinstance(node, ast.Dict):
        if not all(isinstance(v, ast.Constant) for v in node.values):
            return None
        items = node.keys
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        items = node.elts
    else:
        return None
    if items and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in items):
        return [x.value for x in items]
    return None


def _pattern(call, facts, forbidden):
    """The name covered by a full match, for re.fullmatch, re.match or a compiled one."""
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in {"fullmatch", "match"} or call.keywords:
        return None
    whole = call.func.attr == "fullmatch"
    receiver, args = call.func.value, call.args
    if facts.module(receiver, "re"):
        if len(args) not in {2, 3}:
            return None
        flags = args[2] if len(args) == 3 else None
        pattern, subject = args[:2]
    else:
        compiled = facts.value(receiver.id) if isinstance(receiver, ast.Name) else receiver
        if not isinstance(compiled, ast.Call) or not facts.module(compiled.func, "re.compile") or compiled.keywords:
            return None
        if len(args) != 1 or len(compiled.args) not in {1, 2}:
            return None
        subject, pattern = args[0], compiled.args[0]
        flags = compiled.args[1] if len(compiled.args) == 2 else None
    if flags is not None and not all(
        isinstance(x, (ast.BinOp, ast.BitOr, ast.Load, ast.Name))
        or isinstance(x, ast.Attribute)
        and x.attr in _FLAGS
        for x in walk_tree(flags)
    ):
        return None
    if isinstance(pattern, ast.Name):
        pattern = facts.value(pattern.id)
    if not isinstance(subject, ast.Name) or not isinstance(pattern, ast.Constant):
        return None
    return subject.id if pattern_excludes(pattern.value, forbidden, whole) else None


def proven(test, outcome, facts, forbidden=MARKUP, depth=0):
    """Names known to be harmless when `test` evaluates to `outcome`."""
    if depth > 12:
        return set()

    def sub(node, result):
        return proven(node, result, facts, forbidden, depth + 1)

    if isinstance(test, ast.NamedExpr):
        return sub(test.value, outcome)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return sub(test.operand, not outcome)
    if isinstance(test, ast.BoolOp):
        parts = [sub(x, outcome) for x in test.values]
        # All operands share the outcome of a true `and` or a false `or`.
        if isinstance(test.op, ast.And) == outcome:
            return set().union(*parts)
        return set.intersection(*parts)
    if isinstance(test, ast.Name):
        value = facts.value(test.id)
        if isinstance(value, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call)):
            names = sub(value, outcome)
            # The checked name must still hold the value that was checked.
            return {n for n in names if n in facts.params and n not in facts.local or facts.local.get(n) is not None}
        return set() if outcome else {test.id}
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        op, left, right = test.ops[0], test.left, test.comparators[0]
        if isinstance(right, ast.Constant) and right.value is None and isinstance(op, (ast.Is, ast.IsNot)):
            same = isinstance(op, ast.Is) == outcome
            if isinstance(left, ast.Name) and facts.value(left.id) is None:
                return {left.id} if same else set()
            # Only a match object is None on failure. `x.isalnum() is None` checks nothing.
            matched = facts.value(left.id) if isinstance(left, ast.Name) else left
            found = isinstance(matched, ast.Call) and isinstance(matched.func, ast.Attribute)
            found = found and matched.func.attr in {"fullmatch", "match"}
            return sub(left, True) if found and not same else set()
        if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(op, ast.Eq) == outcome:
            if isinstance(left, ast.Constant):
                left, right = right, left
            if isinstance(left, ast.Name) and isinstance(right, ast.Constant):
                return {left.id} if not any(c in str(right.value) for c in MARKUP) else set()
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(op, ast.In) == outcome and isinstance(left, ast.Name):
            choices = _strings(right, facts)
            if choices and not any(c in item for item in choices for c in MARKUP):
                return {left.id}
        return set()
    if isinstance(test, ast.Call) and outcome:
        if _dotted(test.func) == "bool" and len(test.args) == 1 and "bool" not in facts.tree | facts.local:
            return sub(test.args[0], True)
        if isinstance(test.func, ast.Attribute):
            if test.func.attr in _WORDS and not test.args and isinstance(test.func.value, ast.Name):
                return {test.func.value.id}
            if name := _pattern(test, facts, forbidden):
                return {name}
    return set()


def stops(body, facts):
    """Does the last statement leave the enclosing block?"""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.If):
        return stops(last.body, facts) and stops(last.orelse, facts)
    if isinstance(last, (ast.With, ast.AsyncWith)):
        return False  # A context manager may swallow the exception.
    if not isinstance(last, ast.Expr) or not isinstance(last.value, ast.Call):
        return False
    func = last.value.func
    return any(facts.module(func, name) for name in ("flask.abort", "sys.exit", "bottle.abort", "quart.abort"))

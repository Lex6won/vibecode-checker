"""Find request handlers and the values a client controls in their arguments.

A handler that cannot be tied to a route keeps every argument as input. Only a
route pattern or a validated type that is visible in the project narrows it.
"""

import ast
import re
from pathlib import PurePosixPath
from re import _constants as _op
from re import _parser

from ._ast_walk import walk_tree
from .file_actions import PATH_ONLY, PATH_SHARED, file_arguments, is_path
from .value_checks import MARKUP, PATH, Facts, _accepts, pattern_excludes, proven, stops

FULL, CONFINED = 2, 1  # CONFINED: still client data, but not a way to leave a folder.
WEB = {
    "flask",
    "fastapi",
    "django",
    "starlette",
    "rest_framework",
    "quart",
    "bottle",
    "sanic",
    "litestar",
    "flask_restful",
    "flask_restx",
    "ninja",
}
_TYPED = {"fastapi", "starlette", "litestar", "ninja"}
_APPS = {
    "FastAPI",
    "APIRouter",
    "Flask",
    "Blueprint",
    "Starlette",
    "Quart",
    "Bottle",
    "Sanic",
    "Namespace",
    "NinjaAPI",
    "Router",
}
_VERBS = {"get", "post", "put", "patch", "delete", "options", "head"}
_ROUTES = _VERBS | {"route", "api_route", "websocket"}
_VIEW_METHODS = _VERBS | {"list", "retrieve", "create", "update", "partial_update", "destroy"}
_ADD = {"add_url_rule", "add_api_route", "add_route", "add_resource", "add_view", "add_api_websocket_route"}
_CLOSED = {"int", "float", "uuid", "any"}
_WORDS = {"slug"}  # Letters, digits, "-" and "_": no markup, but still the name of any record, file or host.
_GENERAL = MARKUP + PATH + ";|$`"
_SCALARS = {
    "datetime": {"date", "datetime", "time", "timedelta"},
    "uuid": {"UUID"},
    "decimal": {"Decimal"},
    "pydantic": {
        "UUID1",
        "UUID3",
        "UUID4",
        "UUID5",
        "PositiveInt",
        "NegativeInt",
        "NonNegativeInt",
        "NonPositiveInt",
        "PositiveFloat",
        "NonNegativeFloat",
        "StrictInt",
        "StrictBool",
        "StrictFloat",
        "conint",
        "confloat",
        "condecimal",
        "AwareDatetime",
        "PastDate",
        "FutureDate",
    },
}
_SERVICES = {"Response", "BackgroundTasks", "HTTPConnection", "SecurityScopes"}
_BOXES = {"List", "Set", "Tuple", "Sequence", "FrozenSet", "Iterable", "list", "set", "tuple", "frozenset"}
_NUMBERS = {"int", "float", "bool", "len", "ord", "hash", "id", "isinstance"}
_CLEANERS = {"secure_filename", "basename", "safe_join", "get_valid_filename"}
_LOOKUPS = {"first", "one", "one_or_none", "scalar", "scalars", "scalar_one", "scalar_one_or_none", "fetchone"}
_STORES = {"append", "add", "insert", "extend", "update", "setdefault"}


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return base + "." + node.attr if base else ""
    return ""


def last_name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def functions(tree):
    """Every function with its enclosing class, including those built inside a factory."""
    stack = [(tree, None)]
    while stack:
        node, owner = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield child, owner
                stack.append((child, None))
            elif isinstance(child, ast.ClassDef):
                stack.append((child, child))
            elif not isinstance(child, ast.expr):
                stack.append((child, owner))


class Modules:
    """Resolve imports from the importing file, not from the shortest matching name."""

    def __init__(self):
        self.paths, self.suffixes, self.refs, self.defs = {}, {}, {}, {}

    def add(self, rel):
        parts = PurePosixPath(rel.replace("\\", "/")).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        self.paths[parts] = rel
        for i in range(max(0, len(parts) - 32), len(parts)):
            key = parts[i:]
            self.suffixes[key] = rel if key not in self.suffixes else None

    def _module(self, file, parts, level):
        """(found, file). A name shared by several folders is found but has no file."""
        folder = PurePosixPath(file.replace("\\", "/")).parts[:-1]
        if level:
            base = folder[: len(folder) - level + 1] if level <= len(folder) + 1 else ()
            if (*base, *parts) in self.paths:
                return True, self.paths[(*base, *parts)]
        else:
            for i in range(len(folder), -1, -1):
                if parts and (*folder[:i], *parts) in self.paths:
                    return True, self.paths[(*folder[:i], *parts)]
        return (True, self.suffixes[parts]) if parts in self.suffixes else (False, None)

    def find(self, file, name):
        """(belongs to the project, file, symbol) for a dotted name used in a file."""
        head, *rest = name.split(".")
        entry = self.refs.get(file, {}).get(head)
        if entry is None:
            return True, file, name
        module, symbol, level = entry
        parts = tuple(p for p in module.split(".") if p)
        if symbol:
            full = (*parts, symbol, *rest)
        elif len(parts) > 1 and head == parts[0]:
            full = (head, *rest)
        else:
            full = (*parts, *rest)
        for n in range(len(full), -1 if level else 0, -1):
            found, target = self._module(file, full[:n], level)
            if found:
                return True, target, ".".join(full[n:])
        return bool(level), None, ".".join(full)

    def locate(self, file, name):
        """Like find(), also following names that a package re-exports."""
        known, target, symbol = self.find(file, name)
        for _ in range(6):
            head = symbol.partition(".")[0]
            if not target or not head or head in self.defs.get(target, ()) or head not in self.refs.get(target, {}):
                break
            inner = self.find(target, symbol)
            if not inner[0] or inner[1] is None:
                break
            known, target, symbol = inner
        return known, target, symbol

    def origin(self, file, name):
        """The dotted import behind a name, for names from outside the project."""
        head, _, rest = name.partition(".")
        entry = self.refs.get(file, {}).get(head)
        if entry is None:
            return name
        module, symbol, _ = entry
        if not symbol and "." in module and head == module.partition(".")[0]:
            module = head
        return ".".join(filter(None, (module, symbol, rest)))


class Pattern:
    """Names a route supplies: open ones, closed ones, and whether that is all of them.

    `words` are the open names that cannot carry markup.
    """

    def __init__(self, exact=False, free=(), closed=(), words=()):
        self.exact, self.free, self.closed, self.words = exact, set(free), set(closed), set(words)


def _text(node):
    """The visible text of a route and whether it is complete."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, True
    if isinstance(node, ast.Call) and len(node.args) == 1 and dotted(node.func) in {"_", "gettext_lazy"}:
        return _text(node.args[0])
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant)), False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _text(node.left)[0] + _text(node.right)[0], False
    return "", False


def _angle(node):
    text, exact = _text(node)
    free, closed, words = set(), set(), set()
    for converter, name in re.findall(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>", text):
        (closed if converter in _CLOSED else words if converter in _WORDS else free).add(name)
    return Pattern(exact, free | words, closed - free - words, words - free)


def _expression(node):
    """Groups of a Django regular expression route."""
    text, exact = _text(node)
    try:
        tree = _parser.parse(text)
    except (re.error, RecursionError, OverflowError, ValueError):
        return Pattern()
    names = {number: name for name, number in tree.state.groupdict.items()}
    free, closed, plain = set(), set(), []

    def visit(items):
        for op, arg in items:
            if op == _op.SUBPATTERN:
                if arg[0] is not None:
                    safe = not any(_accepts(arg[-1], c) for c in _GENERAL)
                    if arg[0] in names:
                        (closed if safe else free).add(names[arg[0]])
                    else:
                        plain.append(safe)
                visit(arg[-1])
            elif op == _op.BRANCH:
                for branch in arg[1]:
                    visit(branch)
            elif op in {_op.MAX_REPEAT, _op.MIN_REPEAT, _op.POSSESSIVE_REPEAT}:
                visit(arg[2])

    visit(tree)
    # Unnamed groups are passed by position only when no group has a name.
    return Pattern(exact and (bool(names) or all(plain)), free, closed)


class Routes:
    """Handlers of a project, resolved after every file has been indexed."""

    def __init__(self, modules, trees, classes, definitions):
        self.modules, self.trees, self.classes, self.definitions = modules, trees, classes, definitions
        self.table = {}
        self.apps = {}
        self.facts = {}
        self.words = {}  # (file, line) of a view -> its arguments that cannot hold markup
        self.frameworks, shared = {}, {}
        for file in trees:
            used = WEB.intersection(item[0].partition(".")[0] for item in modules.refs.get(file, {}).values())
            self.frameworks[file] = shared.setdefault(frozenset(used), used)
        self.typed = any(names & _TYPED for names in self.frameworks.values())
        self.called = set()
        for file, tree in trees.items():
            for node in walk_tree(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                    origin = modules.origin(file, dotted(node.value.func))
                    root = origin.partition(".")[0]
                    if root in WEB and origin.rpartition(".")[2] in _APPS:
                        for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                            self.apps[file, dotted(t)] = root
                elif isinstance(node, ast.Call):
                    self._register(file, node)
                    if name := dotted(node.func):
                        known, target, symbol = modules.locate(file, name)
                        if known and target:
                            self.called.add((target, symbol))
        self.files = {file for file, _ in self.table} | {file for file, tree in trees.items() if self._decorated(tree)}

    def _decorated(self, tree):
        return any(self._route_call(d) for fn, _ in functions(tree) for d in fn.decorator_list)

    @staticmethod
    def _route_call(dec):
        """The path expression of `@anything.get("/...")`, whatever object it is."""
        if not isinstance(dec, ast.Call) or last_name(dec.func) not in _ROUTES:
            return None
        path = dec.args[0] if dec.args else next((k.value for k in dec.keywords if k.arg in {"rule", "path"}), None)
        return path if path is not None and _text(path)[0].startswith(("/", "<")) else None

    def _views(self, file, node, depth=0):
        """Functions or classes named by a view expression, through any wrapper."""
        if depth > 6:
            return
        if isinstance(node, (ast.Name, ast.Attribute)):
            known, target, symbol = self.modules.locate(file, dotted(node))
            if known and target and symbol:
                yield target, symbol
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "as_view":
                yield from self._views(file, node.func.value, depth + 1)
            elif last_name(node.func) != "include":
                for arg in node.args:
                    yield from self._views(file, arg, depth + 1)

    def _register(self, file, call):
        name = dotted(call.func)
        origin = self.modules.origin(file, name)
        method = last_name(call.func)
        args = [*call.args, *(k.value for k in call.keywords if k.arg in {"view_func", "endpoint", "view", "viewset"})]
        if origin in {"django.urls.path", "django.urls.re_path", "django.conf.urls.url"}:
            if len(args) < 2:
                return
            pattern = _angle(args[0]) if origin.endswith(".path") else _expression(args[0])
            for key in self._views(file, args[1]):
                self.table.setdefault(key, []).append(pattern)
        elif method in _ADD and isinstance(call.func, ast.Attribute):
            text = next((a for a in args if _text(a)[0]), None)
            pattern = _angle(text) if method in {"add_url_rule", "add_resource"} and text is not None else Pattern()
            for arg in args:
                for key in self._views(file, arg):
                    self.table.setdefault(key, []).append(pattern)
        elif method == "register" and len(args) > 1 and isinstance(call.func, ast.Attribute):
            for key in self._views(file, args[1]):
                if key in self.classes:
                    self.table.setdefault(key, []).append(Pattern())

    def context(self, file):
        if file not in self.facts:
            self.facts[file] = Facts(self.trees[file])
        return self.facts[file]

    def _framework(self, file, node):
        name = dotted(node)
        if (file, name) in self.apps:
            return self.apps[file, name]
        known, target, symbol = self.modules.locate(file, name) if name else (False, None, "")
        return self.apps.get((target, symbol)) if known and target else None

    # -- types that a framework checks before calling the handler ------------

    def _scalar(self, file, hint, depth=0):
        """Every value of the type is free of path and markup characters."""
        if hint is None or depth > 8:
            return False
        if isinstance(hint, ast.Constant):
            if hint.value is None:
                return True
            if isinstance(hint.value, str):
                try:
                    return self._scalar(file, ast.parse(hint.value, mode="eval").body, depth + 1)
                except (SyntaxError, ValueError):
                    return False
            return False
        if isinstance(hint, ast.BinOp) and isinstance(hint.op, ast.BitOr):
            return self._scalar(file, hint.left, depth + 1) and self._scalar(file, hint.right, depth + 1)
        if isinstance(hint, ast.Call):
            hint = hint.func
        if isinstance(hint, ast.Subscript):
            kind = last_name(hint.value)
            items = hint.slice.elts if isinstance(hint.slice, ast.Tuple) else [hint.slice]
            if kind == "Annotated":
                return self._scalar(file, items[0], depth + 1)
            if kind == "Literal":
                return all(
                    isinstance(x, ast.Constant) and not any(c in str(x.value) for c in MARKUP + PATH) for x in items
                )
            if kind in {"Optional", "Union"} | _BOXES:
                items = [x for x in items if not (isinstance(x, ast.Constant) and x.value is Ellipsis)]
                return bool(items) and all(self._scalar(file, x, depth + 1) for x in items)
            return False
        name = dotted(hint)
        if not name:
            return False
        known, target, symbol = self.modules.locate(file, name)
        if known and target:
            cls = self.classes.get((target, symbol))
            if cls is not None:
                return self._enum(cls)
            if value := self.context(target).tree.get(symbol):
                return self._scalar(target, value, depth + 1)
            return target == file and name in {"int", "float", "bool"} | _SERVICES
        module, _, kind = self.modules.origin(file, name).rpartition(".")
        return kind in _SCALARS.get(module, ()) or kind in _SERVICES

    @staticmethod
    def _enum(cls):
        if not any(last_name(b) in {"Enum", "StrEnum", "IntEnum"} for b in cls.bases):
            return False
        for item in cls.body:
            if isinstance(item, ast.Assign):
                value = item.value
                if isinstance(value, ast.Call) and last_name(value.func) == "auto":
                    continue
                if not isinstance(value, ast.Constant) or any(c in str(value.value) for c in MARKUP + PATH):
                    return False
            elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "_missing_":
                return False
        return True

    def _typed_inputs(self, file, fn, args, depth=0):
        """Client values and injected objects of a handler with checked annotations."""
        spec = fn.args
        positional = spec.posonlyargs + spec.args
        defaults = dict(zip([a.arg for a in positional][len(positional) - len(spec.defaults) :], spec.defaults))
        defaults.update({a.arg: d for a, d in zip(spec.kwonlyargs, spec.kw_defaults) if d is not None})
        inputs, injected = set(), {}
        for arg in args:
            hint = arg.annotation
            if isinstance(hint, ast.Name):
                known, target, symbol = self.modules.locate(file, hint.id)
                alias = self.context(target).tree.get(symbol) if known and target in self.trees else None
                if isinstance(alias, ast.Subscript):
                    hint = alias
            markers = [defaults.get(arg.arg)]
            if (
                isinstance(hint, ast.Subscript)
                and last_name(hint.value) == "Annotated"
                and isinstance(hint.slice, ast.Tuple)
            ):
                markers += hint.slice.elts[1:]
                hint = hint.slice.elts[0]
            markers = [m for m in markers if isinstance(m, ast.Call)]
            depends = next((m for m in markers if last_name(m.func) in {"Depends", "Security"}), None)
            if depends is not None:
                source = depends.args[0] if depends.args else hint
                injected[arg.arg] = (source, hint)
                if self._dependency(file, source, depth):
                    inputs.add(arg.arg)
            elif not self._scalar(file, hint) and not any(
                k.arg in {"pattern", "regex"}
                and isinstance(k.value, ast.Constant)
                and pattern_excludes(k.value.value, _GENERAL, whole=False)
                for m in markers
                for k in m.keywords
            ):
                inputs.add(arg.arg)
        return inputs, injected

    def _dependency(self, file, source, depth):
        """Does the value built by a dependency still carry a client value?"""
        name = dotted(source) if source is not None else ""
        known, target, symbol = self.modules.locate(file, name) if name else (False, None, "")
        if not known or not target or depth > 4:
            return False  # A library object such as a token reader, not project code.
        if cls := self.classes.get((target, symbol)):
            init = next((m for m in cls.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), None)
            if init is None:
                fields = [s for s in cls.body if isinstance(s, ast.AnnAssign)]
                return any(not self._scalar(target, s.annotation) for s in fields)
            return bool(self._typed_inputs(target, init, init.args.args[1:] + init.args.kwonlyargs, depth + 1)[0])
        fn = self.definitions.get((target, symbol))
        if fn is None:
            return False
        args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
        inputs, _ = self._typed_inputs(target, fn, args, depth + 1)
        inputs.update(a.arg for a in args if last_name(a.annotation) == "Request")
        return bool(inputs) and Flow(fn, inputs, self.context(target), lookups=True).returned

    # -- handlers ------------------------------------------------------------

    def handlers(self, file):
        """(function, client argument names, injected sources) for each handler."""
        frameworks = self.frameworks.get(file, set())
        for fn, cls in functions(self.trees[file]):
            args = fn.args.posonlyargs + fn.args.args
            static = any(last_name(d) == "staticmethod" for d in fn.decorator_list)
            if cls is not None and not static:
                args = args[1:]
            args = args + fn.args.kwonlyargs
            names = {a.arg for a in args}
            if not names:
                continue
            inputs, injected = set(), {}
            for dec in fn.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                method = last_name(dec.func)
                path = self._route_call(dec)
                framework = (
                    self._framework(file, dec.func.value)
                    if isinstance(dec.func, ast.Attribute) and method in _ROUTES
                    else None
                )
                if framework is None and path is None:
                    continue
                if path is None:
                    path = dec.args[0] if dec.args else next((k.value for k in dec.keywords if k.arg == "rule"), None)
                if framework in _TYPED or framework is None and self.typed and "<" not in _text(path)[0]:
                    more, injected = self._typed_inputs(file, fn, args)
                    inputs |= more
                else:
                    inputs |= self._named(_angle(path), names) if path is not None else names
            key = (file, cls.name) if cls is not None else (file, fn.name)
            patterns = self.table.get(key, [])
            first = args[0].arg
            if patterns and (cls is None or fn.name in _VIEW_METHODS):
                has_request = first in {"request", "req"} or bool(frameworks & {"django", "rest_framework"})
                rest = names - {first} if has_request else names
                if any(p.exact is False and not p.free and not p.closed for p in patterns) and self._is_typed(file, fn):
                    more, injected = self._typed_inputs(file, fn, args)
                    inputs |= more
                else:
                    for p in patterns:
                        inputs |= self._named(p, rest)
                words = set().union(*(p.words for p in patterns)) - set().union(*(p.free - p.words for p in patterns))
                self.words[file, fn.lineno] = words & rest
                if has_request:
                    inputs.add(first)
            elif not patterns and first == "request" and self._default_view(file, fn, cls, frameworks):
                inputs |= names
            elif (
                not patterns
                and cls is not None
                and fn.name in _VERBS
                and any(last_name(b) in {"MethodView", "Resource"} for b in cls.bases)
            ):
                inputs |= names
            if inputs:
                yield fn, inputs, injected

    def _is_typed(self, file, fn):
        return bool(self.frameworks.get(file, set()) & _TYPED) or self.typed and any(
            a.annotation is not None for a in fn.args.args
        )

    @staticmethod
    def _named(pattern, names):
        if pattern.exact:
            return pattern.free & names
        return names - pattern.closed

    def _default_view(self, file, fn, cls, frameworks):
        """A Django-shaped view without a visible route. Direct calls mark a helper."""
        if not frameworks & {"django", "rest_framework"} and file not in self.files:
            return False
        if cls is None:
            return (file, fn.name) not in self.called and not fn.name.startswith("__")
        action = any(last_name(d.func if isinstance(d, ast.Call) else d) == "action" for d in fn.decorator_list)
        return bool(cls.bases) and (action or fn.name in _VIEW_METHODS)

    def supplied(self):
        """(file, function, names) that a URL table fills with unrestricted address text.

        Decorated routes are visible in the file itself. These are not.
        """
        named = {}
        for file in {file for file, _ in self.table} & set(self.trees):
            for fn, cls in functions(self.trees[file]):
                if cls is None or fn.name in _VIEW_METHODS:
                    named.setdefault((file, cls.name if cls is not None else fn.name), []).append(fn)
        for key, patterns in self.table.items():
            free = set().union(*(p.free for p in patterns))
            for fn in named.get(key, ()) if free else ():
                file = key[0]
                names = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
                hints = {a.arg for a in fn.args.args if a.annotation is not None and dotted(a.annotation) != "str"}
                if names & free - hints:
                    yield file, fn.name, names & free - hints

    def closed_kwargs(self, file, cls):
        """Route names of a class view that can only hold harmless values."""
        patterns = self.table.get((file, cls), [])
        if not patterns or not all(p.exact for p in patterns):
            return set()
        return set().union(*(p.closed for p in patterns)) - set().union(*(p.free for p in patterns))


class Flow:
    """Follow values through one function in statement order.

    `calls` holds, for each call, the names that may still carry input there.
    """

    def __init__(self, fn, inputs, facts, lookups=False):
        self.facts = facts.within(fn)
        self.calls, self.returned, self.lookups, self.steps = {}, False, lookups, 0
        self.block(fn.body, dict.fromkeys(inputs, FULL))

    def bound(self, name):
        return self.facts.value(name)

    def level(self, expr, state):
        if expr is None or isinstance(expr, ast.Constant):
            return 0
        if isinstance(expr, ast.Name):
            return state.get(expr.id, 0)
        if isinstance(expr, (ast.Lambda, ast.Compare)):
            return 0
        if isinstance(expr, ast.Call):
            name = last_name(expr.func)
            if isinstance(expr.func, ast.Name) and name in _NUMBERS and not self._rebound(name):
                return 0
            if self.lookups and isinstance(expr.func, ast.Attribute) and name in _LOOKUPS:
                return 0
            if name in _CLEANERS and not self._rebound(name):
                return min(CONFINED, max((self.level(a, state) for a in expr.args), default=0))
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(state)
            for gen in expr.generators:
                self.assign(gen.target, self.level(gen.iter, inner), inner)
            parts = [expr.key, expr.value] if isinstance(expr, ast.DictComp) else [expr.elt]
            return max(self.level(p, inner) for p in parts)
        return max((self.level(x, state) for x in ast.iter_child_nodes(expr)), default=0)

    def _rebound(self, name):
        return name in self.facts.params or name in self.facts.local or name in self.facts.tree

    def assign(self, target, level, state):
        if isinstance(target, ast.Name):
            if level:
                state[target.id] = level
            else:
                state.pop(target.id, None)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, level, state)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, level, state)
        elif isinstance(target, (ast.Subscript, ast.Attribute)) and level:
            root = target.value
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name) and root.id not in {"self", "cls"}:
                state[root.id] = max(level, state.get(root.id, 0))

    def look(self, node, state):
        """Record calls in evaluation order. A tested branch sees the narrowed state."""
        if node is None or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        self.steps += 1
        if self.steps > 200_000:
            raise RecursionError
        if isinstance(node, ast.IfExp):
            self.look(node.test, state)
            self.look(node.body, self.after(node.test, True, state))
            self.look(node.orelse, self.after(node.test, False, state))
            return
        if isinstance(node, ast.BoolOp):
            inner = dict(state)
            for item in node.values:
                self.look(item, inner)
                inner = self.after(item, isinstance(node.op, ast.And), inner)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(state)
            for gen in node.generators:
                self.look(gen.iter, inner)
                self.assign(gen.target, self.level(gen.iter, inner), inner)
                for test in gen.ifs:
                    self.look(test, inner)
                    inner = self.after(test, True, inner)
            for part in [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]:
                self.look(part, inner)
            return
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, ast.expr_context):
                self.look(child, state)
        if isinstance(node, ast.Call):
            known = self.calls.setdefault(node, {})
            for name, level in state.items():
                known[name] = max(level, known.get(name, 0))
            if isinstance(node.func, ast.Attribute) and node.func.attr in _STORES:
                level = max((self.level(a, state) for a in [*node.args, *(k.value for k in node.keywords)]), default=0)
                self.assign(ast.Attribute(value=node.func.value, attr=""), level, state)
        elif isinstance(node, ast.NamedExpr):
            self.assign(node.target, self.level(node.value, state), state)
        elif isinstance(node, (ast.Yield, ast.YieldFrom)):
            self.returned = self.returned or bool(self.level(node.value, state))

    def confined(self, test, outcome, depth=0):
        """Paths shown to stay inside a folder after resolving `..`."""
        if depth > 8:
            return set()
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.confined(test.operand, not outcome, depth + 1)
        if isinstance(test, ast.BoolOp):
            parts = [self.confined(x, outcome, depth + 1) for x in test.values]
            return set().union(*parts) if isinstance(test.op, ast.And) == outcome else set.intersection(*parts)

        def resolved(node):
            while isinstance(node, ast.Call) and last_name(node.func) == "str" and node.args:
                node = node.args[0]
            if not isinstance(node, ast.Name):
                return set()
            value = self.bound(node.id)
            done = value is not None and any(
                isinstance(x, ast.Call) and last_name(x.func) in {"resolve", "realpath", "abspath", "normpath"}
                for x in walk_tree(value)
            )
            return {node.id} if done else set()

        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and outcome:
            if test.func.attr in {"is_relative_to", "startswith"}:
                return resolved(test.func.value)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            right = test.comparators[0]
            if isinstance(test.ops[0], (ast.In, ast.NotIn)) and isinstance(right, ast.Attribute):
                if right.attr == "parents" and isinstance(test.ops[0], ast.In) == outcome:
                    return resolved(right.value)
        return set()

    def after(self, test, outcome, state):
        safe = proven(test, outcome, self.facts, _GENERAL)
        folder = self.confined(test, outcome)
        return {k: min(v, CONFINED) if k in folder else v for k, v in state.items() if k not in safe}

    @staticmethod
    def join(*states):
        merged = {}
        for state in states:
            for name, level in (state or {}).items():
                merged[name] = max(level, merged.get(name, 0))
        return merged

    def block(self, body, state):
        """Return the state after the block, or None if it always leaves."""
        for stmt in body:
            if state is None:
                return None
            state = self.statement(stmt, state)
        return state

    def statement(self, stmt, state):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = dict(state)
            for a in stmt.args.posonlyargs + stmt.args.args + stmt.args.kwonlyargs:
                inner.pop(a.arg, None)
            returned = self.returned
            self.block(stmt.body, inner)
            self.returned = returned
            return state
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            self.look(stmt.value, state)
            level = self.level(stmt.value, state)
            state = dict(state)
            for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                kept = self.level(target, state) if isinstance(stmt, ast.AugAssign) else 0
                self.assign(target, max(level, kept), state)
            return state
        if isinstance(stmt, ast.If):
            self.look(stmt.test, state)
            first = self.block(stmt.body, self.after(stmt.test, True, state))
            if stops(stmt.body, self.facts):
                first = None
            other = self.block(stmt.orelse, self.after(stmt.test, False, state))
            if stmt.orelse and stops(stmt.orelse, self.facts):
                other = None
            return None if first is None and other is None else self.join(first, other)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            start = state
            for _ in range(3):
                inner = dict(start)
                if isinstance(stmt, ast.While):
                    self.look(stmt.test, inner)
                else:
                    self.look(stmt.iter, inner)
                    self.assign(stmt.target, self.level(stmt.iter, inner), inner)
                after = self.join(start, inner, self.block(stmt.body, inner))
                if after == start:
                    break
                start = after
            return self.join(start, self.block(stmt.orelse, dict(start)))
        if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            done = self.block(stmt.body, dict(state))
            # An exception can leave the body between any two statements.
            broken = self.join(state, done)
            for inner in walk_tree(ast.Module(body=stmt.body, type_ignores=[])):
                if isinstance(inner, ast.Assign):
                    for target in inner.targets:
                        self.assign(target, max(self.level(inner.value, broken), self.level(target, broken)), broken)
            ends = [None if done is None else self.block(stmt.orelse, done)]
            ends += [self.block(h.body, dict(broken)) for h in stmt.handlers]
            live = [e for e in ends if e is not None]
            result = self.block(stmt.finalbody, self.join(*live) if live else dict(broken))
            return result if live else None
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            state = dict(state)
            for item in stmt.items:
                self.look(item.context_expr, state)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, self.level(item.context_expr, state), state)
            return self.block(stmt.body, state)
        if isinstance(stmt, ast.Match):
            self.look(stmt.subject, state)
            level, ends = self.level(stmt.subject, state), [state]
            for case in stmt.cases:
                inner = dict(state)
                for p in walk_tree(case.pattern):
                    name = getattr(p, "name", None) or getattr(p, "rest", None)
                    if isinstance(name, str) and level:
                        inner[name] = level
                self.look(case.guard, inner)
                ends.append(self.block(case.body, inner))
            return self.join(*ends)
        state = dict(state)
        self.look(stmt, state)
        if isinstance(stmt, ast.Return):
            self.returned = self.returned or bool(self.level(stmt.value, state))
        return None if stops([stmt], self.facts) else state

    def opened(self, modules, file):
        """Calls that open, move or delete a file named by an unconfined value."""
        for call, state in self.calls.items():
            if not state:
                continue
            func = call.func
            paths = file_arguments(call, modules.origin(file, dotted(func)) if dotted(func) else "")
            if isinstance(func, ast.Attribute) and (
                func.attr in PATH_ONLY or func.attr in PATH_SHARED and is_path(func.value, self.bound)
            ):
                paths = [func.value]
                if func.attr in {"rename", "replace"}:
                    paths += call.args[:1]
            if any(self.level(p, state) == FULL for p in paths):
                yield call

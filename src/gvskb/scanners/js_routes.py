"""Which handlers an Express application really serves, and what runs before them.

Each file is reduced to ordered events on its applications and routers. A route is
judged only by the layers registered before it, so one unknown layer does not hide
the rest of an application. No source text or syntax tree is retained.
"""

import re
from dataclasses import dataclass, field
from posixpath import dirname, join, normpath

from ._ts_parse import unwrap, walk

EXT = (".js", ".jsx", ".mjs", ".ts", ".tsx", ".mts", ".cjs", ".cts")
FUNCTIONS = {"arrow_function", "function_expression", "function_declaration", "method_definition"}
_VERBS = {"get", "post", "put", "patch", "delete", "options", "head", "all"}
_DECLARATIONS = {"lexical_declaration", "variable_declaration"}
_TERMINAL = "stop"  # A handler that never calls next().
_NOTHING = frozenset()  # Shared, because most handlers and routes have nothing to record.

# Layers that add data or headers but never change or judge the query, body or route
# parameters. Each entry says why it is safe to look past the layer.
_LAYERS = {
    "express-session": "adds req.session",
    "cookie-session": "adds req.session",
    "cookie-parser": "adds req.cookies",
    "helmet": "sets response headers",
    "cors": "sets response headers",
    "compression": "wraps the response",
    "serve-favicon": "answers one fixed address",
    "connect-flash": "adds req.flash",
    "express-flash": "adds req.flash",
    "express-fileupload": "adds req.files",
    "express-ejs-layouts": "wraps res.render",
    "response-time": "sets a response header",
    "csurf": "compares a token",
    "express-rate-limit": "counts requests",
}
_CONTROLS = {"csurf": "csrf", "express-rate-limit": "rate"}
_FIELDS = {"query", "body", "params", "files", "file", "headers", "cookies", "url", "originalUrl", "path"}
_JUDGED = {"query", "body", "params", "files", "file"}
_REQUEST_CALLS = {
    "isAuthenticated",
    "isUnauthenticated",
    "flash",
    "logout",
    "logOut",
    "get",
    "header",
    "accepts",
    "is",
    "csrfToken",
}
# Functions that receive an application without adding layers to it.
_SERVERS = re.compile(r"(?:^|\.)(?:create(?:Secure)?Server|Server|listen|log|debug|info)$")


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _text(node):
    return node.text.decode("utf8", "replace") if node is not None and node.end_byte - node.start_byte <= 256 else ""


def _items(node):
    return [n for n in node.named_children if n.type != "comment"] if node is not None else []


def _args(call):
    return [unwrap(n) for n in _items(_field(call, "arguments"))]


def _string(node):
    return _text(node)[1:-1] if node is not None and node.type == "string" else None


def _params(fn):
    nodes = _items(_field(fn, "parameters")) or [_field(fn, "parameter")]
    found = []
    for n in nodes:
        if n is not None:
            inner = _field(n, "pattern") or _field(n, "left") or n
            found.append(_text(inner) if inner.type == "identifier" else "")
    return found


def _required(node):
    """The module named by `require("x")`."""
    if node is not None and node.type == "call_expression" and _text(_field(node, "function")) == "require":
        args = _args(node)
        return _string(args[0]) if len(args) == 1 else None
    return None


def effects(fn):
    """Request fields a middleware may change or judge, "stop", or None if unknown."""
    names = _params(fn)
    if len(names) == 4:
        return _NOTHING  # Error handlers do not run before a route.
    if len(names) != 3:
        return _TERMINAL if len(names) < 3 and all(names) else None
    if not all(names):
        return None
    req, _, following = names
    touched, passes = set(), False
    stack = [_field(fn, "body")]
    while stack:
        n = stack.pop()
        if n is None:
            continue
        if n.type in FUNCTIONS and req in _params(n):
            continue
        stack.extend(n.named_children)
        if n.type == "shorthand_property_identifier" and _text(n) == req:
            return None
        if n.type != "identifier":
            continue
        parent = n.parent
        if _text(n) == following:
            # next(error) leaves for the error handler, not for the next route.
            failed = parent.type == "call_expression" and _args(parent) and _string(_args(parent)[0]) != "route"
            passes = passes or parent.type in {"call_expression", "arguments"} and not failed
        if _text(n) != req:
            continue
        if parent.type == "variable_declarator" and _field(parent, "value") == n:
            pattern = _field(parent, "name")
            if pattern.type != "object_pattern" or any(c.type == "rest_pattern" for c in pattern.named_children):
                return None
            for item in pattern.named_children:
                key = _text(_field(item, "key") or _field(item, "left") or item)
                if key in _JUDGED:
                    touched.add(key)
            continue
        if parent.type != "member_expression" or _field(parent, "object") != n:
            # passport.authenticate("name")(req, res, next) only decides who may continue.
            call = parent.parent if parent.type == "arguments" else None
            inner = _field(_field(call, "function"), "function") if call is not None else None
            if inner is not None and _text(inner) == "passport.authenticate":
                passes = True
                continue
            return None
        key = _text(_field(parent, "property"))
        top = parent
        while top.parent.type in {"member_expression", "subscript_expression"} and _field(top.parent, "object") == top:
            top = top.parent
        written = (
            top.parent.type in {"assignment_expression", "augmented_assignment_expression"}
            and _field(top.parent, "left") == top
            or top.parent.type == "update_expression"
            or top.parent.type == "unary_expression"
            and top.parent.children[0].type == "delete"
        )
        if key in _JUDGED:
            touched.add(key)
        elif key in _FIELDS and written:
            # A rewritten address may be parsed again into the query and parameters.
            touched.update({key} if key in {"headers", "cookies"} else {"url", "query", "params"})
        elif parent.parent.type == "call_expression" and _field(parent.parent, "function") == parent:
            if key not in _REQUEST_CALLS:
                return None
    return (frozenset(touched) if touched else _NOTHING) if passes else _TERMINAL


@dataclass(slots=True)
class Scope:
    """Events of one function body, or of the file itself."""

    params: list = field(default_factory=list)
    owners: dict = field(default_factory=dict)  # name -> "app" or "router"
    names: dict = field(default_factory=dict)  # name -> reference it stands for
    events: list = field(default_factory=list)
    single: set = field(default_factory=set)
    returns: str = ""


def _single(statements):
    """Names in a block that hold one value for their whole life."""
    counts = {}
    for stmt in statements:
        inside = 0  # End of the nested function being visited.
        for n in walk(stmt):
            if n.type in FUNCTIONS and n.end_byte > inside:
                inside = n.end_byte
            if n.type == "variable_declarator":
                if n.start_byte >= inside:
                    key = _text(_field(n, "name"))
                    counts[key] = counts.get(key, 0) + 1
            elif n.type in {"assignment_expression", "augmented_assignment_expression"}:
                key = _text(_field(n, "left"))
                counts[key] = counts.get(key, 0) + 2
            elif n.type == "update_expression":
                key = _text(_field(n, "argument"))
                counts[key] = counts.get(key, 0) + 2
    return {k for k, v in counts.items() if v == 1}


class Reader:
    """Turn the statements of a parsed file into scopes. References are plain tuples."""

    def __init__(self, mod, root):
        self.mod, self.root = mod, root
        self.scopes = mod.scopes
        self.top = Scope()
        self.scopes[""] = self.top

    def spec(self, name):
        return self.mod.imports.get(name, ("", ""))

    def library(self, node):
        """(package, member) behind a callee such as `express.Router` or `require("x").y`."""
        node = unwrap(node)
        if node is None:
            return "", ""
        if required := _required(node):
            return required, ""
        if node.type == "member_expression":
            package, member = self.library(_field(node, "object"))
            return (package, ".".join(filter(None, (member, _text(_field(node, "property")))))) if package else ("", "")
        if node.type == "identifier":
            package, member = self.spec(_text(node))
            if package and not package.startswith("."):
                return package, "" if member in {"*", "default"} else member
        return "", ""

    def owner_kind(self, value):
        if value is None or value.type not in {"call_expression", "new_expression"}:
            return ""
        package, member = self.library(_field(value, "function") or _field(value, "constructor"))
        if package == "express":
            return {"": "app", "Router": "router"}.get(member, "")
        return ""

    def standard(self, call):
        """A layer from a known package. Returns its control name, "" or None."""
        if call.type != "call_expression":
            return None
        package, member = self.library(_field(call, "function"))
        args = _args(call)
        if package in _LAYERS and not member or package == "express-rate-limit" and member == "rateLimit":
            return _CONTROLS.get(package, "")
        if package == "helmet" and member:
            return ""
        if package == "morgan" and not member:
            return "" if args and args[0].type == "string" else None
        if package == "passport" and member in {"initialize", "session", "authenticate"}:
            return "" if len(args) < 3 else None
        if package == "body-parser" or package == "express" and member in {"json", "urlencoded", "raw", "text"}:
            if member not in {"json", "urlencoded", "raw", "text"} or len(args) > 1:
                return None
            # `verify`, `reviver` and `type` accept functions that see the body.
            plain = {"true", "false", "string", "number"}
            if args and not (
                args[0].type == "object"
                and all(p.type == "pair" and _field(p, "value").type in plain for p in _items(args[0]))
            ):
                return None
            return ""
        return "" if package == "express" and member == "static" else None

    def ref(self, node, scope, depth=0):
        node = unwrap(node)
        if node is None or depth > 8:
            return ("?",)
        if node.type in FUNCTIONS:
            return ("fn", node.start_byte, effects(node))
        if node.type == "identifier":
            name = _text(node)
            known = scope.names.get(name) or self.top.names.get(name)
            return known if known and name not in scope.params else ("name", name)
        if required := _required(node):
            return ("module", required, "")
        if node.type == "member_expression":
            base = self.ref(_field(node, "object"), scope, depth + 1)
            member = _text(_field(node, "property"))
            if base[0] in {"call", "wrap"} and member:
                return ("new", base[1], member)  # A member of the object that a function returns.
            if base[0] in {"name", "module", "new"} and member:
                return (*base[:-1], ".".join(filter(None, (base[-1], member))))
            return ("?",)
        if node.type == "new_expression":
            target = self.ref(_field(node, "constructor"), scope, depth + 1)
            return ("new", target, "") if target[0] in {"name", "module"} else ("?",)
        if node.type == "call_expression":
            control = self.standard(node)
            if control is not None:
                return ("std", control)
            callee = unwrap(_field(node, "function"))
            args = _args(node)
            if callee is not None and callee.type == "member_expression":
                if _text(_field(callee, "property")) == "bind":
                    return self.ref(_field(callee, "object"), scope, depth + 1)
            target = self.ref(callee, scope, depth + 1)
            if target[0] in {"?", "std", "fn"}:
                return ("?",)
            if len(args) == 1:
                inner = self.ref(args[0], scope, depth + 1)
                if inner[0] in {"name", "module", "new", "fn", "call"}:
                    return ("wrap", target, inner)
            return ("call", target)
        return ("?",)

    def refs(self, node, scope):
        node = unwrap(node)
        if node is not None and node.type == "array":
            return [r for n in _items(node) for r in self.refs(n, scope)]
        return [self.ref(node, scope)]

    def owner(self, node, scope):
        """An application or router visible here, a parameter, or a name from outside."""
        node = unwrap(node)
        if node is None or node.type != "identifier":
            return ""
        name = _text(node)
        if name in scope.owners or name in scope.params:
            return name
        return name if name in self.top.owners else ""

    def registration(self, call, scope):
        """Events of `app.get(...)`, `app.use(...)` and `app.route("/x").get(...)`."""
        fn = _field(call, "function")
        if fn is None or fn.type != "member_expression":
            return False
        method = _text(_field(fn, "property"))
        base = unwrap(_field(fn, "object"))
        args = _args(call)
        owner = self.owner(base, scope)
        path = None
        if not owner:
            chain = []
            while base is not None and base.type == "call_expression":
                inner = _field(base, "function")
                if inner is None or inner.type != "member_expression":
                    return False
                name = _text(_field(inner, "property"))
                chain.append((name, base))
                base = unwrap(_field(inner, "object"))
                if name == "route":
                    break
            owner = self.owner(base, scope)
            if not owner or not chain or chain[-1][0] != "route":
                return False
            path = _string(_args(chain[-1][1])[0]) if _args(chain[-1][1]) else None
            for name, step in [*reversed(chain[:-1]), (method, call)]:
                self.add(owner, name, path, _args(step), scope)
            return True
        if method == "route":
            return True
        if method in _VERBS | {"use", "param"} and args:
            first = args[0]
            if method == "param":
                scope.events.append(("layer", owner, None, [("?",)]))
                return True
            if method != "use" and len(args) < 2:
                return True
            named = first.type in {"string", "template_string", "regex", "array", "binary_expression"}
            if first.type == "array" and any(x.type in FUNCTIONS | {"identifier"} for x in _items(first)):
                named = False
            path = _string(first)
            rest = args[1:] if named or method != "use" else args
            self.add(owner, method, path if named or method != "use" else "/", rest, scope)
        return True

    def add(self, owner, method, path, nodes, scope):
        refs = [r for n in nodes for r in self.refs(n, scope)]
        if not refs:
            return
        if method == "use":
            scope.events.append(("layer", owner, path, refs))
        elif method in _VERBS:
            scope.events.append(("route", owner, path, refs))

    def statements(self, nodes, scope, depth=0):
        single = _single(nodes) if depth == 0 else None
        if single is not None:
            scope.single = single
        for stmt in nodes:
            self.statement(stmt, scope, depth)

    def statement(self, stmt, scope, depth):
        if stmt is None or depth > 12:
            return
        if stmt.type == "export_statement":
            stmt = _field(stmt, "declaration") or _field(stmt, "value")
            if stmt is None:
                return
        if stmt.type in _DECLARATIONS:
            for item in _items(stmt):
                name, value = _field(item, "name"), unwrap(_field(item, "value"))
                if name is None or value is None:
                    continue
                if name.type == "identifier" and _text(name) in scope.single:
                    if kind := self.owner_kind(value):
                        scope.owners[_text(name)] = kind
                        continue
                    if value.type in {"member_expression", "new_expression", "identifier", "call_expression"}:
                        known = self.ref(value, scope)
                        if known[0] != "?" and known != ("name", _text(name)) and not _required(value):
                            scope.names[_text(name)] = known
                self.passed(value, scope, depth)
            return
        if stmt.type == "return_statement":
            values = _items(stmt)
            if len(values) == 1 and (name := self.owner(values[0], scope)):
                scope.returns = name
            elif values:
                self.passed(unwrap(values[0]), scope, depth)
            return
        if stmt.type == "expression_statement":
            expr = unwrap(_items(stmt)[0]) if _items(stmt) else None
            if expr is not None and expr.type == "assignment_expression":
                expr = unwrap(_field(expr, "right"))
                if expr is not None and expr.type in FUNCTIONS:
                    return
            self.passed(expr, scope, depth)
            return
        if stmt.type in FUNCTIONS or stmt.type in {"class_declaration", "import_statement"}:
            return
        for child in _items(stmt):
            if child.type.endswith("statement") or child.type in _DECLARATIONS | {
                "statement_block",
                "else_clause",
                "catch_clause",
                "finally_clause",
                "switch_body",
                "switch_case",
                "switch_default",
            }:
                self.statement(child, scope, depth + 1)

    def passed(self, expr, scope, depth):
        """A call statement: a registration, a setup function, or a callback body."""
        while expr is not None and expr.type in {"await_expression", "unary_expression"} and expr.named_children:
            expr = unwrap(expr.named_children[-1])
        if expr is None or expr.type not in {"call_expression", "new_expression"} or depth > 12:
            return
        if expr.type == "call_expression" and self.registration(expr, scope):
            return
        callee = unwrap(_field(expr, "function") or _field(expr, "constructor"))
        args = _args(expr)
        given = []
        for i, arg in enumerate(args):
            name = self.owner(arg, scope)
            if not name and arg.type == "object":
                for item in _items(arg):
                    inner = self.owner(_field(item, "value"), scope) if item.type == "pair" else ""
                    if item.type == "shorthand_property_identifier" and _text(item) in {*scope.owners, *scope.params}:
                        inner = _text(item)
                    if inner:
                        given.append((-1, inner))
            elif name:
                given.append((i, name))
        if callee is not None and callee.type in FUNCTIONS:
            self.body(callee, scope, depth)  # (async () => { ... })()
        elif callee is not None and not (given and _SERVERS.search(_text(callee))):
            target = self.ref(callee, scope)
            if given or target[0] == "name":
                scope.events.append(("call", target, tuple(given)))
        elif callee is not None and callee.type == "member_expression":
            self.passed(unwrap(_field(callee, "object")), scope, depth + 1)
        if callee is not None and callee.type == "member_expression" and not given:
            self.passed(unwrap(_field(callee, "object")), scope, depth + 1)
        for arg in args:
            if arg.type in FUNCTIONS:
                self.body(arg, scope, depth)

    def body(self, fn, scope, depth):
        """Statements of an inline callback belong to the scope that starts it."""
        block = _field(fn, "body")
        hidden = {p for p in _params(fn) if p}
        if hidden & (set(scope.owners) | set(scope.params) | set(self.top.owners)):
            return
        if block is None:
            return
        if block.type == "statement_block":
            scope.single = scope.single | _single(_items(block))
            for stmt in _items(block):
                self.statement(stmt, scope, depth + 1)
        else:
            self.passed(unwrap(block), scope, depth + 1)

    def function(self, key, fn):
        """Record a named function that may set up routes or build a router."""
        block = _field(fn, "body")
        if block is None or key in self.scopes:
            return
        scope = Scope(params=_params(fn))
        if block.type == "statement_block":
            self.statements(_items(block), scope)
        else:
            self.passed(unwrap(block), scope, 0)
        if scope.events or scope.owners or scope.returns:
            self.scopes[key] = scope


def members(fn, body):
    """Functions reachable as members of what a class, constructor or factory creates."""
    if body is None:
        return
    if body.type == "class_body":
        for item in _items(body):
            name = _text(_field(item, "name") or _field(item, "property"))
            value = item if item.type == "method_definition" else unwrap(_field(item, "value"))
            if name == "constructor":
                yield from members(item, _field(item, "body"))
            elif name and value is not None and value.type in FUNCTIONS:
                yield name, value
        return
    if body.type == "parenthesized_expression":
        body = unwrap(body)
    if body.type == "object":
        for item in _items(body):
            value = item if item.type == "method_definition" else unwrap(_field(item, "value"))
            name = _text(_field(item, "name") or _field(item, "key")).strip("'\"")
            if name and value is not None and value.type in FUNCTIONS:
                yield name, value
        return
    if body.type != "statement_block":
        return
    for stmt in _items(body):
        if stmt.type == "return_statement" and _items(stmt):
            value = unwrap(_items(stmt)[0])
            if value.type == "object":
                yield from members(fn, value)
        expr = unwrap(_items(stmt)[0]) if stmt.type == "expression_statement" and _items(stmt) else None
        if expr is not None and expr.type == "assignment_expression":
            left, right = _field(expr, "left"), unwrap(_field(expr, "right"))
            if left.type == "member_expression" and _field(left, "object").type == "this" and right.type in FUNCTIONS:
                yield _text(_field(left, "property")), right


def returned_function(fn):
    """The function that a simple factory returns."""
    body = unwrap(_field(fn, "body"))
    if body is None or body.type in FUNCTIONS:
        return body
    if body.type != "statement_block":
        return None
    values = [unwrap(_items(s)[0]) for s in _items(body) if s.type == "return_statement" and _items(s)]
    return values[0] if len(values) == 1 and values[0].type in FUNCTIONS else None


def _bindings(mod, root):
    """CommonJS imports, in any declaration that is not reassigned."""
    single = _single(root.named_children)
    for stmt in root.named_children:
        if stmt.type not in _DECLARATIONS:
            continue
        for item in _items(stmt):
            name, value = _field(item, "name"), unwrap(_field(item, "value"))
            member = ""
            while value is not None and value.type == "member_expression":
                member = ".".join(filter(None, (_text(_field(value, "property")), member)))
                value = unwrap(_field(value, "object"))
            spec = _required(value)
            if not spec or name is None or "." in member:
                continue
            if name.type == "identifier" and _text(name) in single:
                mod.imports.setdefault(_text(name), (spec, member or "*"))
            elif name.type == "object_pattern" and not member:
                for part in _items(name):
                    key = _text(_field(part, "key") or part)
                    alias = _text(_field(part, "value") or part)
                    if key.isidentifier() and alias.isidentifier():
                        mod.imports.setdefault(alias, (spec, key))


def collect(mod, root):
    """Fill a module summary with its exports, handlers and route events."""
    _bindings(mod, root)
    reader = Reader(mod, root)
    named = []

    def keep(key, node):
        """Remember a value under the name that other files or routes use for it."""
        node = unwrap(node)
        if node is None or not key or len(mod.handlers) > 2000:
            return
        if node.type in FUNCTIONS:
            entry = key, False
            mod.handlers[entry] = node.start_byte
            mod.effects[entry] = effects(node)
            if made := returned_function(node):
                mod.handlers[key, True] = made.start_byte
                mod.effects[key, True] = effects(made)
            named.append((key, node))
            for name, fn in members(node, _field(node, "body")):
                keep(key + "." + name, fn)
        elif node.type in {"class_declaration", "class", "class_expression", "abstract_class_declaration"}:
            for name, fn in members(node, _field(node, "body")):
                keep(key + "." + name, fn)
        elif node.type == "object":
            for name, fn in members(node, node):
                keep(key + "." + name, fn)

    exported = []

    def export(key, node):
        """One exported value: a local name, a required module or an expression."""
        node = unwrap(node)
        if node is None:
            return
        spec = _required(node)
        if spec:
            mod.exports[key] = (spec, "default")
        elif node.type == "identifier":
            mod.exports[key] = ("", _text(node))
        else:
            local = "module.exports" if key == "default" else "module.exports." + key
            mod.exports.setdefault(key, ("", local))
            local = mod.exports[key][1] or local
            keep(local, node)
            exported.append((local, node))

    for stmt in root.named_children:
        inner = stmt
        if stmt.type == "export_statement":
            inner = _field(stmt, "declaration") or _field(stmt, "value")
            if inner is None:
                continue
            if any(c.type == "default" for c in stmt.children) and not _text(_field(inner, "name")):
                export("default", inner)
                continue
        if inner.type in _DECLARATIONS:
            for item in _items(inner):
                name = _text(_field(item, "name"))
                if name.isidentifier():
                    keep(name, _field(item, "value"))
                    if inner is not stmt:
                        mod.exports.setdefault(name, ("", name))
        elif name := _text(_field(inner, "name")):
            keep(name, inner)
            if inner is not stmt:
                default = any(c.type == "default" for c in stmt.children)
                mod.exports.setdefault("default" if default else name, ("", name))
        elif inner.type == "expression_statement" and _items(inner):
            expr = unwrap(_items(inner)[0])
            while expr is not None and expr.type == "assignment_expression":
                left, right = _text(_field(expr, "left")), unwrap(_field(expr, "right"))
                if left == "module.exports" and right.type == "object":
                    for item in _items(right):
                        key = _text(_field(item, "key") or _field(item, "name") or item).strip("'\"")
                        if item.type in {"pair", "method_definition", "shorthand_property_identifier"}:
                            if key.isidentifier() and item.type == "shorthand_property_identifier":
                                mod.exports[key] = ("", key)
                            elif key.isidentifier():
                                export(key, _field(item, "value") if item.type == "pair" else item)
                elif left == "module.exports":
                    export("default", right)
                elif re.fullmatch(r"(?:module\.)?exports\.\w+", left):
                    export(left.rpartition(".")[2], right)
                expr = right
    reader.statements(root.named_children, reader.top)
    for local, node in exported:
        known = reader.ref(node, reader.top) if node.type in {"new_expression", "call_expression"} else ("?",)
        if known[0] != "?":
            reader.top.names[local] = known
        if kind := reader.owner_kind(node):
            reader.top.owners[local] = kind
    for key, fn in named:
        reader.function(key, fn)
    # It calls itself, which would keep the syntax tree until the next full garbage collection.
    keep = None  # noqa: F811


def _file(modules, path, spec):
    if not spec.startswith("."):
        return None
    base = normpath(join(dirname(path), spec))
    names = [base] + [base + s for s in EXT] + [base + "/index" + s for s in EXT]
    if base.endswith((".js", ".mjs", ".cjs")):  # TypeScript imports name the compiled file.
        names += [base.rpartition(".")[0] + s for s in (".ts", ".tsx", ".mts", ".cts")]
    found = [x for x in names if x in modules]
    return found[0] if len(found) == 1 else None


def _exported(modules, path, member, rest, depth):
    """Follow one export to the local name that holds it."""
    if path is None or depth > 10:
        return None
    mod = modules[path]
    entry = mod.exports.get(member)
    if entry is None:
        if member != "default" and "default" in mod.exports:
            # module.exports = object; the member lives on that object.
            return _exported(modules, path, "default", ".".join(filter(None, (member, rest))), depth + 1)
        return None
    spec, name = entry
    if spec:
        return _exported(modules, _file(modules, path, spec), name, rest, depth + 1)
    return locate(modules, path, name, rest, depth + 1)


def locate(modules, path, name, rest="", depth=0):
    """(file, local name, member) for a name used in a file, or None outside the project."""
    if depth > 10:
        return None
    mod = modules[path]
    if (name, False) in mod.handlers or name in mod.scopes and name:
        return path, name, rest
    head, _, tail = name.partition(".")
    if head in mod.imports:
        spec, member = mod.imports[head]
        rest = ".".join(filter(None, (tail, rest)))
        target = _file(modules, path, spec)
        if target is None:
            return None
        if member == "*":
            member, _, rest = rest.partition(".") if rest else ("default", "", "")
        return _exported(modules, target, member, rest, depth + 1)
    return path, head, ".".join(filter(None, (tail, rest)))


def _place(modules, path, ref):
    """Like locate(), for the references produced by Reader.ref()."""
    if ref[0] == "name":
        return locate(modules, path, ref[1])
    if ref[0] == "module":
        member, _, rest = ref[2].partition(".") if ref[2] else ("default", "", "")
        return _exported(modules, _file(modules, path, ref[1]), member, rest, 0)
    if ref[0] == "new":
        found = _place(modules, path, ref[1])
        return (found[0], found[1], ".".join(filter(None, (found[2], ref[2])))) if found else None
    return None


def _handler(modules, path, ref):
    """(file, key, built by a call) of the function a reference names."""
    built = ref[0] == "call"
    found = _place(modules, path, ref[1] if built else ref)
    if not found:
        return None
    file, name, member = found
    mod = modules[file]
    key = ".".join(filter(None, (name, member)))
    if (key, built) not in mod.handlers and member:
        # An instance held in a variable: `const pages = new Pages()`.
        inner = mod.scopes[""].names.get(name)
        if inner and inner[0] == "new":
            again = _place(modules, file, ("new", inner[1], ".".join(filter(None, (inner[2], member)))))
            if again:
                file, key = again[0], ".".join(filter(None, again[1:]))
                mod = modules[file]
    elif (key, built) not in mod.handlers:
        inner = mod.scopes[""].names.get(name)
        if inner and inner[0] in {"name", "module", "new"} and inner != ref:
            return _handler(modules, file, inner)
    return (file, key, built) if (key, built) in mod.handlers else None


def _layer(modules, path, ref, depth=0):
    """(changed fields, control) of a layer reference, "stop", or None if unknown."""
    if ref[0] == "std":
        return _NOTHING, ref[1]
    if ref[0] == "fn":
        done = ref[2]
    else:
        if ref[0] == "?" or depth > 6:
            return None
        if ref[0] in {"name", "module"}:
            found = _place(modules, path, ref)
            if found and not found[2]:
                held = modules[found[0]].scopes[""].names.get(found[1])
                if held and held != ref:
                    return _layer(modules, found[0], held, depth + 1)
        hit = _handler(modules, path, ref)
        if not hit:
            return None
        done = modules[hit[0]].effects.get(hit[1:])
    if done == _TERMINAL:
        return _TERMINAL
    return None if done is None else (done, "")


def _overlap(prefix, path, exact=False):
    """Could a layer mounted at `prefix` run before a route at `path`?"""
    if prefix is None or path is None:
        return True
    if re.search(r"[*:(?+\[]", prefix + path):
        return True
    prefix, path = prefix.rstrip("/").lower(), path.rstrip("/").lower()
    return path == prefix or not exact and (not prefix or path.startswith(prefix + "/"))


class _Trace:
    def __init__(self, modules):
        self.modules = modules
        self.found = []
        self.steps = 0

    def follow(self, path, key, owner, before, base, stack=()):
        """Walk one owner's events. `before` grows as layers are added."""
        mark = (path, key, owner)
        scope = self.modules[path].scopes.get(key)
        self.steps += 1
        if scope is None or mark in stack or len(stack) > 8 or self.steps > 5000:
            before.append((None, None, ""))
            return before
        stack = (*stack, mark)
        for event in scope.events:
            if event[0] == "call":
                self.call(path, key, event, owner, before, base, stack)
                continue
            kind, name, place, refs = event
            if name != owner:
                continue
            if kind == "route":
                full = None if base is None or place is None else base.rstrip("/") + place
                own = list(before)
                for ref in refs[:-1]:
                    own.append((full, *self.judge(path, ref)))
                self.found.append((path, refs[-1], full, own))
                # A handler that calls next() can judge a later route on the same address.
                last = _layer(self.modules, path, refs[-1])
                if last != _TERMINAL and (last is None and place is None or last and last[0]):
                    before.append((full, *(last or (None, "")), True))
                continue
            full = None if base is None or place is None else base.rstrip("/") + place
            for ref in refs:
                if not self.mount(path, key, ref, before, full, stack):
                    before.append((full, *self.judge(path, ref)))
        return before

    def judge(self, path, ref):
        done = _layer(self.modules, path, ref)
        return (None, "") if done is None or done == _TERMINAL else done

    def mount(self, path, key, ref, before, base, stack):
        """Routes of a router mounted with app.use(). False if it is not a router."""
        modules = self.modules
        if ref[0] == "name" and ref[1] in modules[path].scopes[key].owners:
            self.follow(path, key, ref[1], list(before), base, stack)
            return True
        built = ref[0] in {"call", "wrap"}
        found = _place(modules, path, ref[1] if built else ref)
        if not found or found[2]:
            return False
        file, name, _ = found
        if not built:
            if name not in modules[file].scopes[""].owners:
                return False
            self.follow(file, "", name, list(before), base, stack)
            return True
        scope = modules[file].scopes.get(name)
        if scope is None or not scope.returns:
            return False
        seen = list(before)
        if scope.returns not in scope.owners and scope.returns in modules[file].scopes[""].owners:
            self.follow(file, "", scope.returns, seen, base, stack)
        self.follow(file, name, scope.returns, seen, base, stack)
        return True

    def call(self, path, key, event, owner, before, base, stack):
        """`routes(app)` may add layers and routes. An unseen body counts as unknown."""
        _, ref, given = event
        slots = [i for i, name in given if name == owner]
        found = _place(self.modules, path, ref)
        scope = self.modules[found[0]].scopes.get(found[1]) if found and not found[2] else None
        if not slots:
            # A local function can still use the owner from the enclosing file.
            if scope and found[0] == path and owner not in {*scope.owners, *scope.params}:
                if any(e[0] != "call" and e[1] == owner for e in scope.events):
                    self.follow(path, found[1], owner, before, base, stack)
            return
        for slot in slots:
            if scope is None or slot < 0 or slot >= len(scope.params) or not scope.params[slot]:
                known = found and not found[2] and (found[1], False) in self.modules[found[0]].handlers
                if not known or slot < 0:
                    before.append((None, None, ""))
            else:
                self.follow(found[0], found[1], scope.params[slot], before, base, stack)


def index(modules):
    """file -> {offset: (changed fields, controls, written in the registration)}"""
    trace = _Trace(modules)
    for path, mod in modules.items():
        for key, scope in mod.scopes.items():
            for owner, kind in scope.owners.items():
                if kind == "app":
                    trace.follow(path, key, owner, [], "")
    result = {}
    for path, ref, place, before in trace.found:
        layers = [(b[1], b[2]) for b in before if _overlap(b[0], place, len(b) > 3)]
        if any(touched is None for touched, _ in layers):
            continue
        inline = ref[0] == "fn"
        while ref[0] == "wrap":
            hit = _place(modules, path, ref[1])
            if not hit or hit[2] or hit[1] not in modules[hit[0]].wrappers:
                break
            ref = ref[2]
        if ref[0] == "fn":
            file, offset = path, ref[1]
        else:
            hit = _handler(modules, path, ref) if ref[0] != "wrap" else None
            if not hit:
                continue
            file, offset = hit[0], modules[hit[0]].handlers[hit[1:]]
        touched = _NOTHING.union(*(t for t, _ in layers)) or _NOTHING
        controls = frozenset(c for _, c in layers if c) or _NOTHING
        old = result.setdefault(file, {}).get(offset)
        if old:
            touched, controls = touched & old[0], controls & old[1]
        result[file][offset] = (touched, controls, inline)
    return result

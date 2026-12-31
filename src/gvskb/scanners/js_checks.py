"""Judge the checks that a file applies to one value. Only an exact comparison counts as a proof."""

import re

from ._ts_parse import unwrap, walk
from .js_source_review import _FUNCTION, _args, _field, _name, _string, _text

_WRAPPERS = {
    "parenthesized_expression", "as_expression", "non_null_expression", "await_expression", "satisfies_expression",
    "type_assertion",
}  # fmt: skip
_COPIES = {"trim", "toLowerCase", "toUpperCase", "toString", "normalize", "trimStart", "trimEnd"}
_READS = {
    "includes", "indexOf", "has", "some", "every", "find", "filter", "map", "forEach", "get", "keys", "values",
    "entries", "join", "length", "size", "slice", "concat", "findIndex",
}  # fmt: skip
_QUIET = re.compile(r"^(?:console|logger|log|winston|debug|res|response|reply)\b|^next$")
_ORIGIN = re.compile(r"https?://[^/?#\s@\\]+/.*", re.I)
_WORDS = (b"===", b"==", b"includes", b"has", b"startsWith", b"test(", b"indexOf", b"switch", b" in ", b"endsWith")


def request_fields(pattern, prefix, depth=0):
    """Names bound by a destructured request parameter -> the request field that each one holds."""
    names = {}
    for item in pattern.named_children if pattern is not None and pattern.type == "object_pattern" and depth < 4 else ():
        key = _text(_field(item, "key") or (_field(item, "left") if item.type == "object_assignment_pattern" else item))
        value = _field(item, "value") if item.type == "pair_pattern" else item
        if value is not None and value.type in {"assignment_pattern", "object_assignment_pattern"}:
            value = _field(value, "left")
        if value is None or not key.isidentifier():
            continue
        if value.type == "object_pattern":
            names.update(request_fields(value, prefix + "." + key, depth + 1))
        elif _text(value).isidentifier():
            names[_text(value)] = prefix + "." + key
    return names


_LIMIT = 300_000  # Nodes that one file may cost.


class Facts:
    """What a file says about its own constants. Each question is answered once."""

    def __init__(self, root):
        self.root, self.known, self.bound, self.judged = root, {}, {}, {}
        self.left = _LIMIT

    @property
    def spent(self):
        """The file is too large to judge. Callers must then answer "not proven"."""
        return self.left <= 0

    def walk(self, node):
        for n in walk(node):
            self.left -= 1
            if self.spent:
                return
            yield n

    def constant(self, name):
        """(kind, node) of a top-level `const`: "list", "changed", "text", "regex", "function" or ""."""
        if name not in self.known:
            self.known[name] = self._constant(name)
        return self.known[name]

    def of(self, node):
        """`constant` for a name at this place. A parameter or local variable of the same name hides it."""
        name = _text(node)
        for scope in _outward(node):
            if scope.type in _FUNCTION and name in self._local_names(scope):
                return "", None
        return self.constant(name)

    def _local_names(self, scope):
        if scope.start_byte not in self.bound:
            names = self.bound[scope.start_byte] = set()
            parts = [_field(scope, "parameters") or _field(scope, "parameter")]
            for n in walk(_field(scope, "body") or scope):
                if n.type in {"variable_declarator", "function_declaration", "catch_clause"}:
                    parts.append(_field(n, "name") or _field(n, "parameter"))
            for part in filter(None, parts):
                names.update(_text(t) for t in walk(part) if not t.children)
        return self.bound[scope.start_byte]

    def _constant(self, name):
        for stmt in self.root.named_children:
            if stmt.type == "export_statement":
                stmt = _field(stmt, "declaration") or _field(stmt, "value") or stmt
            if stmt.type == "function_declaration" and _text(_field(stmt, "name")) == name:
                return "function", stmt
            if stmt.type not in {"lexical_declaration", "variable_declaration"}:
                continue
            for item in stmt.named_children:
                if item.type != "variable_declarator" or _text(_field(item, "name")) != name:
                    continue
                value = unwrap(_field(item, "value"))
                if value is None:
                    return "changed", None
                if stmt.children[0].type != "const" and self._assigned(name):
                    return "changed", None
                if value.type in _FUNCTION:
                    return "function", value
                if value.type in {"string", "template_string"}:
                    return "text", value
                if value.type == "regex":
                    return "regex", value
                return ("changed" if self._changes(name, item) else "list"), value
        return "", None

    def _assigned(self, name):
        for n in self.walk(self.root):
            if n.type in {"assignment_expression", "augmented_assignment_expression", "for_in_statement"}:
                if any(t.type.startswith(("identifier", "shorthand")) and _text(t) == name for t in walk(_field(n, "left"))):
                    return True
        return False

    def _changes(self, name, declaration):
        """Does the file add to a collection, or hand it to code that could?"""
        for n in self.walk(self.root):
            if n.type not in {"identifier", "shorthand_property_identifier"} or _text(n) != name:
                continue
            up = n.parent
            if up == declaration or up.type in {"export_specifier", "for_in_statement", "spread_element", "object", "pair"}:
                continue
            if up.type in {"member_expression", "subscript_expression"} and _field(up, "object") == n:
                outer = up.parent
                if outer.type in {"assignment_expression", "augmented_assignment_expression"} and _field(outer, "left") == up:
                    return True
                if up.type == "subscript_expression" or _name(up) in _READS or outer.type != "call_expression":
                    continue
                return True
            if up.type == "arguments" and _text(_field(up.parent, "function")).startswith(("Object.", "new Set", "JSON.")):
                if _text(_field(up.parent, "function")) != "Object.assign":
                    continue
            if up.type == "arguments" and up.parent.type == "new_expression" or up.type == "binary_expression":
                continue
            if up.type == "assignment_expression" and _text(_field(up, "left")).startswith(("module.", "exports.")):
                continue
            return True
        return False


def _anchored(text):
    """A pattern that describes the whole value, or a path that stays on this site."""
    body = text[1 : text.rfind("/")]
    if re.match(r"\^\\/(?:\(\?!|\[\^)[^)\]]*/", body):
        return True
    return body.startswith("^") and body.endswith("$") and "|" not in body and not re.search(r"(?<!\\)\.[*+{]", body)


def decides(node, facts):
    """Is the result of this expression used to choose a branch? Yes if the file is too large to tell."""
    while True:
        up = node.parent
        if up is None:
            return False
        if up.type in _WRAPPERS or up.type in {"unary_expression", "binary_expression"}:
            node = up
        elif up.type in {"if_statement", "ternary_expression", "while_statement"}:
            return _field(up, "condition") == node
        elif up.type == "variable_declarator":
            name, block = _text(_field(up, "name")), up.parent.parent
            return bool(name) and any(
                t.type == "identifier" and _text(t) == name
                for n in facts.walk(block)
                if n.type in {"if_statement", "ternary_expression"}
                for t in facts.walk(_field(n, "condition"))
            ) or facts.spent
        else:
            return up.type in {"return_statement", "arrow_function", "assignment_expression"}


class Judge:
    """Walk one function and sort every use of a value into proofs and doubts."""

    def __init__(self, facts, links=None, resolve=None):
        self.facts, self.links, self.resolve = facts, links or {}, resolve or (lambda n: _text(n))

    def helper(self, fn, index, depth=0):
        """Does this function return true only for values that it names exactly?"""
        body, params = _field(fn, "body"), _field(fn, "parameters")
        items = [p for p in params.named_children if p.type != "comment"] if params else [_field(fn, "parameter")]
        if body is None or index >= len(items) or items[index] is None or body.end_byte - body.start_byte > 4096:
            return False
        name = _name(_field(items[index], "pattern") or items[index])
        if not name or depth > 3 or not any(w in body.text for w in _WORDS):
            return False
        proofs, doubts = self.uses(body, {name: ""}, depth, only=True)
        return bool(proofs) and not doubts

    def uses(self, body, names, depth=0, key=None, only=False):
        """(proofs, doubts) as (node, note) pairs. `key` also matches the value by its origin.

        With `only`, any use other than a comparison is a doubt: the function might run or store the value.
        """
        proofs, doubts, slash, double = [], [], [], []
        names = dict(names)
        for n in self.facts.walk(body):
            if n.type not in {"identifier", "member_expression", "shorthand_property_identifier"}:
                continue
            up = n.parent
            if n.type == "identifier" and _text(n) in names:
                state = names[_text(n)]
                if up.type == "variable_declarator" and _field(up, "name") == n:
                    continue
            elif key and self.resolve(n) == key and self.resolve(up) != key:
                state = ""
            else:
                continue
            verdict, note, target = self._classify(n, state, depth)
            if target:
                names[target] = note
            elif verdict == "proof":
                proofs.append((n, note))
            elif verdict == "doubt" or verdict == "other" and only:
                doubts.append((n, note))
            elif verdict == "slash":
                slash.append((n, note))
            elif verdict == "double":
                double.append((n, note))
        if self.facts.spent:
            doubts.append((body, "확인 코드가 많아 일부만 확인"))
        if slash and double:
            proofs.append(slash[0])
        else:
            doubts += slash
        return proofs, doubts

    def _classify(self, node, state, depth):
        """(verdict, note or state, new name of the value)."""
        cur = node
        for _ in range(24):
            up = cur.parent
            if up is None:
                break
            kind = up.type
            if kind in _WRAPPERS:
                cur = up
                continue
            if kind == "variable_declarator" and _field(up, "value") == cur:
                name = _text(_field(up, "name"))
                return ("", state, name) if name.isidentifier() else ("", "", "")
            if kind == "member_expression" and _field(up, "object") == cur:
                name, call = _name(up), up.parent
                if call.type == "call_expression" and _field(call, "function") == up:
                    if name in _COPIES:
                        cur = call
                        continue
                    return (*self._method(name, call, state), "")
                if state == "url":
                    if name not in {"host", "hostname", "origin"}:
                        return "", "", ""
                    state = "host"
                    cur = up
                    continue
                return "", "", ""
            if kind == "binary_expression":
                op, left, right = _text(_field(up, "operator")), _field(up, "left"), _field(up, "right")
                if op in {"||", "??", "&&"} and left == cur and not decides(up, self.facts):
                    cur = up
                    continue
                if op == "in" and left == cur:
                    return "proof", "", ""
                if op == "+":
                    return "other", "", ""
                if op in {"===", "==", "!==", "!="} and state != "url":
                    other = unwrap(right if left == cur else left)
                    if _text(other) in {"null", "undefined", "''", '""'}:
                        return "", "", ""
                    if other.type == "identifier" and self._changing(other):
                        return "doubt", "바뀔 수 있는 목록과 비교", ""
                    return "proof", "", ""
                return "", "", ""
            if kind == "arguments":
                call = up.parent
                if call.type == "new_expression":
                    if _text(_field(call, "constructor")) != "URL" or _args(call)[0] != unwrap(cur):
                        return "other", "", ""
                    state, cur = "url", call
                    continue
                if _text(_field(call, "function")) == "String":
                    cur = call
                    continue
                return (*self._call(call, cur, state, depth), "")
            if kind == "subscript_expression" and _field(up, "index") == cur and decides(up, self.facts):
                return "proof", "", ""
            if kind == "switch_statement" and _field(up, "value") == cur:
                return "proof", "", ""
            if kind in {"unary_expression", "if_statement", "ternary_expression"}:
                return "", "", ""
            return "other", "", ""
        return "other", "", ""

    def _method(self, name, call, state):
        """A method of the value itself, such as `to.startsWith("/")`."""
        text = _string(_args(call)[0]) if _args(call) else ""
        if not decides(call, self.facts) and name not in {"startsWith", "includes", "endsWith"}:
            return "", ""
        if name == "startsWith":
            if text == "/":
                return "slash", "`/` 로 시작하는지만 확인"
            if text in {"//", "/\\\\", "/\\"}:
                return "double", ""
            if _ORIGIN.fullmatch(text):
                return "proof", ""
        if name == "endsWith" and state == "host" and text.startswith("."):
            return "proof", ""
        if name in {"includes", "indexOf"} and text and not re.search(r"\w", text):
            return "", ""  # Rejects a separator such as `://`. It neither proves nor weakens the check.
        if name in {"includes", "startsWith", "endsWith", "indexOf", "match", "search"}:
            return "doubt", f"{name} 부분 비교"
        return "", ""

    def _changing(self, name):
        """Is this the item of a loop or callback over a collection that the file changes?"""
        for scope in _outward(name):
            source = None
            if scope.type == "for_in_statement" and _text(name) in _text(_field(scope, "left")):
                source = _field(scope, "right")
            elif scope.type in _FUNCTION and scope.parent.type == "arguments":
                params = _text(_field(scope, "parameters") or _field(scope, "parameter"))
                if re.search(rf"\b{re.escape(_text(name))}\b", params):
                    source = _field(_field(scope.parent.parent, "function"), "object")
            if source is not None:
                return source.type == "identifier" and self.facts.of(source)[0] == "changed"
        return False

    def _call(self, call, arg, state, depth):
        """The value is an argument of a call."""
        func = _field(call, "function")
        full, method = _text(func), _name(func)
        owner = unwrap(_field(func, "object"))
        if method in {"has", "includes", "indexOf"} and owner is not None and owner.type != "call_expression":
            kind = self.facts.of(owner)[0] if owner.type == "identifier" else ""
            if kind == "text" or owner.type in {"string", "template_string"}:
                return "doubt", "문자열 안에 들어 있는지만 확인"
            return ("doubt", "바뀔 수 있는 목록과 비교") if kind == "changed" else ("proof", "")
        if method in {"has", "includes", "indexOf", "hasOwn", "hasOwnProperty"} or full.endswith("hasOwnProperty.call"):
            return "proof", ""
        if method == "test" and owner is not None:
            if owner.type == "identifier":
                kind, owner = self.facts.of(owner)
                if kind != "regex":
                    return "doubt", "정규식을 확인하지 못함"
            if owner.type == "regex":
                return ("proof", "") if _anchored(_text(owner)) else ("doubt", "정규식 부분 일치")
        if _QUIET.match(full):
            return "", ""
        if not decides(call, self.facts):
            return "other", ""
        index = next((i for i, a in enumerate(_args(call)) if a == unwrap(arg)), -1)
        if full in self.links:
            spec, summary = self.links[full]
            return ("proof", "") if index in summary.get("exact", ()) else ("doubt", f"{spec} · {full}")
        if func.type == "identifier":
            kind, fn = self.facts.of(func)
            if kind == "function" and self.helper(fn, index, depth + 1):
                return "proof", ""
        return "doubt", full[:80]


def _outward(node):
    node = node.parent
    while node is not None:
        yield node
        node = node.parent


def guards(check, use, facts):
    """Does the branch that `check` belongs to stand between the start of the handler and `use`?"""
    name = ""
    for scope in _outward(check):
        if scope.type == "variable_declarator":
            name = _text(_field(scope, "name"))
            break
        if scope.type == "if_statement" and _covers(scope, check, use):
            return True
        if scope.type == "switch_statement" and scope.start_byte <= use.start_byte < scope.end_byte:
            return True
        if scope.type == "ternary_expression":
            return True
    if not name:
        return False
    for scope in _outward(use):
        for stmt in scope.named_children if scope.type in {"statement_block", "program"} else (scope,):
            if stmt.type == "if_statement" and stmt.start_byte < use.start_byte and any(
                t.type == "identifier" and _text(t) == name for t in facts.walk(_field(stmt, "condition"))
            ):
                if _covers(stmt, _field(stmt, "condition"), use):
                    return True
    return False


def _covers(branch, check, use):
    condition = _field(branch, "condition")
    if not condition.start_byte <= check.start_byte < condition.end_byte or use.start_byte < branch.start_byte:
        return False
    return use.start_byte < branch.end_byte or any(_stops(_field(branch, k)) for k in ("consequence", "alternative"))


def _stops(node):
    if node is None:
        return False
    if node.type == "else_clause":
        node = node.named_children[-1] if node.named_children else None
    if node is not None and node.type == "statement_block":
        items = [s for s in node.named_children if s.type != "comment"]
        node = items[-1] if items else None
    return node is not None and node.type in {"return_statement", "throw_statement"}

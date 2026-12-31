"""Narrow evidence-based refinements. Never evaluate substitutions or templates."""

import ast
from collections import Counter
from pathlib import Path
import re

from ._ast_walk import walk_tree
from .regex_scanner import build_finding, lookup_rule

_SECRET = "GOV-SECRET-APIKEY-001"
_ASSIGN = re.compile(r"^\s*(?:export\s+|readonly\s+|local\s+)?([a-zA-Z_]\w*)=(.*?)\s*$")
_VAR = r"\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\})"
_READER = re.compile(
    r'(?:cat|<|aws\s+(?:ssm\s+get-parameter|secretsmanager\s+get-secret-value)|vault\s+(?:kv\s+get|read)|gcloud\s+secrets\s+versions\s+access|az\s+keyvault\s+secret\s+show|printenv|pass\s+show)\s+[-=\w./:$ {}"@]+'
)


def _runtime_value(v):
    if v.startswith('"') and v.endswith('"'):
        v = v[1:-1]
    if re.fullmatch(_VAR, v):
        return True
    if v.startswith("$(") and v.endswith(")"):
        cmd = v[2:-1].strip()
    elif v.startswith("\x60") and v.endswith("\x60"):
        cmd = v[1:-1].strip()
    else:
        return False
    if re.search(r"(?i)(?:password|token|secret|key)\s*=|\$\{[^}]*[:-]", cmd):
        return False
    return bool(_READER.fullmatch(cmd))


def _shell(rows, code, path):
    safe = set()
    seen = {r.location.line for r in rows if r.rule_id == _SECRET}
    for number, line in enumerate(code.splitlines(), 1):
        if len(line) > 4096:
            continue
        match = _ASSIGN.fullmatch(line)
        if not match:
            continue
        name, v = match.groups()
        if _runtime_value(v):
            safe.add(number)
        elif (
            number not in seen
            and re.search("token|password|passwd|api_?key|secret", name, re.I)
            and re.search(r"\$\{\w+:-[^}\s$]{8,}\}|\$\((?:echo|printf)\s+[^)$]{8,}\)", v)
        ):
            rule = lookup_rule(_SECRET)
            if rule:
                rows.append(
                    build_finding(
                        rule,
                        filename=path,
                        line_no=number,
                        evidence="셸 기본값 또는 명령에 직접 쓴 인증정보 후보 · 값 생략",
                        engine="regex",
                    )
                )
    return [r for r in rows if not (r.rule_id == _SECRET and r.location.line in safe)]


def _fixed(tree):
    counts = Counter()
    for n in walk_tree(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            counts[n.id] += 1
        elif isinstance(n, ast.arg):
            counts[n.arg] += 1
        elif isinstance(n, ast.alias):
            counts[n.asname or n.name.split(".")[0]] += 1
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[n.name] += 1
        elif isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and not isinstance(n.ctx, ast.Load):
            counts[n.value.id] += 1
        elif (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name)
            and n.func.attr != "get"
        ):
            counts[n.func.value.id] += 1
    fixed = {}
    for n in walk_tree(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            name = n.targets[0].id
            if counts[name] == 1:
                fixed[name] = n.value
    return fixed


def _python(rows, tree):
    fixed = _fixed(tree)

    parents = {child: n for n in walk_tree(tree) for child in ast.iter_child_nodes(n)}

    def owner(n):
        while n in parents:
            n = parents[n]
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return n
        return tree

    def resolve(n):
        if not isinstance(n, ast.Name) or n.id not in fixed:
            return n
        value = fixed[n.id]
        if owner(value) not in {tree, owner(n)} or value.lineno >= n.lineno:
            return n
        return value

    def string(n):
        n = resolve(n)
        return isinstance(n, ast.Constant) and isinstance(n.value, str)

    def stable_table(name):
        # Passing the table to an unknown function or aliasing it can mutate it.
        return all(
            isinstance(parent, ast.Subscript)
            and parent.value is node
            or isinstance(parent, ast.Attribute)
            and parent.value is node
            and parent.attr == "get"
            for node, parent in parents.items()
            if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
        )

    def selection(n):
        n = resolve(n)
        if isinstance(n, ast.Subscript):
            if isinstance(n.value, ast.Name) and not stable_table(n.value.id):
                return False
            table = resolve(n.value)
        elif (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "get"
            and 1 <= len(n.args) <= 2
            and not n.keywords
            and all(string(a) for a in n.args[1:])
        ):
            if isinstance(n.func.value, ast.Name) and not stable_table(n.func.value.id):
                return False
            table = resolve(n.func.value)
        else:
            return False
        return (
            isinstance(table, ast.Dict)
            and all(k is not None for k in table.keys)
            and all(string(v) for v in table.values)
        )

    names = {
        "render_template_string": "04",
        "redirect": "07",
        "send_file": "03",
        "open": "03",
        "search": "10",
        "search_s": "10",
    }
    safe = set()
    uncertain = set()
    encoders = {
        a.asname or a.name
        for n in walk_tree(tree)
        if isinstance(n, ast.ImportFrom) and n.module in {"ldap.filter", "ldap3.utils.conv"}
        for a in n.names
        if a.name == "escape_filter_chars"
    }

    def escaped(n):
        n = resolve(n)
        return (
            string(n)
            or isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name)
            and n.func.id in encoders
            and n.func.id not in fixed
            or isinstance(n, ast.BinOp)
            and isinstance(n.op, ast.Add)
            and escaped(n.left)
            and escaped(n.right)
            or isinstance(n, ast.JoinedStr)
            and all(escaped(c.value if isinstance(c, ast.FormattedValue) else c) for c in n.values)
        )

    calls = Counter(n.lineno for n in walk_tree(tree) if isinstance(n, ast.Call))
    # A connection immediately protected by an unconditional finally-close
    # does not match the unmanaged resource pattern. Keep other opens on that line.
    for scope in [tree, *(n for n in walk_tree(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))]:
        for stmt, nxt in zip(scope.body, scope.body[1:]):
            if not (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Attribute)
                and stmt.value.func.attr == "connect"
                and isinstance(nxt, ast.Try)
                and nxt.finalbody
            ):
                continue
            target = stmt.targets[0].id
            close = nxt.finalbody[0]
            if (
                isinstance(close, ast.Expr)
                and isinstance(close.value, ast.Call)
                and isinstance(close.value.func, ast.Attribute)
                and close.value.func.attr == "close"
                and isinstance(close.value.func.value, ast.Name)
                and close.value.func.value.id == target
                and not close.value.args
                and not close.value.keywords
                and not any(
                    isinstance(v, ast.Name) and v.id == target and not isinstance(v.ctx, ast.Load)
                    for v in walk_tree(nxt)
                )
                and calls[stmt.lineno] == 1
            ):
                safe.add(("KISA-PY-CODE-02", stmt.lineno))
    for n in walk_tree(tree):
        if not isinstance(n, ast.Call):
            continue
        name = getattr(n.func, "id", getattr(n.func, "attr", ""))
        if name not in names or not n.args:
            continue
        key = ("KISA-PY-INPUT-" + names[name], n.lineno)
        if name == "render_template_string":
            ok = string(n.args[0]) and not re.search(
                r"\|\s*safe\b|autoescape\s+false|<script\b|\bon\w+\s*=|(?:href|src)\s*=", resolve(n.args[0]).value, re.I
            )
        elif name.startswith("search"):
            index = 2 if name == "search_s" else 1
            ok = len(n.args) > index and escaped(n.args[index])
        else:
            ok = selection(n.args[0])
        (safe if ok else uncertain).add(key)
    return [r for r in rows if r.engine != "regex" or (r.rule_id, r.location.line) not in safe - uncertain]


def refine(rows, code, path, categories=None):
    ext = Path(path).suffix.lower()
    if (
        ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
        and len(code) < 1048576
        and any(
            r.rule_id in {"KISA-JS-INPUT-03", "GOV-SOURCE-PATH", "GOV-NOSQL-INJECTION-001", "GOV-SOURCE-SCALAR-QUERY"}
            for r in rows
        )
    ):
        try:
            return _js_guarded(rows, code, path)
        except (RecursionError, ValueError, RuntimeError, AttributeError, TypeError, IndexError):
            return rows
    if ext in {".sh", ".zsh", ".bash", ""}:
        from ..input_evidence import runtime

        if ext or runtime(code[:512].partition("\n")[0]) == "Shell":
            narrowed = _shell(list(rows), code, path)
            return [f for f in narrowed if not categories or f.category in categories]
    if ext in {".py", ".pyw"} and any(
        f.rule_id == "KISA-PY-CODE-02" or f.rule_id in {"KISA-PY-INPUT-" + k for k in ("04", "07", "03", "10")}
        for f in rows
    ):
        try:
            return _python(rows, ast.parse(code))
        except (SyntaxError, RecursionError, ValueError, TypeError, OverflowError):
            pass
    return rows


def _js_guarded(rows, code, path):
    from ._ts_parse import parse, walk
    from .js_source_review import _args, _name, _field, _text, _string

    parsed = parse(code, path)
    if not parsed or parsed[0].has_error:
        return rows
    clear = set()
    uncertain = set()
    for n in walk(parsed[0]):
        if n.type != "call_expression" or not _args(n):
            continue
        fn = _field(n, "function")
        method = _name(fn)
        args = _args(n)
        line = n.start_point[0] + 1
        if method in {
            "readFile",
            "readFileSync",
            "createReadStream",
            "writeFile",
            "writeFileSync",
            "download",
            "unlink",
            "unlinkSync",
        }:
            uncertain.update((line, key) for key in ("KISA-JS-INPUT-03", "GOV-SOURCE-PATH"))
        if method == "sendFile":
            props = args[1].named_children if len(args) == 2 and args[1].type == "object" else []
            fixed = (
                len(props) == 1
                and _text(_field(props[0], "key")).strip("'\"") == "root"
                and _string(_field(props[0], "value")).startswith("/")
                and _string(_field(props[0], "value")) != "/"
            )
            for key in ("KISA-JS-INPUT-03", "GOV-SOURCE-PATH"):
                (clear if fixed else uncertain).add((line, key))
        if method in {"deleteMany", "updateMany", "update", "findOneAndUpdate"}:
            uncertain.update((line, key) for key in ("GOV-NOSQL-INJECTION-001", "GOV-SOURCE-SCALAR-QUERY"))
        if method not in {"find", "findOne", "deleteOne", "updateOne", "findMany"}:
            continue
        # Only accept a dominating reject branch for this exact scalar field.
        parent = n
        while parent.parent and parent.parent.type not in {"statement_block", "program"}:
            parent = parent.parent
        prev = parent.prev_named_sibling
        fields = args[0].named_children
        ok = False
        if (
            prev
            and prev.type == "if_statement"
            and not _field(prev, "alternative")
            and args[0].type == "object"
            and len(fields) == 1
            and fields[0].type == "pair"
            and re.fullmatch(r"[a-zA-Z_]\w*", _text(_field(fields[0], "key")))
        ):
            value = _text(_field(fields[0], "value"))
            cond = _text(_field(prev, "condition"))
            branch = _field(prev, "consequence")
            exits = branch and (
                branch.type in {"return_statement", "throw_statement"}
                or (
                    branch.type == "statement_block"
                    and branch.named_children
                    and branch.named_children[0].type in {"return_statement", "throw_statement"}
                )
            )
            ok = (
                exits
                and re.fullmatch(r"\w+\.(?:query|body)\.\w+", value)
                and re.fullmatch(
                    r"""\(\s*typeof\s+""" + re.escape(value) + r"""\s*!==\s*['"](?:string|number)['"]\s*\)""", cond
                )
            )
        for key in ("GOV-NOSQL-INJECTION-001", "GOV-SOURCE-SCALAR-QUERY"):
            (clear if ok else uncertain).add((line, key))
    return [r for r in rows if r.confidence == "confirmed" or (r.location.line, r.rule_id) not in clear - uncertain]

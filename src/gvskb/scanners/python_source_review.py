"""Conservative Python statement checks with scope-local bindings."""
import ast
import io
import re
import tokenize

from ._ast_walk import walk_tree
from .boundary_review import _path, _request
from .source_review import credential_comment, signal


def _call(node):
    return _path(node.func) if isinstance(node, ast.Call) else ""


def _field(node):
    if not _request(node):
        return ""
    key = node.slice if isinstance(node, ast.Subscript) else node.args[0] if node.args else None
    return str(key.value).lower() if isinstance(key, ast.Constant) else ""


def _assigned(stmt):
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        return _path(stmt.targets[0])
    if isinstance(stmt, ast.AnnAssign):
        return _path(stmt.target)
    return ""


def _conditional_name(node):
    # Only a chain without a final else that assigns one simple variable on every arm.
    name = ""
    while isinstance(node, ast.If) and len(node.body) == 1:
        target = _assigned(node.body[0])
        if not target.isidentifier() or (name and target != name):
            return ""
        name = target
        if not node.orelse:
            return name
        if len(node.orelse) != 1:
            return ""
        node = node.orelse[0]
    return ""


def _raw_input(node, fields):
    return _request(node) or isinstance(node, ast.Name) and node.id in fields


def _filter(node, fields):
    if _raw_input(node, fields):
        return True
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and _raw_input(v.value, fields) for v in node.values)
    return isinstance(node, ast.BinOp) and _raw_input(node.right, fields)


def _password_limit(test, fields):
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and _call(test.left) == "len"
            and len(test.left.args) == 1 and isinstance(test.ops[0], (ast.Lt, ast.LtE))):
        return False
    field = test.left.args[0]
    name = fields.get(_path(field)) or _field(field)
    bound = test.comparators[0]
    return (name in {"password", "new_password", "passwd", "pw"} and isinstance(bound, ast.Constant)
            and type(bound.value) is int and 0 <= bound.value + int(isinstance(test.ops[0], ast.LtE)) < 8)


def _calls(value, fields, closed):
    for n in walk_tree(value):
        if not isinstance(n, ast.Call):
            continue
        name = _call(n)
        obj, _, method = name.rpartition(".")
        if obj in closed and method in {"read", "readline", "readlines", "write", "seek", "execute", "fetchone"}:
            yield n, "CODE-03"
        if method in {"format_map", "format"} and isinstance(n.func, ast.Attribute) and (
                n.args or n.keywords) and _raw_input(n.func.value, fields):
            yield n, "INPUT-17"
        if method in {"search_s", "search_ext_s", "search_st"} and len(n.args) >= 3 and _filter(n.args[2], fields):
            yield n, "INPUT-10"
        if (method == "execute" and len(n.args) > 1 and isinstance(n.args[0], ast.Constant)
                and re.match(r"\s*(?:INSERT|UPDATE)\b", str(n.args[0].value), re.I)
                and isinstance(n.args[1], (ast.Tuple, ast.List))):
            if any((fields.get(_path(v)) or _field(v)) in {
                    "resident_no", "resident_number", "rrn", "ssn", "password", "passwd", "jumin"}
                   for v in n.args[1].elts):
                yield n, "SEC-05"


def _function(fn, method=False):
    body = fn.body[int(isinstance(fn.body[0], ast.Expr) and isinstance(fn.body[0].value, ast.Constant)):]
    if body and isinstance(body[0], ast.Return):
        result = body[0].value
        operands = (result.left, result.right) if isinstance(result, ast.BinOp) else (result,)
        receiver = (fn.args.posonlyargs + fn.args.args)[:1]
        recursive = receiver[0].arg + "." + fn.name if method and receiver else fn.name
        if any(_call(v) == recursive for v in operands):
            yield body[0], "TIME-02"
    fields, closed, opened, globals_ = {}, set(), set(), set()
    initial = {a.arg for a in fn.args.args + fn.args.posonlyargs + fn.args.kwonlyargs}
    initial.update(a.arg for a in (fn.args.vararg, fn.args.kwarg) if a)
    security_token = re.search(r"token|reset|otp|password|nonce|secret", fn.name, re.I)
    inputs = {"request.json", "request.form", "request.data", "request.get_json"}
    weak = set()
    optional = set()
    for i, stmt in enumerate(body):
        if isinstance(stmt, ast.For) and isinstance(stmt.target, (ast.Tuple, ast.List)) and stmt.target.elts:
            source = getattr(getattr(stmt.iter, "func", None), "value", None)
            if _call(stmt.iter).endswith(".items") and (_path(source) or _call(source)) in inputs:
                key = _path(stmt.target.elts[0])
                for op in stmt.body:
                    call = getattr(op, "value", None)
                    if key and _call(call) == "setattr" and len(call.args) == 3 and _path(call.args[1]) == key:
                        yield call, "FIELDS"
        prev = body[i-1] if i else None
        if isinstance(stmt, ast.Global):
            globals_.update(stmt.names)
        if isinstance(stmt, ast.If):
            optional.difference_update(n.id for n in walk_tree(stmt.test) if isinstance(n, ast.Name))
            if _password_limit(stmt.test, fields) and any(isinstance(s, (ast.Return, ast.Raise)) for s in stmt.body):
                yield stmt, "SEC-09"
            continue
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)) or not stmt.value:
            continue
        v = stmt.value
        yield from _calls(v, fields, closed)
        target = _assigned(stmt)
        if target:
            inputs.discard(target)
            if (_path(v) or _call(v)) in inputs:
                inputs.add(target)
        for n in walk_tree(v):
            if isinstance(n, ast.Call) and _call(n).split(".")[-1][:1].isupper() and any(
                not k.arg and (_path(k.value) or _call(k.value)) in inputs for k in n.keywords
            ):
                yield n, "FIELDS"
        insecure = any(_call(n) in {"random.choice", "random.choices", "random.randint", "random.randrange",
                                     "random.getrandbits"} or isinstance(n, ast.Name) and n.id in weak for n in walk_tree(v))
        if target:
            weak.discard(target)
            if insecure:
                weak.add(target)
        if insecure and ((security_token and isinstance(stmt, ast.Return)) or
                         re.search(r"token|reset_code|otp|password|nonce|secret", target, re.I)):
            yield stmt, "SEC-08"
        if isinstance(stmt, ast.Return):
            if isinstance(v, ast.Name) and v.id not in initial and _conditional_name(prev) == v.id:
                yield stmt, "CODE-04"
            if _call(v) in {key + "." + m for key in optional for m in ("group", "groups", "groupdict")}:
                yield stmt, "CODE-01"
        if _call(v).endswith(".close") and _path(v.func.value) in opened:
            closed.add(_path(v.func.value))
        target = _assigned(stmt)
        if not target:
            continue
        if target in globals_ and any(_raw_input(n, fields) for n in walk_tree(v)):
            yield stmt, "ENCAP-01"
        optional.discard(target)
        if _call(v) in {"re.match","re.search","re.fullmatch"}:
            optional.add(target)
        initial.add(target)
        fields.pop(target, None)
        opened.discard(target)
        closed.discard(target)
        if _request(v):
            fields[target] = _field(v)
        if _call(v) in {"open", "io.open", "sqlite3.connect"}:
            opened.add(target)


def _protected_blueprints(tree,extensions):
    # A registration belongs to its specific app and factory. Unresolved or
    # conditional registrations cannot prove protection for a shared blueprint.
    registrations=set()
    protected=set()
    unknown=set()
    for node in walk_tree(tree):
        if isinstance(node,ast.Call) and _call(node).endswith(".register_blueprint") and node.args:
            registrations.add(node)
    for factory in tree.body:
        if not isinstance(factory,ast.FunctionDef) or not factory.body or not isinstance(factory.body[-1],ast.Return):
            continue
        result=_path(factory.body[-1].value)
        if not result or any(isinstance(n,ast.Return) and n is not factory.body[-1] for n in walk_tree(factory)):
            continue
        targets=[n for n in walk_tree(factory) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)]
        local=extensions-{n.id for n in targets}-{a.arg for a in factory.args.args}
        created=False
        guarded=False
        attached=[]
        for stmt in factory.body:
            if isinstance(stmt,ast.Assign) and isinstance(stmt.value,ast.Call):
                if _call(stmt.value)=="Flask" and _assigned(stmt)==result:
                    created=sum(n.id==result for n in targets)==1
                if _call(stmt.value)=="CSRFProtect":
                    local.add(_assigned(stmt))
            if not isinstance(stmt,ast.Expr) or not isinstance(stmt.value,ast.Call):
                continue
            call=stmt.value
            if not call.args:
                continue
            if created and _path(call.args[0])==result and (_call(call)=="CSRFProtect" or
                _call(call).endswith(".init_app") and _path(call.func.value) in local):
                guarded=True
            if created and call in registrations and _path(call.func.value)==result:
                attached.append(call)
        if guarded:
            for call in attached:
                protected.add(_path(call.args[0]))
                registrations.discard(call)
    unknown.update(_path(n.args[0]) for n in registrations)
    return protected-unknown


def _flask_checks(tree,fn):
    routes=[d for d in fn.decorator_list if isinstance(d,ast.Call) and (
        _call(d).endswith((".post",".put",".delete",".patch")) or
        _call(d).endswith(".route") and any(k.arg=="methods" and any(isinstance(v,ast.Constant) and v.value in {"POST","PUT","DELETE","PATCH"} for v in walk_tree(k.value)) for k in d.keywords))]
    if not routes:
        return
    calls=[n for n in walk_tree(fn) if isinstance(n,ast.Call)]
    limit=any(_call(d).endswith(".limit") for d in fn.decorator_list) or any(
        _call(n).endswith("Limiter") and any(k.arg=="default_limits" and isinstance(k.value,(ast.Tuple,ast.List)) and k.value.elts for k in n.keywords)
        for n in walk_tree(tree) if isinstance(n,ast.Call))
    if not limit and any(isinstance(n,ast.Name) and n.id=="request" for n in walk_tree(fn)):
        for call in calls:
            if _call(call).split(".")[-1] in {"check_password_hash","checkpw","check_password","verify_password"}:
                yield call,"SEC-16"
                break
    if not limit:
        for call in calls:
            if _call(call).endswith("jsonify") and any(
                k.arg in {"api_key","apiKey","access_key"} and _call(k.value) in {"secrets.token_urlsafe","secrets.token_hex","uuid.uuid4"}
                for k in call.keywords):
                yield call,"KEY-ISSUE"
    session=any(isinstance(n,ast.Name) and n.id=="session" for n in walk_tree(fn))
    # A guard bound to one Flask instance cannot cover a second application.
    guarded=set()
    extensions=set()
    for stmt in tree.body:
        if not isinstance(stmt,(ast.Assign,ast.Expr)):
            continue
        value=stmt.value
        if not isinstance(value,ast.Call):
            continue
        constructor=_call(value).split(".")[-1]=="CSRFProtect"
        if constructor and isinstance(stmt,ast.Assign):
            extensions.update(_path(t) for t in stmt.targets)
        if constructor or (_call(value).endswith(".init_app") and _path(value.func.value) in extensions):
            app=value.args[0] if value.args else next((k.value for k in value.keywords if k.arg=="app"),None)
            if isinstance(app,ast.Name):
                guarded.add(app.id)
    if not all(isinstance(r.func,ast.Attribute) and _path(r.func.value) in guarded for r in routes):
        guarded.update(_protected_blueprints(tree,extensions))
    protected=all(isinstance(r.func,ast.Attribute) and _path(r.func.value) in guarded for r in routes)
    exempt = any(_path(d).endswith(".exempt") for d in fn.decorator_list)
    if session and (not protected or exempt):
        for call in sorted(calls,key=lambda n:n.lineno):
            if _call(call).endswith(("validate_csrf","csrf.protect")) and any(
                    isinstance(stmt,ast.Expr) and stmt.value is call for stmt in fn.body):
                break
            if _call(call).endswith((".commit",".delete",".save",".update_one",".delete_one",".insert_one",".update_many",".delete_many",".add")):
                yield call,"INPUT-11"
                break


def review(code, path):
    if not any(k in code for k in ("#", "except", "def ", "request", ".close(")):
        return
    try:
        tree = ast.parse(code)
    except (ValueError, SyntaxError, RecursionError):
        return
    if "#" in code and re.search(r"계정|아이디|로그인|user|login|credential|account", code, re.I):
        try:
            for t in tokenize.generate_tokens(io.StringIO(code).readline):
                if t.type == tokenize.COMMENT and credential_comment(t.string):
                    yield signal(path, t.start[0], "SEC-13", "python-ast")
        except tokenize.TokenError:
            pass
    flask=any(isinstance(n,ast.ImportFrom) and n.module=="flask" or isinstance(n,ast.Import) and any(a.name=="flask" for a in n.names) for n in tree.body)
    methods = {fn for c in walk_tree(tree) if isinstance(c, ast.ClassDef) for fn in c.body}
    server_session = any(isinstance(n,ast.ImportFrom) and n.module in {"flask_session","django.contrib.sessions"}
                         for n in tree.body)
    for node in walk_tree(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            from .review_contexts import python_hints
            for n,key in python_hints(node, server_session):
                yield signal(path,n.lineno,key,"python-ast")
            if flask and node.decorator_list:
                for n,key in _flask_checks(tree,node):
                    yield signal(path,n.lineno,key,"python-ast")
            for n, key in _function(node, node in methods):
                yield signal(path, n.lineno, key, "python-ast")
        elif isinstance(node, ast.Try):
            for handler in node.handlers:
                if handler.type and _path(handler.type) not in {"Exception", "BaseException"}:
                    continue
                if len(handler.body) != 1:
                    continue
                action = handler.body[0]
                if isinstance(action, ast.Pass) and any(isinstance(s, (ast.Assign, ast.AnnAssign))
                                                      and isinstance(s.value, ast.Call) for s in node.body):
                    yield signal(path, handler.lineno, "ERR-02", "python-ast")
                if isinstance(action, ast.Raise) and not action.cause and _call(action.exc) == "Exception":
                    yield signal(path, action.lineno, "ERR-03", "python-ast")

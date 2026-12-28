"""Narrow manual-review signals. Never infer full platform support or exploitability."""
import ast
from functools import partial
import hashlib
import re

from ..schema import CodeLocation, Decision, Finding, Severity


def _signal(path, line, rule, category, title, why, fix, *, engine="regex"):
    return Finding(id=hashlib.sha256(f"{rule}:{path}:{line}".encode()).hexdigest()[:20],
                   engine=engine, rule_id=rule, category=category, title=title, plain_title=title,
                   decision=Decision.warn, severity=Severity.medium, confidence="pattern-only",
                   location=CodeLocation(file=path, line=line), evidence=title,
                   why_it_matters=why, safe_fix=fix)


_JAVA_TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"')
_SQL = re.compile(r'"\s*(?:SELECT|UPDATE|DELETE|INSERT)\b[^"\n]*"\s*\+\s*[a-z_$]', re.I)


def java_review(code, path):
    # Mask comments in place so evidence carries the original position only.
    masked = _JAVA_TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith("/") else m[0], code)
    for line, text in enumerate(masked.splitlines(), 1):
        if _SQL.search(text):
            yield _signal(path, line, "GOV-SQL-INJECTION-001", "injection", "Java SQL 문자열에 동적 값 연결",
                          "문자열 조립을 확인했습니다. 외부 입력 여부와 실제 쿼리 실행 여부는 확인이 필요합니다.",
                          "값은 PreparedStatement에 바인딩하고 동적 식별자는 허용 목록으로 제한하세요. Java 전체 분석은 지원하지 않습니다.")


_python_signal = partial(_signal, engine="python-ast")


def _path(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _path(node.value) + "." + node.attr
    return ""


def _request(node):
    if isinstance(node, ast.Call):
        return _path(node.func) in {"request.args.get", "request.form.get", "request.get_json"}
    return (isinstance(node, ast.Subscript) and _path(node.value) in
            {"request.args", "request.form", "request.json"})


_ID_QUERY = re.compile(r"\bwhere\s+(?:\w+\.)?(?:\w+_)?id\s*=\s*(?:\?|%s|:\w+)\s*;?\s*$", re.I)


def python_review(code, path):
    if not any(key in code for key in ("WTF_CSRF_ENABLED", "request", "balance", ".query.get", "traceback.", "MODE_ECB")):
        return
    try:
        tree = ast.parse(code)
    except (ValueError, SyntaxError, RecursionError):
        return
    factories, limiters = set(), set()
    for item in tree.body:
        if isinstance(item, ast.ImportFrom) and item.module == "flask_limiter" and not item.level:
            factories.update(a.asname or a.name for a in item.names if a.name == "Limiter")
        if isinstance(item, ast.Assign):
            for target in item.targets:
                name = _path(target)
                limiters.discard(name)
                if isinstance(item.value, ast.Call) and _path(item.value.func) in factories:
                    limiters.add(name)
                factories.discard(name)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _path(n.func).endswith("AES.new") and any(
                _path(a).endswith("AES.MODE_ECB") for a in n.args):
            f = _python_signal(path, n.lineno, "GOV-PY-CIPHER-REVIEW", "crypto", "암호화 설정 재검토",
                               "보호할 데이터와 운영 환경에서 허용한 암호 설정을 대조하세요.", "기관이 승인한 모듈과 설정을 사용하세요.")
            f.cwe = ["CWE-327"]
            yield f
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and n.value.value is False:
            for t in n.targets:
                if (isinstance(t, ast.Subscript) and _path(t.value).endswith(".config")
                        and isinstance(t.slice, ast.Constant) and t.slice.value == "WTF_CSRF_ENABLED"):
                    yield _python_signal(path, n.lineno, "GOV-PY-CSRF-DISABLED", "misconfig", "CSRF 보호 비활성화 설정",
                                  "실행 환경에 따라 요청 위조 방어가 꺼질 수 있습니다.",
                                  "운영 설정과 상태 변경 요청의 토큰 검증을 확인하세요.")
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from _scope_review(n.body, path)
            yield from _business_review(n, path, limiters)
            if any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and
                   d.func.attr in {"get", "post", "route"} for d in n.decorator_list):
                yield from _html_response(n.body, path)
                yield from _route_checks(n, path)


def _route_checks(fn, path):
    arguments = {arg.arg for arg in fn.args.args}
    for stmt in fn.body:
        if isinstance(stmt, ast.Assign):
            v = stmt.value
            if (isinstance(v, ast.Call) and _path(v.func).endswith(".query.get") and len(v.args) == 1
                    and _path(v.args[0]) in arguments):
                f = _python_signal(path, stmt.lineno, "GOV-PY-OBJECT-SCOPE", "authz",
                                   "경로 식별자로 개별 자료 조회", "인증과 별개로 소유자와 기관 범위 검사를 확인하세요.",
                                   "현재 사용자가 접근할 수 있는 자료로 조회 범위를 제한하세요.")
                f.cwe = ["CWE-639"]
                yield f
            if _request(v) and any(isinstance(t, ast.Subscript) and _path(t.value).endswith(".headers")
                                   for t in stmt.targets):
                f = _python_signal(path, stmt.lineno, "GOV-PY-HEADER-VALUE", "input_validation",
                                   "요청 값을 헤더에 사용", "프레임워크의 헤더 검증과 허용 범위를 확인하세요.",
                                   "허용된 값만 사용하고 줄바꿈 문자를 거부하세요.")
                f.cwe = ["CWE-113"]
                yield f
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                for item in handler.body:
                    if isinstance(item, ast.Return) and any(isinstance(c, ast.Call) and
                            _path(c.func) == "traceback.format_exc" for c in ast.walk(item)):
                        f = _python_signal(path, item.lineno, "GOV-PY-TRACE-RESPONSE", "error_handling",
                                           "오류 응답에 상세 실행 정보 포함", "내부 경로나 처리 구조가 노출될 수 있습니다.",
                                           "서버 로그에서만 상세 원인을 확인하고 응답에는 접수 번호를 제공하세요.")
                        f.cwe = ["CWE-209"]
                        yield f


def _html_response(statements, path):
    sources = set()
    for stmt in statements:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                sources.discard(_path(target))
                if isinstance(target, ast.Name) and _request(stmt.value):
                    sources.add(target.id)
        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.JoinedStr):
            values = stmt.value.values
            if (any(isinstance(v, ast.Constant) and "<" in str(v.value) for v in values)
                    and any(isinstance(v, ast.FormattedValue) and
                            (_request(v.value) or _path(v.value) in sources) for v in values)):
                f = _python_signal(path, stmt.lineno, "KISA-PY-INPUT-04", "input_validation",
                                   "HTML 응답에 요청 값 사용", "응답의 형식과 출력 시 이스케이프 여부를 확인하세요.",
                                   "자동 이스케이프가 적용되는 템플릿에 텍스트로 전달하세요.")
                f.cwe = ["CWE-79"]
                f.confidence = "likely"
                yield f
        elif not isinstance(stmt, ast.Expr):
            sources.clear()


def _scope_review(statements, path):
    inputs = set()
    for stmt in statements:
        value = getattr(stmt, "value", None)
        if isinstance(stmt, ast.For) and isinstance(stmt.iter, ast.Call):
            items = stmt.iter.func
            if (isinstance(items, ast.Attribute) and items.attr == "items"
                    and _path(items.value) in inputs and isinstance(stmt.target, ast.Tuple)
                    and len(stmt.target.elts) == 2):
                key, val = map(_path, stmt.target.elts)
                for item in stmt.body:
                    if not isinstance(item, ast.Expr):
                        break
                    call = item.value
                    if (isinstance(call, ast.Call) and _path(call.func) == "setattr" and len(call.args) == 3
                            and key and val and [_path(a) for a in call.args[1:]] == [key, val]):
                        yield _python_signal(path, item.lineno, "GOV-PY-UNFILTERED-FIELDS", "authz",
                                      "요청의 필드 이름을 객체 속성에 직접 반영",
                                      "권한이나 소유자 속성까지 변경할 수 있는지 확인이 필요합니다.",
                                      "수정할 수 있는 속성을 서버에서 명시하고 권한 속성을 분리하세요.")
            inputs.clear()
        if (isinstance(value, ast.Call) and _path(value.func).rsplit(".", 1)[-1] in {"query", "execute"}
                and len(value.args) >= 2 and isinstance(value.args[0], ast.Constant)
                and isinstance(value.args[0].value, str) and _ID_QUERY.search(value.args[0].value)):
            args = value.args[1]
            params = args.elts if isinstance(args, (ast.List, ast.Tuple)) else [args]
            if any(_path(a) in inputs or _request(a) for a in params):
                yield _python_signal(path, value.lineno, "GOV-PY-OBJECT-SCOPE", "authz",
                              "요청 식별자만으로 조회하는 데이터 범위 확인",
                              "쿼리 값 바인딩과 별개로 사용자·기관별 접근 통제를 확인해야 합니다.",
                              "세션에서 확인한 기관과 소유자의 범위로 조회를 제한하고 다른 기관 계정으로 접근 거부를 시험하세요.")
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                inputs.discard(_path(t))
                if isinstance(t, ast.Name) and _request(value):
                    inputs.add(t.id)
        elif not isinstance(stmt, (ast.Expr, ast.Return)):
            inputs.clear()


def _balance_update(stmt):
    test = stmt.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1):
        return False
    check, amount = test.left, test.comparators[0]
    if isinstance(test.ops[0], (ast.Lt, ast.LtE)):
        check, amount = amount, check
    elif not isinstance(test.ops[0], (ast.Gt, ast.GtE)):
        return False
    if not (isinstance(check, ast.Call) and len(check.args) == 1 and isinstance(amount, ast.Name)
            and isinstance(check.args[0], ast.Name)
            and _path(check.func).split(".")[-1] in {"balance", "get_balance", "available_balance"}):
        return False
    # Only the immediate operation on exactly the same account and amount.
    first = stmt.body[0]
    update = getattr(first, "value", None)
    return (isinstance(first, (ast.Expr, ast.Return)) and isinstance(update, ast.Call)
            and _path(update.func).split(".")[-1] in {"withdraw", "do_withdraw", "debit"}
            and [_path(a) for a in update.args] == [check.args[0].id, amount.id])


def _order_field(value, fields):
    if isinstance(value, ast.Name):
        return fields.get(value.id)
    if (isinstance(value, ast.Call) and _path(value.func) in {"int", "float", "Decimal"}
            and len(value.args) == 1):
        value = value.args[0]
    if isinstance(value, ast.Subscript) and _request(value):
        key = value.slice
    elif (isinstance(value, ast.Call) and value.args
          and _path(value.func) in {"request.args.get", "request.form.get", "request.json.get"}):
        key = value.args[0]
    else:
        return None
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        if key.value in {"unit_price", "price"}:
            return "price"
        if key.value in {"quantity", "qty"}:
            return "quantity"
    return None


def _business_review(fn, path, limiters):
    """Narrow, straight-line checks. External controls remain a reviewer question."""
    limited = any(isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant)
                  and isinstance(d.args[0].value, str) and d.args[0].value.strip()
                  and _path(d.func) in {name + suffix for name in limiters for suffix in (".limit", ".shared_limit")}
                  for d in fn.decorator_list)
    fields, totals = {}, {}
    for stmt in fn.body:
        if isinstance(stmt, ast.If):
            if _balance_update(stmt):
                yield _python_signal(path, stmt.lineno, "GOV-PY-BALANCE-UPDATE", "race",
                              "잔액 확인과 출금이 별도 호출입니다",
                              "동시에 요청이 들어올 때 같은 잔액을 중복 사용하지 않는지 확인하세요.",
                              "저장소에서 잔액 조건과 차감을 한 번에 처리하거나 행 잠금 범위를 확인하세요.")
            test = stmt.test
            checks = test.values if isinstance(test, ast.BoolOp) else [test]
            auth = {"check_password", "verify_password", "authenticate", "check_password_hash"}
            if not limited and any(
                    isinstance(check, ast.Call) and _path(check.func).split(".")[-1] in auth
                    and any(_request(arg) for arg in check.args) for check in checks):
                finding = _python_signal(path, stmt.lineno, "GOV-PY-LOGIN-LIMIT", "rate-limit",
                              "로그인 시도 횟수 제한 확인",
                              "요청 값으로 인증합니다. 공통 미들웨어나 게이트웨이의 제한 여부는 알 수 없습니다.",
                              "반복 실패 시 계정과 접속지별 시도 횟수가 제한되는지 확인하세요.")
                finding.cwe = ["CWE-307"]
                yield finding
        value = getattr(stmt, "value", None)
        if (isinstance(stmt, (ast.Expr, ast.Return, ast.Assign)) and isinstance(value, ast.Call)
                and _path(value.func).split(".")[-1] in {"charge", "pay", "create_payment"}
                and value.args and isinstance(value.args[0], ast.Name) and value.args[0].id in totals):
            yield _python_signal(path, totals.pop(value.args[0].id), "GOV-PY-ORDER-TOTAL", "business-logic",
                          "요청의 단가와 수량으로 결제 금액 계산",
                          "사용자가 보낸 단가와 수량이 결제에 함께 사용됩니다.",
                          "서버에서 단가를 다시 조회하고 수량이 허용한 양의 정수인지 확인하세요.")
        if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)):
            name = stmt.targets[0].id
            field = _order_field(value, fields)
            product = (isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult)
                       and {_order_field(value.left, fields), _order_field(value.right, fields)}
                       == {"price", "quantity"})
            fields.pop(name, None)
            totals.pop(name, None)
            if field:
                fields[name] = field
            if product:
                totals[name] = stmt.lineno
        elif not isinstance(stmt, ast.Expr):
            fields.clear()
            totals.clear()
        if isinstance(stmt, (ast.Return, ast.Raise)):
            break

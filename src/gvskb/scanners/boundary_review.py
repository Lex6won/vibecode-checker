"""Narrow manual-review signals. Never infer full platform support or exploitability."""
import ast
import hashlib
import re

from ..schema import CodeLocation, Decision, Finding, Severity


def _signal(path, line, rule, category, title, why, fix):
    return Finding(id=hashlib.sha256(f"{rule}:{path}:{line}".encode()).hexdigest()[:20],
                   rule_id=rule, category=category, title=title, plain_title=title,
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
    if "WTF_CSRF_ENABLED" not in code and "request." not in code:
        return
    try:
        tree = ast.parse(code)
    except (ValueError, SyntaxError, RecursionError):
        return
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and n.value.value is False:
            for t in n.targets:
                if (isinstance(t, ast.Subscript) and _path(t.value).endswith(".config")
                        and isinstance(t.slice, ast.Constant) and t.slice.value == "WTF_CSRF_ENABLED"):
                    yield _signal(path, n.lineno, "GOV-PY-CSRF-DISABLED", "misconfig", "CSRF 보호 비활성화 설정",
                                  "실행 환경에 따라 요청 위조 방어가 꺼질 수 있습니다.",
                                  "운영 설정과 상태 변경 요청의 토큰 검증을 확인하세요.")
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield from _scope_review(n.body, path)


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
                        yield _signal(path, item.lineno, "GOV-PY-UNFILTERED-FIELDS", "authz",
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
                yield _signal(path, value.lineno, "GOV-PY-OBJECT-SCOPE", "authz",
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

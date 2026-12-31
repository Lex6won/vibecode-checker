"""개인정보 평문 저장·로그 흐름(`pii-flow`) — 2026-12-04(8회차 구조 개선 WP2, 독립 적대적 검증 1회 반영).

**무엇을 보나.** 함수 안에서 **개인정보 이름표가 붙은 값**이 **파일 저장·로그 출력 싱크**에 정화(해시·암호화·마스킹)
없이 닿으면 보고한다. 값의 내용은 보지 않는다 — 이름(변수·속성·키·매개변수)이 "이것은 주민번호다" 라고 말할 때만
개인정보로 친다(CodeQL `SensitiveDataHeuristics` 와 같은 접근, Bearer CLI 의 "사람 객체 → 필드" 2단 분류 참고).

**왜 이름인가.** 저장되는 순간의 값은 정적 분석이 알 수 없다. 이름은 개발자가 스스로 붙인 표지다. 거짓 표지
(`rrn_masked`·`phone_format`·`email_template`·`is_mobile`·`password_strength`·`address_id`)는 **제외어·접두/접미 규칙**으로
거른다 — CodeQL 의 `notSensitiveRegexp` 와 같은 장치. 네트워크 주소(`client_addr`·`server.address()`)와 법인·차량의
등록·면허 번호(`business_registration_number`)는 개인정보가 아니다(적대적 검증 2026-12-04 에서 오탐으로 드러남).

**등급(개인정보의 안전성 확보조치 기준 제7조).**
- 1급: 저장 시 암호화가 **의무**인 것 — 주민등록번호·여권번호·운전면허번호·외국인등록번호·신용카드번호·계좌번호·
  생체인식정보, 그리고 비밀번호(일방향 암호화). → high
- 2급: 그 밖의 개인정보 — 전화번호·이메일·주소·생년월일. 인터넷망 송수신은 암호화 대상이지만 저장은 처리자 판단. → medium

**정화·마스킹(침묵).** 값이 정화 호출(`hash|hmac|sha|bcrypt|argon|scrypt|encrypt|cipher|aes|mask|redact|anonym|pseudonym|
tokeni|digest|crypt`)·자르기(`rrn[:6]`·`.slice(0,6)`·`.substring`)·`*` 치환 `replace/sub` 를 **거쳤고** 그 밖에 날것이 섞이지
않았을 때. `rrn = mask(rrn)` 뒤의 `rrn`, `{"pw": bcrypt.hash(pw).decode()}`, `await bcrypt.hash(pw, 10)` 모두 깨끗하다.
하이픈 제거(`rrn.replace("-", "")`)·`strip()` 은 정화가 아니다.

**무엇을 보고하지 않나(모르면 침묵).**
- 이름에 표지가 없는 값(`row`·`data`·`req.body`)은 그 안에 개인정보가 있어도 보지 않는다 — 단, 같은 함수 안에서
  개인정보 키를 가진 객체·사전·`pd.DataFrame({...})`·`append/push` 누적으로 만들어졌으면 거슬러 본다(깊이 3).
- DB 삽입은 보지 않는다 — 바인딩 인자와 암호화 컬럼을 가르지 못한다. openpyxl 워크시트(`ws.append`·`ws.cell(value=)`)는
  0.7.1 부터 저장 싱크다(엑셀 파일로 나간다 — 수신자가 워크시트임을 이름·대입값으로 확인한 경우만).
- 싱크 수신자를 모르는 `.write(x)` 는 보지 않는다(소켓·응답 스트림일 수 있다). 파일 핸들(`open()`·`Path.open()`·
  `createWriteStream()`)에 묶인 것만 저장으로 친다. `print(file=sys.stderr)`·`process.stdout.write` 는 로그다.

**출처.** 개인정보의 안전성 확보조치 기준(개인정보위 고시) 제7조 · 행안부 소프트웨어 개발보안 가이드 「암호화되지 않은
중요정보」(MOIS-49-SEC-05) · KISA 시큐어코딩 가이드 「중요정보 평문 저장」 · CodeQL `py/clear-text-storage-sensitive-data`·
`py/clear-text-logging-sensitive-data`·`js/clear-text-storage-of-sensitive-data`(MIT, 이름 휴리스틱 접근) · Bearer CLI 분류 구조(ELv2 — 구조만 참고).
"""
from __future__ import annotations

import ast
import re

from ._ast_walk import walk_tree

RULE_STORE = "GOV-PII-STORE-001"
RULE_LOG = "GOV-PII-LOG-001"
#: 0.9 — 개인정보가 **외부 서버**로 나가는 HTTP 전송(보안성검토 결과 「중요정보 외부 전송 금지」). 목적지가 주소 리터럴(또는 그것을 담은
#: 상수)로 외부일 때만 낸다 — 변수로 받은 주소·내부 주소(사설 대역·사내 이름)는 모르니 침묵한다(내부 API 호출을 막지 않는다).
#: **1급(암호화 의무 정보: 고유식별·계좌·카드·비밀번호·생체)만** — 2급을 지도·문자·메일 API 로 보내는 것은 흔한 정상 업무다.
RULE_EXFIL = "GOV-PII-EXFIL-001"
EMITTED_RULE_IDS = (RULE_STORE, RULE_LOG, RULE_EXFIL)

#: 외부 목적지 판정 — 점 있는 공인 도메인·공인 IP. 사설 대역·루프백·사내 접미사·점 없는 이름은 내부.
_URL_HOST_RE = re.compile(r"^\s*https?://(?:[^@/\s]+@)?([A-Za-z0-9.\-\[\]:]+)", re.I)
_INTERNAL_HOST_RE = re.compile(
    r"^(?:localhost|127\.|0\.0\.0\.0|\[?::1|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)"
    r"|\.(?:local|internal|lan|intra|corp|home|svc|cluster\.local)(?::\d+)?$", re.I)


def external_host_of(url_prefix: str) -> str | None:
    """``https://host/...`` 꼴 문자열 머리에서 외부 호스트를 꺼낸다. 내부·점 없는 이름·주소 아님이면 None."""
    m = _URL_HOST_RE.match(url_prefix or "")
    if not m:
        return None
    host = m.group(1).lower().split(":")[0] if not m.group(1).startswith("[") else m.group(1).lower()
    if not host or "." not in host or _INTERNAL_HOST_RE.search(host):
        return None
    return host
CONFIDENCE = "likely"
_MAX_DEPTH = 3

# ── 이름표 ─────────────────────────────────────────────────────────────────
_TOKEN_SPLIT_RE = re.compile(r"[_\-\s.$:/]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])")

#: 1급 — 토큰 하나로 뜻이 서는 것
_T1_SINGLE = frozenset({
    "rrn", "jumin", "juminno", "juminbunho", "juminbeonho", "ssn", "passport", "passportno", "passportnum", "passportnumber",
    "cvv", "cvc", "iban", "pwd", "passwd", "password", "passcode", "biometric", "biometrics", "faceid",
    "driverlicense", "driverslicense", "cardno", "cardnum", "cardnumber", "acctno", "accountno", "accountnumber",
})
#: 1급 — 토큰 둘이 이어질 때(순서 그대로). `resident number`·`foreigner id`·`card no`·`bank account`·`pin code`
_T1_PAIRS = frozenset({
    ("resident", "no"), ("resident", "num"), ("resident", "number"), ("resident", "id"), ("resident", "reg"),
    ("resident", "registration"), ("foreigner", "no"), ("foreigner", "num"), ("foreigner", "number"), ("foreigner", "id"),
    ("foreigner", "reg"), ("foreign", "reg"), ("alien", "reg"), ("alien", "no"), ("alien", "number"),
    ("driver", "license"), ("driver", "licence"), ("drivers", "license"), ("driving", "license"), ("driving", "licence"),
    ("license", "no"), ("license", "num"), ("license", "number"), ("licence", "no"), ("licence", "number"),
    ("card", "no"), ("card", "num"), ("card", "number"), ("credit", "card"), ("debit", "card"), ("creditcard", "no"),
    ("account", "no"), ("account", "num"), ("account", "number"), ("acct", "no"), ("acct", "num"), ("acct", "number"),
    ("bank", "account"), ("bank", "acct"), ("bank", "no"),
    ("pin", "no"), ("pin", "num"), ("pin", "number"), ("pin", "code"),
    ("social", "security"), ("national", "id"), ("security", "no"), ("security", "number"), ("id", "card"),
    ("iris", "scan"), ("iris", "image"), ("iris", "data"), ("iris", "template"),
    # `fingerprint` 단독은 빌드·화면·인증서 지문(해시)이 더 흔하다(실측 quadpane 검증 스크립트 `report.fingerprint`) — 생체 맥락 쌍만 1급
    ("fingerprint", "data"), ("fingerprint", "image"), ("fingerprint", "template"), ("fingerprint", "scan"),
    ("bio", "fingerprint"), ("biometric", "fingerprint"), ("finger", "print"),
})
_T1_KO = ("주민", "여권", "면허", "외국인등록", "카드번호", "계좌", "비밀번호", "비번", "생체", "지문", "홍채", "운전면허")

#: 2급
_T2_SINGLE = frozenset({
    "phone", "phoneno", "phonenum", "phonenumber", "mobile", "mobileno", "cellphone", "tel", "telno", "telephone",
    "email", "emailaddr", "emailaddress", "addr", "address", "birth", "birthday", "birthdate", "dob", "zipcode",
    "postcode", "postalcode", "hp",
})
_T2_PAIRS = frozenset({
    ("home", "addr"), ("home", "address"), ("birth", "date"), ("date", "birth"), ("phone", "no"), ("phone", "num"),
    ("phone", "number"), ("tel", "no"), ("tel", "num"), ("mobile", "no"), ("mobile", "num"), ("e", "mail"),
    ("zip", "code"), ("post", "code"), ("hp", "no"), ("hp", "num"), ("cell", "phone"), ("home", "phone"), ("work", "phone"),
})
_T2_KO = ("전화", "휴대폰", "핸드폰", "연락처", "이메일", "주소", "생년월일", "생일", "우편번호")
_KO_EXCLUDE = ("마스킹", "암호화", "해시", "형식", "라벨", "제목", "항목", "필드", "예시", "안내", "검증", "오류", "사업자", "법인", "차량")

#: 제외어 — 이름이 개인정보 **값**이 아니라 메타데이터·형식·정화 결과임을 말한다(CodeQL notSensitive 와 같은 역할).
_EXCLUDE = frozenset({
    "file", "path", "url", "uri", "template", "templates", "format", "fmt", "mask", "masked", "masking", "hash", "hashed",
    "encrypted", "encrypt", "enc", "cipher", "ciphertext", "len", "length", "count", "cnt", "valid", "validate",
    "validation", "validator", "regex", "regexp", "pattern", "placeholder", "label", "title", "column", "columns", "col",
    "cols", "field", "fields", "key", "keys", "type", "kind", "error", "err", "msg", "message", "input", "element", "el",
    "btn", "button", "server", "host", "hostname", "port", "config", "settings", "setting", "enabled", "notify",
    "notification", "notifications", "subject", "body", "sender", "send", "sent", "domain", "verified", "verify",
    "required", "changed", "idx", "index", "ip", "mac", "remote", "local", "listen", "listening", "bind", "socket",
    "contract", "wallet", "memory", "mem", "base", "width", "height", "size", "schema", "spec", "doc", "docs", "help", "hint",
    "prefix", "suffix", "token", "tokenized", "hashing", "salt", "digest", "redacted", "anonymized", "pseudonymized",
    "policy", "rule", "rules", "option", "options", "mode", "status", "state", "flag", "exists", "found",
    "example", "sample", "dummy", "fake", "test", "mock", "regexes", "patterns", "checker", "check", "checked",
    # 적대적 검증(2026-12-04): 점수·세기·수준은 값이 아니다 / 주소록·목록 위젯 / 기기·인증서 지문
    "strength", "score", "level", "rating", "grade", "book", "device", "browser", "cert", "certificate", "tls", "ssl",
})
#: 불리언·질문 접두 — `is_mobile`·`has_email`·`can_phone`
_BOOL_PREFIX = frozenset({"is", "has", "can", "should", "was", "did", "need", "needs", "allow", "allows", "use", "uses", "show", "hide"})
#: 2급 토큰 뒤에 붙으면 외래 키·순번이지 값이 아니다 — `address_id`·`email_id`·`phone_seq`
_FK_SUFFIX = frozenset({"id", "pk", "seq", "idx", "uuid", "fk"})
#: 주소(`addr`·`address`)가 네트워크 주소임을 말하는 동반 토큰
_NET_ADDR_CONTEXT = frozenset({"client", "peer", "conn", "connection", "remote", "local", "server", "host", "listen",
                               "listening", "bind", "socket", "ip", "mac", "endpoint", "url", "base", "wallet", "contract",
                               "memory", "mem", "gateway", "proxy", "dns", "subnet", "bus"})
#: 등록·면허·번호가 사람이 아니라 법인·차량·사업장의 것임을 말하는 동반 토큰
_NON_PERSONAL_CONTEXT = frozenset({"business", "biz", "corp", "corporate", "company", "vehicle", "car", "plate", "store",
                                   "shop", "firm", "org", "organization", "institution", "office", "facility", "vendor",
                                   "supplier", "merchant", "entity", "trade"})
_SANITIZER_RE = re.compile(
    r"(?i)(?:hash|hmac|sha\d*|md5|bcrypt|argon2?|scrypt|pbkdf2|encrypt|cipher|aes|rsa|seal|mask|redact|anonymi[sz]e|"
    r"pseudonymi[sz]e|tokeni[sz]e|digest|crypt|obfuscate|scrub|hide|blur)\w*$"
)
_STAR_RE = re.compile(r"[*＊●○#]")
# 이미 가려진 **리터럴** 값(`"900101-1******"`·`"010-****-5678"`) — 마스킹 글자가 둘 이상 이어지면 날것이 아니다
# (벤치 음성 대조군 `pipeline_safe.py` 오탐, 2026-12-05). 가리지 않은 리터럴(`"900101-1234567"`)은 그대로 발견.
_MASKED_LITERAL_RE = re.compile(r"[*＊●○#]{2,}")


def _tokens(name: str) -> list[str]:
    return [t.lower() for t in _TOKEN_SPLIT_RE.split(name) if t]


def pii_tier(name: str | None) -> int:
    """이름 → 0(아님) · 1(암호화 의무 정보) · 2(그 밖의 개인정보). 제외어가 하나라도 있으면 0."""
    if not name:
        return 0
    if any(k in name for k in _KO_EXCLUDE):
        return 0
    if any(k in name for k in _T1_KO):
        return 1
    if any(k in name for k in _T2_KO):
        return 2
    toks = _tokens(name)
    if not toks or any(t in _EXCLUDE for t in toks) or toks[0] in _BOOL_PREFIX:
        return 0
    tset = set(toks)
    pairs = set(zip(toks, toks[1:]))
    joined = "".join(toks)
    if tset & _NON_PERSONAL_CONTEXT:
        return 0                                        # 사업자등록번호·차량등록번호·영업허가번호 — 사람의 것이 아니다
    if any(t in _T1_SINGLE for t in toks) or (pairs & _T1_PAIRS) or joined in _T1_SINGLE:
        return 1
    if ("addr" in tset or "address" in tset) and (tset & _NET_ADDR_CONTEXT):
        return 0                                        # client_addr · server_address — 네트워크 주소
    if any(t in _T2_SINGLE for t in toks) or (pairs & _T2_PAIRS) or joined in _T2_SINGLE:
        if len(toks) >= 2 and toks[-1] in _FK_SUFFIX:
            return 0                                    # address_id · email_id — 외래 키
        return 2
    return 0


def _is_sanitizer_name(name: str) -> bool:
    return bool(name) and bool(_SANITIZER_RE.search(name.split(".")[-1]))


def _max(a: int, b: int) -> int:
    """등급 합치기 — 1급이 2급을 이긴다(0 은 없음)."""
    if a == 0:
        return b
    if b == 0:
        return a
    return min(a, b)


def _hint_words() -> str:
    words = set(_T1_SINGLE) | set(_T2_SINGLE) | {a for a, _b in _T1_PAIRS | _T2_PAIRS} | {b for _a, b in _T1_PAIRS | _T2_PAIRS}
    words -= {"no", "num", "number", "id", "code", "date", "e", "data", "image", "template", "scan", "home", "work", "card", "security"}
    words |= {"card", "security", "resident", "foreigner", "alien", "driver", "license", "licence", "account", "acct", "pin", "iris"}
    return "|".join(sorted(words, key=len, reverse=True)) + "|" + "|".join(_T1_KO + _T2_KO)


# ── Python ─────────────────────────────────────────────────────────────────
_PY_LOG_RECV_RE = re.compile(r"(?i)(?:^|\.)(?:log|logger|logging|_log|_logger|applog|getlogger|get_logger|structlog)$")
_PY_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "fatal", "msg"})
_PY_DUMPERS = frozenset({"json.dump", "pickle.dump", "yaml.dump", "yaml.safe_dump", "marshal.dump", "simplejson.dump", "ujson.dump"})
_PY_OPENERS = frozenset({"open", "io.open", "codecs.open", "gzip.open", "bz2.open", "lzma.open", "tempfile.NamedTemporaryFile"})
_PY_PASS_CALLS = frozenset({"str", "repr", "format", "json.dumps", "simplejson.dumps", "ujson.dumps", "orjson.dumps", "bytes", "list",
                            "tuple", "dict", "sorted", "vars", "pd.DataFrame", "pandas.DataFrame", "DataFrame", "pd.Series", "pd.concat"})
_PY_PASS_METHODS = frozenset({"format", "encode", "decode", "strip", "lstrip", "rstrip", "upper", "lower", "title", "join", "values",
                              "items", "copy", "hex", "to_dict", "to_list", "tolist", "fillna", "astype", "head", "tail"})
_PY_STD_STREAMS = frozenset({"sys.stdout", "sys.stderr"})
_PY_SINK_HINT_RE = re.compile(r"write|dump|print\s*\(|log|to_csv|to_excel|to_json|to_parquet|stdout|stderr|openpyxl|create_sheet|\.cell\("
                               r"|requests\.|httpx\.|urlopen|aiohttp|\.post\(|\.put\(|\.patch\(")
_PY_HTTP_METHODS = frozenset({"post", "put", "patch", "get", "delete", "request"})
_PY_HTTP_MODULES = ("requests.", "httpx.", "aiohttp.")
_PY_HTTP_DATA_KW = ("json", "data", "params", "files", "content")
# 0.7.1 — openpyxl 워크시트 싱크. `ws.append([...])`·`ws.cell(row=, column=, value=...)` 은 엑셀 파일 저장이다(wb.save 로 끝난다).
# 워크시트인지는 이름(ws·sheet·worksheet)이나 대입값(`wb.active`·`create_sheet(`·`wb["Sheet"]`)으로 안다 — `rows.append(...)` 누적과 가른다.
_WS_NAME_RE = re.compile(r"(?i)^(?:ws|wsheet|sheet|worksheet|sh)\d*$")
_WS_VALUE_RE = re.compile(r"(?:^|\.)(?:active|create_sheet|get_sheet_by_name|worksheets)\b")
_PY_SCOPE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_ACCUMULATORS = frozenset({"append", "extend", "add", "insert", "appendleft"})


def _py_dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _py_dotted(node.func)
    return None


class _PyScope:
    def __init__(self, parent: "_PyScope | None") -> None:
        self.parent = parent
        self.assign: dict[str, list[tuple[int, ast.AST]]] = {}
        self.handles: set[str] = set()      # 파일 핸들
        self.writers: set[str] = set()      # csv.writer(f)

    def value_before(self, name: str, line: int):
        """``line`` 보다 앞선 마지막 대입값. 없으면 None(뒤에 선언된 것·매개변수는 모른다)."""
        for scope in self._chain():
            hist = scope.assign.get(name)
            if hist:
                before = [v for ln, v in hist if ln <= line]
                if before:
                    return before[-1]
                return None
        return None

    def is_handle(self, name: str) -> bool:
        return any(name in s.handles for s in self._chain())

    def is_writer(self, name: str) -> bool:
        return any(name in s.writers for s in self._chain())

    def _chain(self):
        s: _PyScope | None = self
        while s is not None:
            yield s
            s = s.parent


class _PyAnalyzer:
    def __init__(self, lines: list[str], filename: str) -> None:
        self.lines = lines
        self.filename = filename
        self.hits: dict[tuple[str, int], int] = {}

    def run(self, tree: ast.AST) -> list[tuple[str, int, str, str, int]]:
        self._visit_scope(tree, _PyScope(None))
        out = []
        for (rule, line), tier in sorted(self.hits.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            evidence = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
            out.append((rule, line, evidence[:200], CONFIDENCE, tier))
        return out

    def _own_statements(self, node: ast.AST):
        """이 범위의 문장을 안쪽 함수·클래스 정의로 들어가지 않고 돈다(그 정의 노드 자체는 낸다)."""
        stack = list(reversed(getattr(node, "body", []) or []))
        while stack:
            n = stack.pop()
            yield n
            if isinstance(n, _PY_SCOPE_TYPES):
                continue
            for field in ("body", "orelse", "finalbody", "handlers"):
                stack.extend(reversed(getattr(n, field, []) or []))

    def _visit_scope(self, node: ast.AST, scope: _PyScope) -> None:
        for st in self._own_statements(node):
            if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                value = st.value
                if value is None:
                    continue
                for t in targets:
                    for name in self._target_names(t):
                        scope.assign.setdefault(name, []).append((st.lineno, value))
                        callee = _py_dotted(value) if isinstance(value, ast.Call) else None
                        if callee in _PY_OPENERS or (callee or "").endswith(".open"):
                            scope.handles.add(name)
                        if callee in ("csv.writer", "csv.DictWriter"):
                            scope.writers.add(name)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    callee = _py_dotted(item.context_expr) if isinstance(item.context_expr, ast.Call) else None
                    if item.optional_vars is not None and isinstance(item.optional_vars, ast.Name):
                        if callee in _PY_OPENERS or (callee or "").endswith(".open"):
                            scope.handles.add(item.optional_vars.id)
                        if callee in ("csv.writer", "csv.DictWriter"):
                            scope.writers.add(item.optional_vars.id)
            elif isinstance(st, ast.For) and isinstance(st.target, ast.Name):
                scope.assign.setdefault(st.target.id, []).append((st.lineno, st.iter))
        # 누적(`rows.append([m.rrn, m.phone])`)은 안쪽 콜백 안에서도 이 범위의 이름을 채운다 — 전부 훑는다.
        for n in walk_tree(node):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _ACCUMULATORS
                    and isinstance(n.func.value, ast.Name) and n.args and n.func.value.id in scope.assign):
                scope.assign[n.func.value.id].append((n.lineno, n.args[-1]))
        for st in self._own_statements(node):
            for call in self._calls_in(st):
                self._check_sink(call, scope)
        for st in self._own_statements(node):
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._visit_scope(st, _PyScope(scope))
            elif isinstance(st, ast.ClassDef):
                for sub in st.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._visit_scope(sub, _PyScope(scope))

    @staticmethod
    def _target_names(t: ast.AST) -> list[str]:
        """대입 대상 이름. 제자리 정화(`row["rrn"] = mask(row["rrn"])`·`user.rrn = encrypt(user.rrn)`)도 추적하려고
        첨자·속성 대상은 `row[rrn]`·`user.rrn` 꼴의 합성 이름으로 적는다."""
        if isinstance(t, ast.Name):
            return [t.id]
        if isinstance(t, (ast.Tuple, ast.List)):
            return [n for e in t.elts for n in _PyAnalyzer._target_names(e)]
        key = _PyAnalyzer._composite_key(t)
        return [key] if key else []

    @staticmethod
    def _composite_key(t: ast.AST) -> str | None:
        if isinstance(t, ast.Attribute):
            d = _py_dotted(t)
            return d if d and "." in d else None
        if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
            base = _py_dotted(t.value)
            return f"{base}[{t.slice.value}]" if base else None
        return None

    @staticmethod
    def _calls_in(st: ast.AST):
        if isinstance(st, _PY_SCOPE_TYPES):
            return                                              # 안쪽 함수·클래스는 자기 범위에서 본다
        stack = [st]
        while stack:
            n = stack.pop()
            if isinstance(n, _PY_SCOPE_TYPES):
                continue
            if isinstance(n, ast.Call):
                yield n
            stack.extend(ast.iter_child_nodes(n))

    def _is_std_stream(self, node: ast.AST, scope: _PyScope, line: int) -> bool:
        if isinstance(node, ast.Attribute) and _py_dotted(node) in _PY_STD_STREAMS:
            return True
        if isinstance(node, ast.Name):
            v = scope.value_before(node.id, line)
            return isinstance(v, ast.Attribute) and _py_dotted(v) in _PY_STD_STREAMS
        return False

    def _is_worksheet(self, recv: ast.AST, scope: _PyScope, line: int) -> bool:
        """openpyxl 워크시트인가 — 이름 또는 대입값(`wb.active`·`create_sheet(...)`·`wb["Sheet1"]`)으로. 모르면 False(침묵)."""
        if isinstance(recv, ast.Attribute) and recv.attr == "active":
            return True
        if not isinstance(recv, ast.Name):
            return False
        if _WS_NAME_RE.match(recv.id):
            return True
        v = scope.value_before(recv.id, line)
        if v is None:
            return False
        text = _py_dotted(v) or _py_dotted(getattr(v, "func", None)) or ""
        if _WS_VALUE_RE.search(text):
            return True
        return isinstance(v, ast.Subscript) and (_py_dotted(v.value) or "").split(".")[-1] in ("wb", "workbook", "book")

    def _check_sink(self, call: ast.Call, scope: _PyScope) -> None:
        callee = _py_dotted(call.func) or ""
        func = call.func
        data: list[ast.AST] = []
        rule: str | None = None
        kw_too = False
        if isinstance(func, ast.Attribute):
            recv = func.value
            recv_name = _py_dotted(recv) or ""
            method = func.attr
            recv_is_open_call = isinstance(recv, ast.Call) and (_py_dotted(recv.func) in _PY_OPENERS or (_py_dotted(recv.func) or "").endswith(".open"))
            if method in ("write", "writelines") and ((isinstance(recv, ast.Name) and scope.is_handle(recv.id)) or recv_is_open_call):
                rule, data = RULE_STORE, call.args[:1]
            elif method in ("write", "writelines") and recv_name in _PY_STD_STREAMS:
                rule, data = RULE_LOG, call.args[:1]
            elif method in ("writerow", "writerows") and (
                scope.is_writer(recv_name) or (isinstance(recv, ast.Call) and _py_dotted(recv.func) in ("csv.writer", "csv.DictWriter"))
                or recv_name.endswith(("writer", "_w", "wr"))
            ):
                rule, data = RULE_STORE, call.args[:1]
            elif method in ("write_text", "write_bytes"):
                rule, data = RULE_STORE, call.args[:1]
            elif method in ("to_csv", "to_excel", "to_json", "to_parquet", "to_pickle"):
                rule, data = RULE_STORE, [recv]
            elif method == "append" and self._is_worksheet(recv, scope, call.lineno):
                rule, data = RULE_STORE, call.args[:1]                 # ws.append([name, rrn])
            elif method == "cell" and self._is_worksheet(recv, scope, call.lineno):
                value_kw = next((k.value for k in call.keywords if k.arg == "value"), None)
                if value_kw is not None:
                    rule, data = RULE_STORE, [value_kw]                # ws.cell(row=i, column=2, value=rrn)
            elif callee in _PY_DUMPERS:
                rule, data = RULE_STORE, call.args[:1]
            elif method in _PY_LOG_METHODS and _PY_LOG_RECV_RE.search(recv_name):
                rule, data, kw_too = RULE_LOG, list(call.args), True
        if rule is None:
            exfil = self._http_exfil_data(call, scope)
            if exfil is not None:
                rule, data = RULE_EXFIL, exfil
        if rule is None and isinstance(func, ast.Name) and func.id == "print":
            file_kw = next((k.value for k in call.keywords if k.arg == "file"), None)
            if file_kw is None or self._is_std_stream(file_kw, scope, call.lineno):
                rule, data = RULE_LOG, list(call.args)
            elif isinstance(file_kw, ast.Name) and scope.is_handle(file_kw.id):
                rule, data = RULE_STORE, list(call.args)
        if rule is None:
            return
        tier = 0
        for d in data:
            tier = _max(tier, self._tier(d, scope, call.lineno, 0))
        if kw_too:
            for k in call.keywords:                             # structlog `rrn=rrn` · `extra={"phone": phone}`
                kt = pii_tier(k.arg) if k.arg else 0
                if kt and not self._sanitized(k.value, scope, call.lineno, 0):
                    tier = _max(tier, kt)
                tier = _max(tier, self._tier(k.value, scope, call.lineno, 0))
        if rule == RULE_EXFIL and tier != 1:
            return      # 외부 전송은 1급만 — 2급(주소·연락처)을 지도·문자·메일 API 로 보내는 것은 흔한 정상 업무다
        if tier:
            key = (rule, call.lineno)
            self.hits[key] = _max(self.hits.get(key, 0), tier)

    # ── 외부 전송 ──
    def _url_prefix(self, node: ast.AST | None, scope: _PyScope, line: int, depth: int = 0) -> str:
        """주소 식의 **앞부분 리터럴** — 상수·f-string 머리·`+` 왼쪽·`.format()` 수신자·상수 이름(두 단계까지)."""
        if node is None or depth > 3:
            return ""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            first = node.values[0] if node.values else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return first.value
            if isinstance(first, ast.FormattedValue):
                return self._url_prefix(first.value, scope, line, depth + 1)
            return ""
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return self._url_prefix(node.left, scope, line, depth + 1)
        if isinstance(node, ast.Call):
            callee = _py_dotted(node.func) or ""
            if callee.endswith(".format") and isinstance(node.func, ast.Attribute):
                return self._url_prefix(node.func.value, scope, line, depth + 1)
            if callee.split(".")[-1] in ("urljoin", "join") and node.args:
                return self._url_prefix(node.args[0], scope, line, depth + 1)
            if callee.split(".")[-1] == "Request" and node.args:              # urllib.request.Request(url, data=…)
                return self._url_prefix(node.args[0], scope, line, depth + 1)
            return ""
        if isinstance(node, ast.Name):
            v = scope.value_before(node.id, line)
            return self._url_prefix(v, scope, getattr(v, "lineno", line), depth + 1) if v is not None else ""
        return ""

    def _http_exfil_data(self, call: ast.Call, scope: _PyScope) -> list[ast.AST] | None:
        """HTTP 전송 호출이고 목적지가 리터럴로 외부면 보낼 데이터 식들, 아니면 None.

        `requests.post(url, json=…)`·`httpx.get(url, params=…)`·`session.post(url, data=…)`·`urlopen(Request(url, data=…))`.
        주소 자체(f-string 질의 문자열)도 데이터다 — `requests.get(f"https://api.x/u?rrn={rrn}")`.
        """
        callee = _py_dotted(call.func) or ""
        last = callee.split(".")[-1]
        func = call.func
        url: ast.AST | None = None
        if last in ("urlopen",) and call.args:
            url = call.args[0]
        elif last in _PY_HTTP_METHODS and (callee.startswith(_PY_HTTP_MODULES) or isinstance(func, ast.Attribute)):
            if last == "request":
                url = call.args[1] if len(call.args) >= 2 else next((k.value for k in call.keywords if k.arg == "url"), None)
            else:
                url = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "url"), None)
        if url is None:
            return None
        if external_host_of(self._url_prefix(url, scope, call.lineno)) is None:
            return None
        data: list[ast.AST] = [url]
        start = 2 if last == "request" else 1
        data.extend(call.args[start:])
        data.extend(k.value for k in call.keywords if k.arg in _PY_HTTP_DATA_KW)
        req = url
        if last == "urlopen" and isinstance(url, ast.Name):                    # req = Request(url, data=…); urlopen(req)
            req = scope.value_before(url.id, call.lineno)
        if last == "urlopen" and isinstance(req, ast.Call):                    # Request(url, data=…)
            data.extend(req.args[1:])
            data.extend(k.value for k in req.keywords if k.arg == "data")
        return data

    # ── 정화 판정 ──
    @staticmethod
    def _has_sanitizer(v: ast.AST) -> bool:
        """식 어딘가에 정화·마스킹 연산이 있다(해시·암호화 호출, 자르기, `*` 치환)."""
        for n in walk_tree(v):
            if isinstance(n, ast.Call):
                name = _py_dotted(n.func) or ""
                last = name.split(".")[-1]
                if _is_sanitizer_name(name):
                    return True
                if last in ("replace", "sub") and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) \
                        and isinstance(n.args[1].value, str) and _STAR_RE.search(n.args[1].value):
                    return True
            if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice):
                return True
        return False

    def _sanitized(self, v: ast.AST | None, scope: _PyScope, line: int, depth: int) -> bool:
        """값이 정화를 거쳤고 날것이 섞이지 않았다 — 재대입(`rrn = mask(rrn)`)·사전 값 판정에 쓴다.

        값이 이름·속성·첨자(`user.rrn`·`row["rrn"]`)면 그 자리에 **먼저 기록된 제자리 정화**(`user.rrn = encrypt(user.rrn)`)를 본다.
        """
        if v is None:
            return False
        if isinstance(v, ast.Constant) and isinstance(v.value, str) and _MASKED_LITERAL_RE.search(v.value):
            return True                                         # 이미 가려진 리터럴 — 날것이 아니다
        if isinstance(v, (ast.Name, ast.Attribute, ast.Subscript)) and not (isinstance(v, ast.Subscript) and isinstance(v.slice, ast.Slice)):
            key = v.id if isinstance(v, ast.Name) else (self._composite_key(v) or "")
            prior = scope.value_before(key, line) if key else None
            if prior is not None and prior is not v:
                return self._sanitized(prior, scope, getattr(prior, "lineno", line), depth + 1)
            return False
        if not self._has_sanitizer(v):
            return False
        vline = getattr(v, "lineno", line)
        return self._tier(v, scope, vline - 1, depth + 1) == 0

    @staticmethod
    def _value_denies(name: str, v: ast.AST | None) -> bool:
        """값의 모양이 이름의 뜻을 뒤집는다 — `pwd = os.getcwd()` · `addr = ("0.0.0.0", 8000)` · `addr = sock.getpeername()`."""
        toks = set(_tokens(name))
        callee = (_py_dotted(v) or "") if isinstance(v, ast.Call) else ""
        last = callee.split(".")[-1]
        if "pwd" in toks and last in ("getcwd", "cwd"):
            return True
        if toks & {"addr", "address"}:
            if isinstance(v, ast.Tuple) and len(v.elts) == 2 and isinstance(v.elts[1], ast.Constant) and isinstance(v.elts[1].value, int):
                return True
            if last in ("getpeername", "getsockname", "address", "gethostbyname", "getaddrinfo", "accept"):
                return True
            if isinstance(v, ast.Attribute) and v.attr in ("remote_addr", "remoteAddress", "client_address", "peername", "host"):
                return True
        return False

    def _tier(self, node: ast.AST | None, scope: _PyScope, line: int, depth: int) -> int:
        """식 안에 정화 없이 들어 있는 개인정보의 등급. 0 = 없음/모름."""
        if node is None or depth > _MAX_DEPTH + 4:
            return 0
        if isinstance(node, ast.Name):
            t = pii_tier(node.id)
            v = scope.value_before(node.id, line)
            if t:
                if v is not None and (self._sanitized(v, scope, line, depth) or self._value_denies(node.id, v)):
                    return 0
                return t
            if v is not None and depth < _MAX_DEPTH and not (isinstance(v, ast.Name) and v.id == node.id):
                return self._tier(v, scope, getattr(v, "lineno", line) - 1, depth + 1)
            return 0
        if isinstance(node, ast.Attribute):
            t = pii_tier(node.attr)
            if t and node.attr in ("address", "addr") and (_py_dotted(node.value) or "").split(".")[-1] in ("server", "socket", "sock", "request", "req", "conn", "client", "handshake", "peer"):
                return 0
            if t:
                v = scope.value_before(self._composite_key(node) or "", line)    # `user.rrn = encrypt(user.rrn)` 뒤
                if v is not None and self._sanitized(v, scope, line, depth):
                    return 0
            return t
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):
                return 0                                        # `rrn[:6]` — 자르기(마스킹)
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                kt = pii_tier(key.value)
                if kt:
                    v = scope.value_before(self._composite_key(node) or "", line)   # `row["rrn"] = mask(row["rrn"])` 뒤
                    if v is not None and self._sanitized(v, scope, line, depth):
                        return 0
                return kt
            if isinstance(key, (ast.List, ast.Tuple)):          # `df[["name", "rrn"]]` — 열 고르기
                tier = 0
                for e in key.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        tier = _max(tier, pii_tier(e.value))
                return tier
            return 0
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._tier(node.elt, scope, line, depth + 1)
        if isinstance(node, ast.DictComp):
            return _max(self._tier(node.key, scope, line, depth + 1), self._tier(node.value, scope, line, depth + 1))
        if isinstance(node, ast.Call):
            callee = _py_dotted(node.func) or ""
            last = callee.split(".")[-1]
            if _is_sanitizer_name(callee):
                return 0
            if last in ("replace", "sub") and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                if _STAR_RE.search(node.args[1].value):
                    return 0                                    # `.replace(x, "****")` · `re.sub(p, "*", s)`
                # 하이픈 제거 같은 정규화는 정화가 아니다 — 수신자(또는 re.sub 의 대상)를 그대로 본다
                target = node.func.value if isinstance(node.func, ast.Attribute) and last == "replace" else (node.args[2] if len(node.args) >= 3 else None)
                return self._tier(target, scope, line, depth + 1)
            if last == "get" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                return pii_tier(node.args[0].value)             # `form.get("rrn")`
            if callee in _PY_PASS_CALLS or last in _PY_PASS_METHODS:
                tier = 0
                if isinstance(node.func, ast.Attribute) and callee not in _PY_PASS_CALLS:
                    tier = _max(tier, self._tier(node.func.value, scope, line, depth + 1))
                for a in node.args:
                    tier = _max(tier, self._tier(a, scope, line, depth + 1))
                for k in node.keywords:
                    kt = pii_tier(k.arg) if k.arg else 0
                    if kt and self._sanitized(k.value, scope, line, depth):
                        continue
                    tier = _max(tier, _max(kt, self._tier(k.value, scope, line, depth + 1)))
                return tier
            return 0                                            # 모르는 호출 결과 — 침묵
        if isinstance(node, ast.JoinedStr):
            tier = 0
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    tier = _max(tier, self._tier(v.value, scope, line, depth + 1))
            return tier
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod) and isinstance(node.right, ast.Tuple):
                tier = 0
                for e in node.right.elts:
                    tier = _max(tier, self._tier(e, scope, line, depth + 1))
                return tier
            return _max(self._tier(node.left, scope, line, depth + 1), self._tier(node.right, scope, line, depth + 1))
        if isinstance(node, ast.Dict):
            tier = 0
            for k, v in zip(node.keys, node.values):
                kt = pii_tier(k.value) if isinstance(k, ast.Constant) and isinstance(k.value, str) else 0
                if kt:
                    if not self._sanitized(v, scope, line, depth):   # 키가 개인정보라도 값이 정화돼 있으면 깨끗하다
                        tier = _max(tier, kt)
                else:
                    tier = _max(tier, self._tier(v, scope, line, depth + 1))
            return tier
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            tier = 0
            for e in node.elts:
                tier = _max(tier, self._tier(e, scope, line, depth + 1))
            return tier
        if isinstance(node, ast.IfExp):
            return _max(self._tier(node.body, scope, line, depth + 1), self._tier(node.orelse, scope, line, depth + 1))
        if isinstance(node, (ast.Starred, ast.Await)):
            return self._tier(node.value, scope, line, depth + 1)
        return 0


def has_py_sink_hint(code: str) -> bool:
    return bool(_PY_SINK_HINT_RE.search(code))


def scan_pii_flows_py(tree: ast.AST, source_lines: list[str], filename: str) -> list[tuple[str, int, str, str, int]]:
    """Python — ``(rule_id, line, evidence, confidence, tier)``."""
    try:
        return _PyAnalyzer(source_lines, filename).run(tree)
    except RecursionError:
        return []


# ── JavaScript / TypeScript (tree-sitter) ──────────────────────────────────
_JS_STORE_FUNCS = frozenset({"writeFile", "writeFileSync", "appendFile", "appendFileSync", "outputFile", "outputFileSync",
                             "writeJson", "writeJSON", "writeJsonSync", "writeJSONSync"})
_JS_LOG_RECV_RE = re.compile(r"(?i)(?:^|\.)(?:console|log|logger|winston|log4js|pino|bunyan|_log|applog|getLogger\([^)]*\)|createLogger\([^)]*\))$")
_JS_LOG_METHODS = frozenset({"log", "info", "warn", "warning", "error", "debug", "trace", "verbose", "silly", "fatal", "notice"})
_JS_PASS_FUNCS = frozenset({"String", "JSON.stringify", "util.format", "util.inspect", "Object.values", "Object.entries", "Array.from", "encodeURIComponent", "encodeURI", "btoa", "Buffer.from"})
_JS_PASS_METHODS = frozenset({"toString", "trim", "toUpperCase", "toLowerCase", "join", "concat", "padStart", "padEnd", "toJSON", "valueOf", "normalize", "map", "filter", "flatMap", "flat", "sort", "reverse"})
_JS_MASK_METHODS = frozenset({"slice", "substring", "substr", "charAt"})
_JS_SINK_HINT_RE = re.compile(r"writeFile|appendFile|outputFile|writeJson|createWriteStream|console\.|logger\.|\blog\.|Storage\.setItem|stdout|stderr|getLogger"
                              r"|\bfetch\s*\(|axios|\$\.(?:ajax|post|get)\b|sendBeacon")
_JS_HTTP_METHODS = frozenset({"post", "put", "patch", "get", "delete", "request"})
_JS_PII_HINT_RE = re.compile("(?i)" + _hint_words())
_JS_FUNC_TYPES = frozenset({"function_declaration", "function_expression", "function", "arrow_function", "method_definition", "generator_function_declaration", "generator_function"})
_JS_WRAPPERS = frozenset({"parenthesized_expression", "await_expression", "spread_element", "as_expression", "non_null_expression", "satisfies_expression"})
_JS_ACCUMULATORS = frozenset({"push", "unshift", "add"})
_JS_NET_OBJECTS = frozenset({"server", "socket", "sock", "req", "request", "conn", "client", "handshake", "peer", "res", "app", "ws"})


def has_js_hints(code: str) -> bool:
    return bool(_JS_SINK_HINT_RE.search(code)) and bool(_JS_PII_HINT_RE.search(code))


class _JsAnalyzer:
    def __init__(self, src: bytes, lines: list[str]) -> None:
        from ._ts_parse import LineIndex
        self.line_no = LineIndex(src)
        self.src = src
        self.lines = lines
        self.hits: dict[tuple[str, int], int] = {}

    def text(self, n) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def run(self, root) -> list[tuple[str, int, str, str, int]]:
        self._scope(root, {}, set())
        out = []
        for (rule, line), tier in sorted(self.hits.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            evidence = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
            out.append((rule, line, evidence[:200], CONFIDENCE, tier))
        return out

    def _own_nodes(self, node):
        """안쪽 함수로 들어가지 않고 이 범위의 노드를 돈다(안쪽 함수 노드 자체는 낸다)."""
        stack = list(reversed(node.children))
        while stack:
            n = stack.pop()
            yield n
            if n.type in _JS_FUNC_TYPES:
                continue
            stack.extend(reversed(n.children))

    @staticmethod
    def _all_nodes(node):
        stack = [node]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.children))

    def _scope(self, node, outer_assign: dict, outer_handles: set) -> None:
        assign = {k: list(v) for k, v in outer_assign.items()}
        handles = set(outer_handles)
        declared_here: set[str] = set()
        for n in self._own_nodes(node):
            name = value = None
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            elif n.type == "assignment_expression":
                name, value = n.child_by_field_name("left"), n.child_by_field_name("right")
            if name is not None and name.type == "identifier" and value is not None:
                nm = self.text(name)
                declared_here.add(nm)
                assign.setdefault(nm, []).append((self.line_no(n), value))
                if value.type == "call_expression" and self._callee(value).endswith("createWriteStream"):
                    handles.add(nm)
        # 누적(`out.push(u.rrn)`) — 안쪽 콜백 안이라도 이 범위에서 선언한 배열을 채운다
        for n in self._all_nodes(node):
            if n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is not None and f.type == "member_expression":
                    obj, prop = f.child_by_field_name("object"), f.child_by_field_name("property")
                    if obj is not None and prop is not None and obj.type == "identifier" and self.text(prop) in _JS_ACCUMULATORS \
                            and self.text(obj) in declared_here:
                        args = self._args(n)
                        if args:
                            assign[self.text(obj)].append((self.line_no(n), args[-1]))
        for n in self._own_nodes(node):
            if n.type == "call_expression":
                self._check_sink(n, assign, handles)
        for n in self._own_nodes(node):
            if n.type in _JS_FUNC_TYPES:
                self._scope(n, assign, handles)

    def _callee(self, call) -> str:
        f = call.child_by_field_name("function")
        return self.text(f).replace("?.", ".") if f is not None else ""

    def _args(self, call) -> list:
        a = call.child_by_field_name("arguments")
        return [c for c in a.named_children if c.type != "comment"] if a is not None else []

    def _check_sink(self, call, assign: dict, handles: set) -> None:
        callee = self._callee(call)
        f = call.child_by_field_name("function")
        last = callee.rsplit(".", 1)[-1] if ")" not in callee.rsplit(".", 1)[-1] else callee.rsplit(".", 1)[-1]
        recv = ""
        if f is not None and f.type == "member_expression":
            obj = f.child_by_field_name("object")
            prop = f.child_by_field_name("property")
            recv = self.text(obj).replace("?.", ".") if obj is not None else ""
            last = self.text(prop) if prop is not None else last
        args = self._args(call)
        rule: str | None = None
        data: list = []
        if last in _JS_STORE_FUNCS and len(args) >= 2:
            rule, data = RULE_STORE, [args[1]]
        elif last == "setItem" and recv.endswith(("localStorage", "sessionStorage")) and len(args) >= 2:
            rule, data = RULE_STORE, [args[1]]
        elif last in ("write", "end") and recv and (recv in handles or "createWriteStream(" in recv) and args:
            rule, data = RULE_STORE, args[:1]
        elif last == "write" and recv in ("process.stdout", "process.stderr") and args:
            rule, data = RULE_LOG, args[:1]
        elif last in _JS_LOG_METHODS and recv and _JS_LOG_RECV_RE.search(recv):
            rule, data = RULE_LOG, list(args)
        if rule is None:
            exfil = self._http_exfil_data(callee, last, recv, args, assign, self.line_no(call))
            if exfil:
                rule, data = RULE_EXFIL, exfil
        if rule is None or not data:
            return
        line = self.line_no(call)
        tier = 0
        for d in data:
            tier = _max(tier, self._tier(d, assign, line, 0))
        if rule == RULE_EXFIL and tier != 1:
            return      # 외부 전송은 1급만(위 Python 과 같은 이유)
        if tier:
            key = (rule, line)
            self.hits[key] = _max(self.hits.get(key, 0), tier)

    # ── 외부 전송 ──
    def _obj_prop(self, obj, name: str):
        if obj is None or obj.type != "object":
            return None
        for c in obj.named_children:
            if c.type == "pair":
                k = c.child_by_field_name("key")
                kname = self._string_value(k) if k is not None and k.type == "string" else (self.text(k) if k is not None else "")
                if kname == name:
                    return c.child_by_field_name("value")
            elif c.type == "shorthand_property_identifier" and self.text(c) == name:
                return c
        return None

    def _url_prefix(self, n, assign: dict, line: int, depth: int = 0) -> str:
        if n is None or depth > 3:
            return ""
        if n.type == "string":
            return self._string_value(n)
        if n.type == "template_string":
            out = ""
            for c in n.children:
                if c.type == "template_substitution":
                    break
                if c.type in ("string_fragment", "escape_sequence"):
                    out += self.text(c)
            return out
        if n.type == "binary_expression":
            return self._url_prefix(n.child_by_field_name("left"), assign, line, depth + 1)
        if n.type in _JS_WRAPPERS:
            inner = n.named_children
            return self._url_prefix(inner[0], assign, line, depth + 1) if inner else ""
        if n.type == "identifier":
            hist = assign.get(self.text(n))
            if hist:
                before = [val for ln, val in hist if ln <= line]
                if before:
                    return self._url_prefix(before[-1], assign, self.line_no(before[-1]), depth + 1)
        if n.type == "new_expression":                                          # new URL("https://…")
            a = n.child_by_field_name("arguments")
            args = [c for c in a.named_children] if a is not None else []
            return self._url_prefix(args[0], assign, line, depth + 1) if args else ""
        return ""

    def _http_exfil_data(self, callee: str, last: str, recv: str, args: list, assign: dict, line: int) -> list | None:
        """`fetch(url, {body})`·`axios.post(url, data, {params})`·`axios({url, data})`·`$.ajax({url, data})`·`$.post(url, data)`·
        `navigator.sendBeacon(url, data)` — 목적지가 리터럴로 외부면 보낼 데이터 노드들, 아니면 None."""
        url = None
        data: list = []
        if callee == "fetch" and args:
            url = args[0]
            opts = args[1] if len(args) >= 2 else None
            body = self._obj_prop(opts, "body")
            if body is not None:
                data.append(body)
        elif callee.endswith("sendBeacon") and args:
            url, data = args[0], list(args[1:2])
        elif (recv in ("axios", "$", "jQuery") or recv.endswith(".axios")) and last in _JS_HTTP_METHODS | {"ajax"}:
            if args and args[0].type == "object":                               # axios.request({url, data}) · $.ajax({url, data})
                cfg = args[0]
                url = self._obj_prop(cfg, "url")
                data = [x for x in (self._obj_prop(cfg, "data"), self._obj_prop(cfg, "params"), self._obj_prop(cfg, "body")) if x is not None]
            elif args:
                url = args[0]
                if last in ("post", "put", "patch") and len(args) >= 2:
                    data.append(args[1])
                cfg = args[2] if last in ("post", "put", "patch") and len(args) >= 3 else (args[1] if len(args) >= 2 and last in ("get", "delete") else None)
                if last == "get" and recv in ("$", "jQuery") and len(args) >= 2:
                    data.append(args[1])                                        # $.get(url, data)
                params = self._obj_prop(cfg, "params")
                if params is not None:
                    data.append(params)
        elif callee == "axios" and args and args[0].type == "object":
            cfg = args[0]
            url = self._obj_prop(cfg, "url")
            data = [x for x in (self._obj_prop(cfg, "data"), self._obj_prop(cfg, "params")) if x is not None]
        if url is None or external_host_of(self._url_prefix(url, assign, line)) is None:
            return None
        return [url, *data]

    # ── 정화 판정 ──
    def _has_sanitizer(self, v) -> bool:
        for n in self._all_nodes(v):
            if n.type == "call_expression":
                cal = self._callee(n)
                last = cal.split(".")[-1]
                if _is_sanitizer_name(cal) or last in _JS_MASK_METHODS:
                    return True
                args = self._args(n)
                if last in ("replace", "replaceAll") and len(args) >= 2 and args[1].type == "string" and _STAR_RE.search(self._string_value(args[1])):
                    return True
        return False

    def _sanitized(self, v, assign: dict, line: int, depth: int) -> bool:
        if v is None:
            return False
        if v.type in ("string", "template_string") and _MASKED_LITERAL_RE.search(self._string_value(v)):
            return True                                         # 이미 가려진 리터럴 — 날것이 아니다
        if not self._has_sanitizer(v):
            return False
        return self._tier(v, assign, self.line_no(v) - 1, depth + 1) == 0

    def _value_denies(self, name: str, v) -> bool:
        toks = set(_tokens(name))
        if not (toks & {"addr", "address"}) or v is None:
            return False
        t = self.text(v)
        return bool(re.search(r"\.(?:address\(\)|remoteAddress|localAddress|handshake\.address|ip$)|getpeername|getsockname", t))

    def _callback_tier(self, fn, assign: dict, line: int, depth: int) -> int:
        """`u => u.rrn` · `function(u){ return u.rrn; }` — 콜백이 돌려주는 값의 등급."""
        body = fn.child_by_field_name("body")
        if body is None:
            return 0
        if body.type != "statement_block":
            return self._tier(body, assign, line, depth + 1)
        tier = 0
        for n in self._all_nodes(body):
            if n.type == "return_statement":
                for c in n.named_children:
                    tier = _max(tier, self._tier(c, assign, line, depth + 1))
        return tier

    def _tier(self, n, assign: dict, line: int, depth: int) -> int:
        if n is None or depth > _MAX_DEPTH + 4:
            return 0
        t = n.type
        if t in _JS_WRAPPERS:
            inner = [c for c in n.named_children if c.type not in ("type_identifier", "generic_type", "predefined_type", "comment")]
            return self._tier(inner[0], assign, line, depth + 1) if inner else 0
        if t in ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"):
            name = self.text(n)
            tier = pii_tier(name)
            hist = assign.get(name)
            v = None
            if hist:
                before = [val for ln, val in hist if ln <= line]
                v = before[-1] if before else None
            if tier:
                if v is not None and (self._sanitized(v, assign, line, depth) or self._value_denies(name, v)):
                    return 0
                return tier
            if v is not None and depth < _MAX_DEPTH and not (v.type == "identifier" and self.text(v) == name):
                return self._tier(v, assign, self.line_no(v) - 1, depth + 1)
            return 0
        if t == "member_expression":
            prop = n.child_by_field_name("property")
            obj = n.child_by_field_name("object")
            pt = pii_tier(self.text(prop)) if prop is not None else 0
            if pt and prop is not None and self.text(prop) in ("address", "addr", "remoteAddress", "localAddress") and obj is not None \
                    and self.text(obj).split(".")[-1] in _JS_NET_OBJECTS:
                return 0
            return pt
        if t == "subscript_expression":
            idx = n.child_by_field_name("index")
            if idx is not None and idx.type == "string":
                return pii_tier(self._string_value(idx))
            return 0
        if t in _JS_FUNC_TYPES:
            return self._callback_tier(n, assign, line, depth)
        if t == "call_expression":
            callee = self._callee(n)
            last = callee.split(".")[-1]
            args = self._args(n)
            fnode = n.child_by_field_name("function")
            if _is_sanitizer_name(callee) or last in _JS_MASK_METHODS:
                return 0
            if last in ("replace", "replaceAll") and len(args) >= 2 and args[1].type == "string":
                if _STAR_RE.search(self._string_value(args[1])):
                    return 0
                return self._tier(fnode.child_by_field_name("object") if fnode is not None and fnode.type == "member_expression" else None, assign, line, depth + 1)
            if last == "get" and args and args[0].type == "string":
                return pii_tier(self._string_value(args[0]))
            if callee in _JS_PASS_FUNCS or last in _JS_PASS_METHODS or last == "forEach":
                tier = 0
                if fnode is not None and fnode.type == "member_expression" and callee not in _JS_PASS_FUNCS and last not in ("map", "flatMap", "filter"):
                    tier = _max(tier, self._tier(fnode.child_by_field_name("object"), assign, line, depth + 1))
                for a in args:
                    tier = _max(tier, self._tier(a, assign, line, depth + 1))
                return tier
            return 0
        if t == "template_string":
            tier = 0
            for c in n.named_children:
                if c.type == "template_substitution":
                    for e in c.named_children:
                        tier = _max(tier, self._tier(e, assign, line, depth + 1))
            return tier
        if t == "binary_expression":
            return _max(self._tier(n.child_by_field_name("left"), assign, line, depth + 1),
                        self._tier(n.child_by_field_name("right"), assign, line, depth + 1))
        if t == "ternary_expression":
            return _max(self._tier(n.child_by_field_name("consequence"), assign, line, depth + 1),
                        self._tier(n.child_by_field_name("alternative"), assign, line, depth + 1))
        if t == "object":
            tier = 0
            for c in n.named_children:
                if c.type == "pair":
                    k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                    kname = self._string_value(k) if k is not None and k.type == "string" else (self.text(k) if k is not None else "")
                    kt = pii_tier(kname)
                    if kt:
                        if not self._sanitized(v, assign, line, depth):
                            tier = _max(tier, kt)
                    elif v is not None:
                        tier = _max(tier, self._tier(v, assign, line, depth + 1))
                elif c.type in ("shorthand_property_identifier", "spread_element"):
                    tier = _max(tier, self._tier(c, assign, line, depth + 1))
            return tier
        if t == "array":
            tier = 0
            for c in n.named_children:
                tier = _max(tier, self._tier(c, assign, line, depth + 1))
            return tier
        return 0

    def _string_value(self, n) -> str:
        if n is None:
            return ""
        return "".join(self.text(c) for c in n.named_children if c.type in ("string_fragment", "escape_sequence")) or self.text(n).strip("'\"`")


def scan_pii_flows_js(root, src: bytes, filename: str) -> list[tuple[str, int, str, str, int]]:
    """JS/TS — ``(rule_id, line, evidence, confidence, tier)``. tree-sitter 루트와 원문 바이트를 받는다."""
    lines = src.decode("utf-8", "replace").splitlines()
    try:
        return _JsAnalyzer(src, lines).run(root)
    except RecursionError:
        return []

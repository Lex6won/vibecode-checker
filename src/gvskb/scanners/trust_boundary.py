"""신뢰 경계(trust-boundary, 설계 20 WP2) — **검증되지 않은 값이 결정·실행에 그대로 쓰인다**를 파일 단위로 본다.

정규식 룰은 호출 모양("`jwt.decode(` 가 있다")만 보고, 흐름 엔진은 요청 값 → 싱크만 좇는다. 그 사이에 남은 공백이
홀드아웃 l 말뭉치의 미탐 9건이었다 — 서명 없이 디코드한 토큰으로 역할을 가르고, 서명 검증 없는 웹훅 본문으로 주문을
갱신하고, 요청 헤더가 어떤 글자와 같다는 것만으로 미들웨어를 통과시키고, LLM 응답을 SQL·셸에 넣고, AI 도구가 인자를
그대로 셸에 넘기고, 재귀 병합이 `__proto__` 를 거르지 않는다. 공통점은 **출처의 신뢰 등급과 쓰임이 어긋난다**는 것이다.

여섯 판정(룰 ID 는 불변):
1. GOV-AUTH-JWT-DECODE-001(신설) — 서명 검증 없는 `jwt.decode`·`jwtDecode`·`decodeJwt` 결과가 역할·사용자 식별 분기·조회에 쓰임.
   같은 파일에 `verify`·`jwtVerify` 류가 있으면 침묵(JS/TS 만 — PyJWT 의 `decode` 는 기본이 검증이고, 검증을 끈 호출은
   GOV-AUTH-JWT-VERIFY-001 이 이미 확증으로 잡는다).
2. GOV-WEBHOOK-SIGNATURE-001(신설) — 경로·파일·함수 이름이 웹훅인 진입점이 요청 본문을 읽어 DB 쓰기·실행·발송을 하는데,
   파일 어디에도 서명·비밀 검증 흔적(HMAC·compare_digest·timingSafeEqual·constructEvent·토큰·Authorization 비교)이 없음.
3. GOV-JS-PROTOTYPE-POLLUTION-001(신설) — 직접 짠 재귀 병합·경로 설정 함수가 외부 키로 `obj[key] = …` 하면서
   `__proto__`·`constructor`·`prototype`·`hasOwnProperty`·`Object.create(null)` 거부가 없음. 라이브러리(lodash·deepmerge)는 보지
   않는다 — 최신판은 자체 방어가 있고 버전은 파일만으로 알 수 없다(모르면 침묵).
4. GOV-AUTH-BYPASS-PARAM-001(보강) — 요청 헤더·매개변수 값이 **리터럴과 같다**는 조건 하나로 세션 부여·`next()`·관리자 플래그가
   켜짐(인증 문맥이 있는 함수 안에서만). 환경변수·비밀과 비교하면 침묵.
5. GOV-LLM-OUTPUT-HANDLING-001(보강) — LLM 응답 본문(`.choices[0].message.content`·`.content[0].text`·`.output_text`·`.text`)을
   받은 변수가 검증·파싱 없이 `exec`·`eval`·`subprocess`·`.execute`·raw SQL·`innerHTML`·파일 경로에 **직접 인자**로 들어감.
6. GOV-AGENT-EXCESSIVE-AUTHORITY-001(보강) — AI 도구 정의(`tool({ execute })`·`server.tool`·`DynamicTool`·`@tool`·`@mcp.tool`)의
   실행 함수가 도구 인자를 그대로 셸·파일 삭제/쓰기·raw SQL 에 넘김. 허용 목록·경로 제한·확인 단계가 보이면 침묵.

모든 판정은 likely 이하다(신설 3건은 룰 자체가 경고). 구조 인식은 정규식·괄호 짝으로 한다 — tree-sitter 없는 PC 에서도 같은
판정이 나와야 하고, 보는 모양이 선언형이라 충분하다. 판정이 애매하면 **내지 않는다**(정탐↑오탐↓, 모르면 침묵).
"""
from __future__ import annotations

import re

from ..schema import Finding
from .agent_surface import _mask_pattern_definition_lines
from .authz_posture import _js_body, _js_fn_body
from .base import ScannerAdapter
from .regex_scanner import build_finding, lookup_rule, redact_evidence

ENGINE = "trust-boundary"
RULE_JWT_DECODE = "GOV-AUTH-JWT-DECODE-001"
RULE_WEBHOOK = "GOV-WEBHOOK-SIGNATURE-001"
RULE_PROTO = "GOV-JS-PROTOTYPE-POLLUTION-001"
RULE_BYPASS = "GOV-AUTH-BYPASS-PARAM-001"
RULE_LLM_OUTPUT = "GOV-LLM-OUTPUT-HANDLING-001"
RULE_AGENT = "GOV-AGENT-EXCESSIVE-AUTHORITY-001"
RULE_IDS = (RULE_JWT_DECODE, RULE_WEBHOOK, RULE_PROTO, RULE_BYPASS, RULE_LLM_OUTPUT, RULE_AGENT)

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
_PY_SUFFIXES = (".py", ".pyw")
_MAX_SRC = 400_000
_MAX_PER_RULE = 6


def _lang(filename: str, language: str | None) -> str | None:
    if language:
        low = language.lower()
        if low == "python":
            return "py"
        if low in ("javascript", "typescript", "js", "ts", "jsx", "tsx"):
            return "js"
        return None
    fn = filename.lower()
    if fn.endswith(_PY_SUFFIXES):
        return "py"
    if fn.endswith(_JS_SUFFIXES):
        return "js"
    return None


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _py_block(lines: list[str], start: int) -> tuple[int, int]:
    """`lines[start]` 가 `def`/`if` 머리줄일 때 그 본문(들여쓰기가 더 깊은 줄들)의 [시작, 끝) 인덱스."""
    head_indent = len(lines[start]) - len(lines[start].lstrip())
    i = start + 1
    n = len(lines)
    while i < n:
        ln = lines[i]
        if ln.strip() == "" or ln.lstrip().startswith("#"):
            i += 1
            continue
        if len(ln) - len(ln.lstrip()) <= head_indent:
            break
        i += 1
    return start + 1, i


def _py_enclosing_def(lines: list[str], idx: int) -> tuple[str, str]:
    """`idx` 줄을 감싸는 가장 가까운 `def` 의 (이름, 본문 텍스트). 없으면 ('', 앞뒤 15줄)."""
    my_indent = len(lines[idx]) - len(lines[idx].lstrip())
    for j in range(idx - 1, -1, -1):
        m = re.match(r"^(\s*)(?:async\s+)?def\s+(\w+)\s*\(", lines[j])
        if m and len(m.group(1)) < my_indent:
            a, b = _py_block(lines, j)
            return m.group(2), "\n".join(lines[a:b])
    lo, hi = max(0, idx - 15), min(len(lines), idx + 16)
    return "", "\n".join(lines[lo:hi])


def _js_enclosing_fn(text: str, idx: int) -> tuple[str, str]:
    """`idx` 위치를 감싸는 가장 가까운 함수(선언·화살표·메서드)의 (이름, 본문). 없으면 ('', 앞뒤 1,200자)."""
    best: tuple[int, str, str] | None = None
    for m in _JS_FN_HEAD.finditer(text, 0, idx):
        name = m.group("n1") or m.group("n2") or m.group("n3") or ""
        body = _js_fn_body(text, m.start())
        bstart = text.find("{", m.end() - 1)
        if bstart < 0:
            continue
        if bstart <= idx < bstart + len(body) + 1:
            best = (m.start(), name, body)
    if best is not None:
        return best[1], best[2]
    lo, hi = max(0, idx - 1200), min(len(text), idx + 1200)
    return "", text[lo:hi]


_JS_FN_HEAD = re.compile(
    r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(?P<n1>\w*)\s*(?:<[^>\n]*>)?\s*\("
    r"|(?:const|let|var)\s+(?P<n2>\w+)\s*(?::[^=\n]+)?=\s*(?:async\s*)?(?:\([^)\n]*\)|\w+)\s*(?::\s*[^=\n]+)?=>\s*\{"
    r"|(?P<n3>\w+)\s*:\s*(?:async\s*)?\([^)\n]*\)\s*(?::\s*[^=\n]+)?=>\s*\{",
)

# ─────────────────────────────────────────────────────────────────────────────
# 1. JWT 디코드 결과로 인가 (JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_JWT_DECODE_ASSIGN = re.compile(
    r"(?:const|let|var)\s+(?:(?P<var>\w+)|\{(?P<names>[^}\n]*)\})\s*(?::\s*[^=\n]+)?=\s*(?:await\s+)?"
    r"(?:(?:jwt|jose|jsonwebtoken|jwtLib|JWT)\.decode|jwtDecode|jwt_decode|decodeJwt|decodeJWT)\s*\(",
)
# 검증 흔적 — 하나라도 있으면 이 파일의 디코드는 "헤더만 보기"일 가능성이 높다(모르면 침묵).
_JWT_VERIFIED = re.compile(
    r"\.verify(?:Async)?\s*\(|jwtVerify\s*\(|verify(?:Jwt|Token|IdToken|Session)\w*\s*\(|verify_(?:jwt|token)\s*\("
    r"|getToken\s*\(|getServerSession\s*\(|\bauth\(\)|jwks|JWKS|createRemoteJWKSet|verifyAccessToken|validateToken\s*\(",
)
_CLAIM_FIELDS = (r"(?:payload\.)?(?:role|roles|isAdmin|is_admin|admin|sub|userId|user_id|uid|id|email|scope|scopes"
                 r"|permissions?|groups?|tenant\w*|org\w*|plan|tier)\b")


def _jwt_authz_use(body: str, var: str) -> int | None:
    """`var` 가 분기·조회·신원 배정에 쓰이는 첫 위치(없으면 None). 로그·헤더 읽기만이면 None."""
    pat = re.compile(
        rf"(?:(?:if|while|return|case|&&|\|\||\?)\b[^\n]*?\b{var}\??\.{_CLAIM_FIELDS}"
        rf"|\b{var}\??\.{_CLAIM_FIELDS}\s*(?:===|!==|==|!=|\bin\b|\.includes\()"
        rf"|(?:where|findUnique|findOne|findFirst|findById|findByPk|eq|get|query|select)\b[^\n]*?\b{var}\??\.{_CLAIM_FIELDS}"
        rf"|(?:req|request|ctx|res\.locals|locals|context|event)\.(?:user|auth|session|claims)\s*=\s*{var}\b"
        rf"|\b{var}\??\.{_CLAIM_FIELDS}\s*(?:\?|\|\||&&)[^\n]*(?:redirect|next\(|json\(|status\()"
        rf"|if\s*\(\s*!?\s*{var}\s*\))"
    )
    m = pat.search(body)
    if m is None:
        return None
    # 로깅·디버그 용도만인가(그 줄에 console/logger 만 있고 분기가 없으면 위 패턴에 안 걸린다) — 통과.
    return m.start()


def judge_jwt_decode(text: str, rel: str) -> list[Finding]:
    if not _JWT_DECODE_ASSIGN.search(text):
        return []
    if _JWT_VERIFIED.search(text):
        return []
    out: list[Finding] = []
    for m in _JWT_DECODE_ASSIGN.finditer(text):
        names = [m.group("var")] if m.group("var") else [
            n.split(":")[-1].strip() for n in re.split(r"[,\s]+", m.group("names") or "") if n.strip()
        ]
        names = [n for n in names if re.fullmatch(r"\w+", n or "")]
        if not names:
            continue
        _, body = _js_enclosing_fn(text, m.start())
        # 본문 안에서 디코드 **뒤**만 본다.
        after = body[body.find(names[0]) if names[0] in body else 0:]
        hit_var = None
        hit_pos = None
        for v in names:
            if m.group("var"):
                pos = _jwt_authz_use(after, v)
            else:
                # 구조분해 `{ role }` — 이름 자체가 분기에 쓰이면
                mm = re.search(rf"(?:if|return|case|&&|\|\||\?)\b[^\n]*?\b{v}\b\s*(?:===|!==|==|!=|\?|&&|\|\|)", after)
                pos = mm.start() if mm else None
            if pos is not None:
                hit_var, hit_pos = v, pos
                break
        if hit_var is None:
            continue
        if re.search(rf"\b{hit_var}\??\.header\b", after) and not re.search(rf"\b{hit_var}\??\.(?:payload\.)?(?:role|sub|userId|user_id|email|isAdmin)\b", after):
            continue   # `{ complete: true }` 로 헤더(kid)만 읽는 정상 용법
        use_line = _line_of(text, m.start()) + after.count("\n", 0, hit_pos)
        out.append(_emit(RULE_JWT_DECODE, rel=rel, line=_line_of(text, m.start()),
                         evidence=f"서명 검증 없는 디코드 결과 `{hit_var}` 를 인가 판단에 사용({use_line}행) — 이 파일에 verify 호출 없음",
                         confidence="likely"))
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
# 2. 웹훅 서명 미검증 (Python · JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_WEBHOOK_WORD = re.compile(r"web_?hooks?|\bipn\b|notify(?:_url)?|notification|/hooks?(?:/|$)|hooks?/", re.I)
# OAuth 콜백·로그인 경로는 웹훅이 아니다.
_NOT_WEBHOOK_PATH = re.compile(r"oauth|/auth\b|login|signin|sign-in|logout|session", re.I)
_BODY_READ = re.compile(
    r"request\.json\(\)|request\.get_json\(|request\.data\b|request\.get_data\(|request\.form\b|json\.loads\(\s*request"
    r"|req\.body\b|await\s+(?:req|request)\.(?:json|text|formData)\(\)|c\.req\.json\(|ctx\.request\.body|event\.body\b|JSON\.parse\(",
)
_WEBHOOK_EFFECT = re.compile(
    r"\.(?:update|update_?many|upsert|create|insert|insert_?one|save|delete|delete_?many|destroy|find_?one_?and_?update|execute|executemany|commit"
    r"|send_?mail|sendMail|publish|set_?status|mark_?paid|fulfill)\s*\(|UPDATE\s+\w+\s+SET|INSERT\s+INTO|DELETE\s+FROM|\.status\s*=\s*['\"]",
    re.I,
)
# 서명·비밀·발신자 검증 흔적 — 하나라도 있으면 침묵(비교가 맞는지는 사람이 본다).
_WEBHOOK_VERIFIED = re.compile(
    r"signature|hmac|timingSafeEqual|compare_digest|constructEvent|verify|validat|svix|x-hub-|secret|checksum|digest"
    r"|authorization|api[_-]?key|apiKey|\btoken\b|basic\s+auth|remote_addr|x-forwarded-for|allowed_ips|ALLOWED_IPS|ip_whitelist|new\s+Webhook\s*\(",
    re.I,
)
_PY_ROUTE = re.compile(r"^\s*@(?:\w+\.)*(?:route|post|put|patch|api_route|add_api_route)\s*\(\s*['\"](?P<path>[^'\"]*)['\"]", re.M)
_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(?P<name>\w+)\s*\(", re.M)
_JS_ROUTE = re.compile(r"\.(?:post|put|patch|all)\s*\(\s*['\"`](?P<path>[^'\"`\n]*)['\"`]")
_JS_NEXT_HANDLER = re.compile(r"export\s+(?:async\s+)?function\s+(?P<name>POST|PUT|PATCH)\s*\(")
_JS_NAMED = re.compile(r"(?:async\s+)?function\s+(?P<name>\w*(?:[Ww]eb[_-]?[Hh]ook|[Nn]otify|Ipn|IPN)\w*)\s*\(")


def _webhook_entries(text: str, rel: str, lang: str) -> list[tuple[int, str, str]]:
    """(위치, 이름, 본문) — 이름·경로·파일 어딘가가 웹훅을 말하는 진입점."""
    file_hint = bool(_WEBHOOK_WORD.search(rel)) and not _NOT_WEBHOOK_PATH.search(rel)
    out: list[tuple[int, str, str]] = []
    if lang == "py":
        lines = text.split("\n")
        for m in _PY_ROUTE.finditer(text):
            path = m.group("path")
            d = _PY_DEF.search(text, m.end())
            if d is None:
                continue
            name = d.group("name")
            hint = _WEBHOOK_WORD.search(path) or _WEBHOOK_WORD.search(name) or file_hint
            if not hint or _NOT_WEBHOOK_PATH.search(path) or _NOT_WEBHOOK_PATH.search(name):
                continue
            li = _line_of(text, d.start()) - 1
            a, b = _py_block(lines, li)
            out.append((d.start(), f"{name}({path})", "\n".join(lines[a:b])))
        return out
    for m in _JS_ROUTE.finditer(text):
        path = m.group("path")
        if not (_WEBHOOK_WORD.search(path) or file_hint) or _NOT_WEBHOOK_PATH.search(path):
            continue
        out.append((m.start(), path, _js_body(text, m.end())))
    if file_hint:
        for m in _JS_NEXT_HANDLER.finditer(text):
            out.append((m.start(), m.group("name"), _js_fn_body(text, m.start())))
    for m in _JS_NAMED.finditer(text):
        if _NOT_WEBHOOK_PATH.search(m.group("name")):
            continue
        out.append((m.start(), m.group("name"), _js_fn_body(text, m.start())))
    return out


def judge_webhook_signature(text: str, rel: str, lang: str) -> list[Finding]:
    if _WEBHOOK_VERIFIED.search(text):
        return []
    out: list[Finding] = []
    seen: set[int] = set()
    for pos, name, body in _webhook_entries(text, rel, lang):
        line = _line_of(text, pos)
        if line in seen:
            continue
        if not _BODY_READ.search(body):
            continue
        eff = _WEBHOOK_EFFECT.search(body)
        if eff is None:
            continue
        seen.add(line)
        out.append(_emit(RULE_WEBHOOK, rel=rel, line=line,
                         evidence=f"웹훅 진입점 `{name}` 이 요청 본문을 읽어 `{eff.group(0).strip()}` 까지 가는데 "
                                  f"이 파일에 서명·비밀 검증 흔적(HMAC·compare_digest·timingSafeEqual·constructEvent·토큰 비교)이 없음",
                         confidence="likely"))
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
# 3. 프로토타입 오염 (JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_PROTO_FN = re.compile(
    r"(?:^|\n)\s*(?:export\s+)?(?:async\s+)?function\s+(?P<n1>\w+)\s*(?:<[^>\n]*>)?\s*\((?P<p1>[^)\n]*)\)"
    r"|(?:const|let|var)\s+(?P<n2>\w+)\s*=\s*(?:async\s*)?\((?P<p2>[^)\n]*)\)\s*(?::\s*[^=\n]+)?=>\s*\{",
)
_KEY_ITER = re.compile(r"for\s*\(\s*(?:const|let|var)?\s*(?P<key>\w+)\s+in\s+(?P<src>\w+)"
                       r"|Object\.(?:keys|entries)\(\s*(?P<src2>\w+)\s*\)[^\n]*?(?:\(\s*\[?\s*(?P<key2>\w+)|for\s*\(\s*(?:const|let|var)\s+\[?\s*(?P<key3>\w+))")
_PROTO_GUARD = re.compile(
    r"__proto__|constructor|prototype|hasOwnProperty|Object\.hasOwn|Object\.create\(\s*null\s*\)|isPlainObject|ALLOWED|allowlist|whitelist"
    r"|safeKey|isSafe|forbidden|blocked|denylist|blacklist|new\s+Map\(|Reflect\.|structuredClone|Object\.freeze",
)
_DESCEND_CREATE = re.compile(r"(?P<obj>\w+)\[(?P<key>\w+)\]\s*=\s*(?P=obj)\[(?P=key)\]\s*(?:\|\||\?\?)\s*\{\s*\}")


def judge_prototype_pollution(text: str, rel: str) -> list[Finding]:
    if "[" not in text:
        return []
    out: list[Finding] = []
    for m in _PROTO_FN.finditer(text):
        name = m.group("n1") or m.group("n2")
        params = m.group("p1") if m.group("n1") else m.group("p2")
        pnames = [re.sub(r"[:=].*$", "", p).strip().lstrip(".").strip() for p in params.split(",") if p.strip()]
        pnames = [p for p in pnames if re.fullmatch(r"\w+", p)]
        if len(pnames) < 2:
            continue
        body = _js_fn_body(text, m.start())
        if _PROTO_GUARD.search(body):
            continue
        it = _KEY_ITER.search(body)
        key = None
        if it:
            key = it.group("key") or it.group("key2") or it.group("key3")
            src = it.group("src") or it.group("src2")
            if src not in pnames:
                key = None
        recursive = re.search(rf"(?<![\w.]){re.escape(name)}\s*\(", body[1:]) is not None
        assign = re.search(rf"(?P<obj>\w+)\[{key}\]\s*=[^=]", body) if key else None
        descend = _DESCEND_CREATE.search(body)
        if not ((key and assign and recursive) or descend):
            continue
        # 함수가 외부 입력으로 불리면 likely, 아니면 pattern-only(병합 도구 자체만 보임)
        called_external = re.search(
            rf"\b{re.escape(name)}\s*\([^)\n]*(?:req|request|ctx)\.(?:body|query|params)|"
            rf"\b{re.escape(name)}\s*\([^)\n]*(?:JSON\.parse|await\s+\w+\.json\(\))", text) is not None
        hit = assign or descend
        line = _line_of(text, text.index(body, m.start()) + hit.start())
        shape = "재귀 병합" if (key and assign and recursive) else "경로 따라 내려가며 생성(`obj[k] = obj[k] || {}`)"
        out.append(_emit(RULE_PROTO, rel=rel, line=line,
                         evidence=f"`{name}` 가 외부 키로 `{hit.group('obj')}[{hit.group('key') if 'key' in hit.groupdict() else key}] = …` 하는 {shape}인데 "
                                  f"`__proto__`·`constructor`·`prototype` 거부가 없음",
                         confidence="likely" if called_external else "pattern-only"))
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
# 4. 요청 값 리터럴 비교로 인증 부여 (Python · JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_BENIGN_NAMES = re.compile(
    r"^(?:accept|accept-\w+|content-type|content-length|user-agent|host|origin|referer|x-forwarded-\w+|x-requested-with|if-none-match"
    r"|cache-control|x-middleware-prefetch|next-router-prefetch|purpose|sec-fetch-\w+|x-real-ip|connection|upgrade|format|page|sort|lang|locale"
    r"|theme|view|tab|mode|callback|method|_method|range|if-modified-since|x-csrf-token|csrf|x-xsrf-token)$", re.I,
)
# 자격증명 입력란(아이디·비밀번호·OTP)의 리터럴 비교는 기본 계정(GOV-AUTH-DEFAULT-CREDENTIALS-001)의 영역이다 — 여기서는 보지 않는다.
_CREDENTIAL_NAMES = re.compile(r"^(?:user(?:name|_?id|_?name)?|login|email|pass(?:word|wd|phrase)?|pwd|secret|otp|code|pin|totp|mfa|captcha|token|api[_-]?key|x-api-key|authorization)$", re.I)
_PY_COND = re.compile(r"^\s*(?:if|elif)\b(?P<cond>[^\n]*):\s*(?:#.*)?$", re.M)
_PY_REQ_LIT = re.compile(
    r"request\.(?P<kind>args|headers|cookies|form|values|GET|POST|query_params|params|COOKIES|META)(?:\.get\(|\[)\s*['\"](?P<name>[^'\"]+)['\"]"
    r"[^\n]*?(?:==|!=|\bin\b)\s*(?:['\"]|\(|\[|True|False|\d)",
)
_JS_COND = re.compile(r"^\s*(?:\}\s*)?(?:if|else\s+if)\s*\(", re.M)


def _paren_span(text: str, open_idx: int) -> int:
    """`open_idx` 의 `(` 와 짝이 맞는 `)` 의 위치(문자열은 대충 건너뜀). 못 찾으면 줄 끝."""
    depth, j, n = 0, open_idx, min(len(text), open_idx + 2000)
    quote: str | None = None
    while j < n:
        ch = text[j]
        if quote:
            if ch == "\\":
                j += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j
        elif ch == "\n" and depth <= 1:
            break
        j += 1
    k = text.find("\n", open_idx)
    return k if k >= 0 else len(text)
_JS_REQ_LIT = re.compile(
    r"(?:req|request|ctx\.request|c\.req|event|ctx)\.(?:(?P<kind>headers|query|body|params|cookies)(?:\.get\(\s*|\[\s*|\.)|nextUrl\.(?P<kind2>searchParams)\.get\(\s*)"
    r"['\"]?(?P<name>[\w-]+)['\"]?\s*\)?(?:\?\.value)?[^\n]*?(?:===|!==|==|!=)\s*(?:['\"]|\d|true|false)",
)
_SECRET_COMPARE = re.compile(r"os\.environ|getenv|process\.env|settings\.|config\.|compare_digest|secrets\.|SECRET|TOKEN|_KEY\b|hmac|timingSafeEqual|env\.", re.I)
_PY_GRANT = re.compile(
    r"session\[[^\]]*\]\s*=|login_user\(|\bg\.user\s*=|request\.user\s*=|is_admin\s*=\s*True|current_user\s*=|return\s+redirect\([^)]*admin"
    r"|authenticated\s*=\s*True|authorized\s*=\s*True|skip_auth|return\s+(?:f|func|fn|view|view_func|handler)\(|is_authenticated\s*=\s*True",
)
_PY_RETURN_TRUE = re.compile(r"return\s+True\b")
_JS_GRANT = re.compile(
    r"NextResponse\.next\(|(?<![\w.])next\(\)|req\.user\s*=|request\.user\s*=|\.session\.\w+\s*=|session\.\w+\s*=|isAdmin\s*=\s*true|is_admin\s*=\s*true"
    r"|authorized\s*=\s*true|authenticated\s*=\s*true|ctx\.user\s*=|locals\.user\s*=|setUser\(|loginAs|impersonat|return\s+(?:await\s+)?handler\(",
)
_JS_RETURN_TRUE = re.compile(r"return\s+true\b")
_AUTH_FN_NAME = re.compile(r"middleware|auth|guard|login|admin|perm|allow|verif|check|protect|require|canActivate|gate|session|access", re.I)
_AUTH_CONTEXT = re.compile(r"40[13]|unauthori[sz]ed|forbidden|login|signin|session|token|cookie|auth|jwt|role|admin|permission", re.I)


def judge_bypass_param(text: str, rel: str, lang: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.split("\n")
    if lang == "py":
        for m in _PY_COND.finditer(text):
            cond = m.group("cond")
            r = _PY_REQ_LIT.search(cond)
            if r is None or _SECRET_COMPARE.search(cond) or _BENIGN_NAMES.match(r.group("name")) or _CREDENTIAL_NAMES.match(r.group("name")):
                continue
            li = _line_of(text, m.start()) - 1
            a, b = _py_block(lines, li)
            branch = "\n".join(lines[a:b])
            fn_name, fn_body = _py_enclosing_def(lines, li)
            grant = _PY_GRANT.search(branch)
            if grant is None and _PY_RETURN_TRUE.search(branch) and _AUTH_FN_NAME.search(fn_name or ""):
                grant = _PY_RETURN_TRUE.search(branch)
            if grant is None or not _AUTH_CONTEXT.search(fn_body):
                continue
            out.append(_emit(RULE_BYPASS, rel=rel, line=li + 1,
                             evidence=f"요청 {r.group('kind')} `{r.group('name')}` 값이 고정 글자와 같다는 조건만으로 `{grant.group(0).strip()}` — "
                                      f"세션·토큰 검증과 무관한 인증 부여",
                             confidence="likely"))
            if len(out) >= _MAX_PER_RULE:
                break
        return [f for f in out if f is not None]
    for m in _JS_COND.finditer(text):
        close = _paren_span(text, m.end() - 1)
        cond = text[m.end(): close]
        r = _JS_REQ_LIT.search(cond)
        if r is None or _SECRET_COMPARE.search(cond) or _BENIGN_NAMES.match(r.group("name")) or _CREDENTIAL_NAMES.match(r.group("name")):
            continue
        # 분기 본문: 같은 줄의 나머지 또는 다음 `{ … }` 블록
        nl = text.find("\n", close)
        rest = text[close + 1: nl if nl >= 0 else len(text)]
        branch = _js_body(text, close + 1) if rest.strip().startswith("{") else rest
        fn_name, fn_body = _js_enclosing_fn(text, m.start())
        grant = _JS_GRANT.search(branch)
        if grant is None and _JS_RETURN_TRUE.search(branch) and _AUTH_FN_NAME.search(fn_name or ""):
            grant = _JS_RETURN_TRUE.search(branch)
        if grant is None or not _AUTH_CONTEXT.search(fn_body):
            continue
        kind = r.group("kind") or r.group("kind2")
        out.append(_emit(RULE_BYPASS, rel=rel, line=_line_of(text, m.start()),
                         evidence=f"요청 {kind} `{r.group('name')}` 값이 고정 글자와 같다는 조건만으로 `{grant.group(0).strip()}` — "
                                  f"클라이언트가 정하는 값으로 인증 통과",
                         confidence="likely"))
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
# 5. LLM 응답 → 실행·SQL·HTML·파일 (Python · JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_LLM_CALL = re.compile(
    r"(?:const|let|var)?\s*(?P<var>\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?[\w.]*"
    r"(?:chat\.completions\.create|completions\.create|messages\.create|generate_content|generateContent|generateText|responses\.create"
    r"|\.invoke|ollama\.(?:chat|generate)|ChatCompletion\.create|\.predict|\.ask|sendMessage|\.chat|\.generate|\.complete)\s*\(",
)
_LLM_ACCESSOR = (r"(?:\.choices\[0\]\.message\.content|\.choices\[0\]\.text|\.content\[0\]\.text|\.output_text|\.text\(\)|\.text"
                 r"|\.message\.content|\[['\"]message['\"]\]\[['\"]content['\"]\]|\.response\.text\(\)|\.generations\[0\]\[0\]\.text|\.content|\.output)")
_STRONG_ACCESSOR = re.compile(r"\.choices\[0\]\.message\.content|\.choices\[0\]\.text|\.content\[0\]\.text|\.output_text|\.generations\[0\]\[0\]\.text")
_LLM_TEXT_ASSIGN = re.compile(
    r"^\s*(?:const|let|var)?\s*(?P<var>\w+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?P<base>\w+)(?P<acc>" + _LLM_ACCESSOR + r")"
    r"(?:\s*(?:\?\?|\|\|)\s*['\"][^'\"\n]*['\"])?(?:\.(?:strip|trim|toString)\(\))?(?:\s+as\s+string)?\s*;?\s*(?:#.*|//.*)?$", re.M,
)
_LLM_DESTRUCTURE = re.compile(r"(?:const|let|var)\s*\{\s*(?P<var>text)\s*\}\s*=\s*(?:await\s+)?(?:\w+\.)?generateText\s*\(")
_ALIAS = r"^\s*(?:const|let|var)?\s*(?P<new>\w+)\s*(?::[^=\n]+)?=\s*(?P<old>{v})(?:\.(?:strip|trim|toString)\(\))?\s*;?\s*$"
_LLM_SINK = re.compile(
    r"(?P<sink>(?<![\w.])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|eval|Function|os\.system|os\.popen"
    r"|subprocess\.(?:run|call|Popen|check_output|check_call|getoutput)|render_template_string|Template)\s*\("
    r"|\.(?:execute|executescript|executemany|query|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\("
    r"|(?:innerHTML|outerHTML)\s*=(?!=)|__html\s*:"
    r"|(?<![\w.])(?:open|Path|readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|send_file|sendFile)\s*\()",
)
_VALIDATE = re.compile(
    r"json\.loads|JSON\.parse|allow|ALLOW|whitelist|white_list|validate|sanitize|escape|shlex|re\.(?:fullmatch|match)|\.test\(|includes\("
    r"|sqlparse|sqlglot|parse_sql|is_safe|isSafe|ast\.parse|\.match\(|\bin\s+\(|\bin\s+\[|confirm|approve|dry_?run|dryRun|literal_eval",
)


def _direct_arg(args: str, var: str) -> bool:
    v = re.escape(var)
    return re.match(rf"\s*{v}\b", args) is not None \
        or re.match(rf"\s*f?['\"`][^'\"`\n]*(?:\{{|\$\{{){v}\b", args) is not None \
        or re.match(rf"\s*['\"`][^'\"`\n]*['\"`]\s*(?:\+|%)\s*{v}\b", args) is not None \
        or re.match(rf"\s*['\"][^'\"\n]*['\"]\.format\(\s*{v}\b", args) is not None \
        or re.match(rf"\s*\(?\s*{v}\b", args) is not None


def judge_llm_output(text: str, rel: str) -> list[Finding]:
    if not re.search(r"choices|completion|generate|messages\.create|invoke|output_text|\.text", text):
        return []
    lines = text.split("\n")
    resp_vars: set[str] = {m.group("var") for m in _LLM_CALL.finditer(text)}
    resp_vars |= {m.group("var") for m in re.finditer(r"(?:const|let|var)\s*\{\s*(?P<var>\w+)\s*\}\s*=\s*(?:await\s+)?\w+\.(?:chat|messages|completions)", text)}
    sources: dict[str, int] = {}          # 변수 → 출처 줄(0-base)
    for i, ln in enumerate(lines):
        m = _LLM_TEXT_ASSIGN.match(ln)
        if m and (m.group("base") in resp_vars or _STRONG_ACCESSOR.search(m.group("acc"))):
            sources.setdefault(m.group("var"), i)
            continue
        d = _LLM_DESTRUCTURE.search(ln)
        if d:
            sources.setdefault(d.group("var"), i)
    if not sources:
        # 싱크 인자에 접근자가 직접 들어간 한 줄 꼴: exec(resp.choices[0].message.content)
        out: list[Finding] = []
        for i, ln in enumerate(lines):
            s = _LLM_SINK.search(ln)
            if s and _STRONG_ACCESSOR.search(ln[s.end():]) and re.match(r"\s*\w+" + _LLM_ACCESSOR, ln[s.end():]):
                base = re.match(r"\s*(\w+)", ln[s.end():]).group(1)
                if base in resp_vars or _STRONG_ACCESSOR.search(ln[s.end():]):
                    out.append(_emit(RULE_LLM_OUTPUT, rel=rel, line=i + 1,
                                     evidence=f"LLM 응답 본문이 검증 없이 `{s.group('sink').strip()}` 에 직접 인자로 들어감", confidence="likely"))
        return [f for f in out if f is not None]
    out = []
    for var, src_i in list(sources.items()):
        tracked = {var}
        for j in range(src_i + 1, min(len(lines), src_i + 80)):
            ln = lines[j]
            # 별칭 한 단계
            for v in list(tracked):
                a = re.match(_ALIAS.format(v=re.escape(v)), ln)
                if a:
                    tracked.add(a.group("new"))
            # 검증·파싱을 거치면 그 뒤는 보지 않는다(모르면 침묵)
            if any(re.search(rf"\b{re.escape(v)}\b", ln) for v in tracked) and _VALIDATE.search(ln):
                break
            s = _LLM_SINK.search(ln)
            if s is None:
                continue
            args = ln[s.end():]
            hit = next((v for v in tracked if _direct_arg(args, v)), None)
            if hit is None:
                continue
            out.append(_emit(RULE_LLM_OUTPUT, rel=rel, line=j + 1,
                             evidence=f"LLM 응답 `{var}`({src_i + 1}행) 가 검증·파싱 없이 `{s.group('sink').strip()}` 에 그대로 들어감"
                                      + (f" (`{hit}` 로 전달)" if hit != var else ""),
                             confidence="likely"))
            break
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
# 6. AI 도구가 인자를 그대로 실행 (Python · JS/TS)
# ─────────────────────────────────────────────────────────────────────────────
_PY_TOOL_DECOR = re.compile(
    r"^\s*@(?:\w+\.)*(?:tool|function_tool|kernel_function|register_tool|action|agent_tool|llm_tool)\b[^\n]*\n(?:\s*@[^\n]*\n)*"
    r"\s*(?:async\s+)?def\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)", re.M,
)
_JS_TOOL_HEAD = re.compile(
    r"(?<![\w.])(?:tool|createTool|defineTool|DynamicTool|DynamicStructuredTool|StructuredTool|registerTool)\s*\(\s*\{"
    r"|\.(?:tool|registerTool|addTool|defineTool)\s*\(|new\s+(?:Dynamic(?:Structured)?Tool|StructuredTool|Tool)\s*\(\s*\{",
)
_JS_ARROW_PARAMS = re.compile(r"(?:async\s*)?\(\s*(?P<params>[^)]*)\)\s*(?::\s*[^=\n]+)?=>|function\s*\w*\s*\((?P<params2>[^)]*)\)")
_TOOL_SINK = re.compile(
    r"(?P<sink>(?<![\w.])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|eval|os\.system|os\.popen"
    r"|subprocess\.(?:run|call|Popen|check_output|check_call|getoutput)|shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir"
    r"|fs\.(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|writeFile|writeFileSync)|rm|rmSync|unlink|unlinkSync|writeFile|writeFileSync)\s*\("
    r"|\.(?:execute|executescript|\$executeRawUnsafe|\$queryRawUnsafe|raw|unsafe)\s*\()",
)
_TOOL_GUARD = re.compile(
    r"ALLOW|allow|whitelist|white_list|confirm|approv|askUser|ask_user|human|HITL|sandbox|shlex\.|quote\(|startsWith\(|startswith\("
    r"|relative\(|isSubPath|is_relative_to|realpath|safe_join|normalize\(|validate|denylist|blocklist|blacklist|forbidden|dangerous"
    r"|dry_?run|dryRun|readOnly|read_only|permission|policy|Policy|guard|Guard",
)


def _param_names(params: str) -> list[str]:
    names: list[str] = []
    for p in re.split(r",(?![^{}\[\]]*[}\]])", params):
        p = p.strip()
        if not p:
            continue
        if p.startswith("{"):
            inner = p[1:p.find("}")] if "}" in p else p[1:]
            for q in inner.split(","):
                q = re.sub(r"[:=].*$", "", q).strip()
                if re.fullmatch(r"\w+", q):
                    names.append(q)
            continue
        q = re.sub(r"[:=].*$", "", p).strip().lstrip("*")
        if re.fullmatch(r"\w+", q) and q not in ("self", "cls", "ctx", "context", "run_context", "options", "config"):
            names.append(q)
    return names


def _tool_sink_hit(body: str, pnames: list[str]) -> tuple[re.Match[str], str] | None:
    if not pnames or _TOOL_GUARD.search(body):
        return None
    for s in _TOOL_SINK.finditer(body):
        args = body[s.end(): body.find("\n", s.end()) if body.find("\n", s.end()) >= 0 else len(body)]
        for p in pnames:
            if _direct_arg(args, p) or re.match(rf"\s*(?:args|input|params|arguments)\.{re.escape(p)}\b", args):
                return s, p
            if p in ("args", "input", "params", "arguments") and re.match(rf"\s*{p}\.\w+\b", args):
                return s, p
        # 템플릿·f-string 안의 인자
        for p in pnames:
            if re.match(rf"\s*f?['\"`][^'\"`\n]*(?:\{{|\$\{{)\s*(?:args\.|input\.|params\.)?{re.escape(p)}\b", args):
                return s, p
    return None


def judge_agent_tool(text: str, rel: str, lang: str) -> list[Finding]:
    out: list[Finding] = []
    if lang == "py":
        lines = text.split("\n")
        for m in _PY_TOOL_DECOR.finditer(text):
            name = m.group("name")
            pnames = _param_names(m.group("params"))
            def_line = _line_of(text, m.end()) - 1
            a, b = _py_block(lines, def_line)
            body = "\n".join(lines[a:b])
            hit = _tool_sink_hit(body, pnames)
            if hit is None:
                continue
            s, p = hit
            out.append(_emit(RULE_AGENT, rel=rel, line=a + 1 + body.count("\n", 0, s.start()),
                             evidence=f"AI 도구 `{name}` 이 인자 `{p}` 를 그대로 `{s.group('sink').strip()}` 에 넘김 — 허용 목록·경로 제한·사용자 확인 없음",
                             confidence="likely"))
            if len(out) >= _MAX_PER_RULE:
                break
        return [f for f in out if f is not None]
    for m in _JS_TOOL_HEAD.finditer(text):
        block = _js_body(text, m.start()) if "{" in m.group(0) else text[m.start(): m.start() + 3000]
        if "{" not in m.group(0):
            # `server.tool("name", schema, async ({ cmd }) => { … })` — 호출 인자 전체를 본다
            depth, k, n = 0, text.find("(", m.start()), min(len(text), m.start() + 6000)
            start = k
            while k < n:
                ch = text[k]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            block = text[start: k + 1]
        pnames: list[str] = []
        for a in _JS_ARROW_PARAMS.finditer(block):
            pnames += _param_names(a.group("params") or a.group("params2") or "")
        hit = _tool_sink_hit(block, pnames)
        if hit is None:
            continue
        s, p = hit
        tool_name = re.search(r"(?:name|id)\s*:\s*['\"](\w+)['\"]|\.tool\s*\(\s*['\"](\w+)['\"]|(?:const|let|var)\s+(\w+)\s*=", text[max(0, m.start() - 80): m.start() + len(block)])
        nm = next((g for g in (tool_name.groups() if tool_name else ()) if g), "tool")
        out.append(_emit(RULE_AGENT, rel=rel, line=_line_of(text, text.index(block, m.start()) + s.start()),
                         evidence=f"AI 도구 `{nm}` 의 실행 함수가 인자 `{p}` 를 그대로 `{s.group('sink').strip()}` 에 넘김 — 허용 목록·경로 제한·사용자 확인 없음",
                         confidence="likely"))
        if len(out) >= _MAX_PER_RULE:
            break
    return [f for f in out if f is not None]


# ─────────────────────────────────────────────────────────────────────────────
def _emit(rule_id: str, *, rel: str, line: int, evidence: str, confidence: str) -> Finding | None:
    rule = lookup_rule(rule_id)
    if rule is None:
        return None
    return build_finding(rule, filename=rel, line_no=max(1, line), evidence=redact_evidence(evidence)[:240],
                         engine=ENGINE, confidence=confidence)


_CATEGORY_OF = {
    RULE_JWT_DECODE: "authentication", RULE_WEBHOOK: "web-appsec", RULE_PROTO: "web-appsec",
    RULE_BYPASS: "access-control", RULE_LLM_OUTPUT: "llm-appsec", RULE_AGENT: "agent-safety",
}


def scan_trust_boundary(code: str, *, filename: str = "<memory>", language: str | None = None,
                        categories: set[str] | None = None) -> list[Finding]:
    lang = _lang(filename, language)
    if lang is None or len(code) > _MAX_SRC:
        return []
    text = _mask_pattern_definition_lines(code)

    def on(rule_id: str) -> bool:
        return not categories or _CATEGORY_OF[rule_id] in categories

    out: list[Finding] = []
    if lang == "js":
        if on(RULE_JWT_DECODE):
            out += judge_jwt_decode(text, filename)
        if on(RULE_PROTO):
            out += judge_prototype_pollution(text, filename)
    if on(RULE_WEBHOOK):
        out += judge_webhook_signature(text, filename, lang)
    if on(RULE_BYPASS):
        out += judge_bypass_param(text, filename, lang)
    if on(RULE_LLM_OUTPUT):
        out += judge_llm_output(text, filename)
    if on(RULE_AGENT):
        out += judge_agent_tool(text, filename, lang)
    return out


class TrustBoundaryScanner(ScannerAdapter):
    """`_ADAPTERS` 에 등록 — 출처의 신뢰 등급과 쓰임이 어긋나는 여섯 꼴(설계 20 WP2)."""

    name = ENGINE

    def scan(
        self,
        code: str,
        *,
        filename: str = "<memory>",
        language: str | None = None,
        scenario: str | None = None,
        profile: str = "public-default-strict",
        categories: set[str] | None = None,
    ) -> list[Finding]:
        return scan_trust_boundary(code, filename=filename, language=language, categories=categories)

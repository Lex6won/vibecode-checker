"""인가 자세(authz-posture, 42차 · P0-03 → 설계 20 WP1) — **있어야 할 보호가 없다**를 프로젝트 단위로 관찰한다.

실측(2026-10-15 챗봇 비교): 관리자 API 블루프린트의 조회·발급·삭제 라우트에 인증·역할 검사가 없었고,
화면은 공개 번들에 들어가는 PIN 과 sessionStorage 로만 관문을 세웠다. 체커도 비교 도구도 주요 항목으로
올리지 못했다 — 줄 단위 룰은 "있는 것"만 잡고, 이것은 "없는 것"이기 때문이다.

이 엔진은 **진입점 ↔ 가드 짝 맞추기**다. 진입점(라우트·핸들러·서버 액션·컨트롤러 메서드·프로시저)마다
(경로·메서드·민감도·가드·본문 거부 분기·전역 가드)를 보고 세 가지를 판정한다.
1. GOV-AUTHZ-ADMIN-POSTURE-001 — 관리자·민감 경로(`/admin`·`/manage`·`/internal`·설정·사용자 삭제/역할 변경)에
   **거부 분기가 있는 검사**(데코레이터·미들웨어·가드·본문의 401/403·전역 훅)가 없음.
2. GOV-AUTHZ-STATE-CHANGE-001(설계 20 WP1) — 상태를 바꾸는 진입점(POST·PUT·PATCH·DELETE·mutation·서버 액션)이 DB 를
   쓰는데 인증 근거가 없고, 공개 의도 표식(login·signup·webhook·health·public…)도 일회용 토큰 검증도 없음.
3. GOV-AUTHZ-OBJECT-001(설계 20 WP1, IDOR) — 요청의 식별자로 개인 자원(사용자·주문·문서·파일…)을 바로 조회하는 핸들러에
   요청자(세션·토큰 사용자)와의 소유 비교가 없고 인증 가드도 없음. **pattern-only** 로만 — 소유권 모델은 코드만으로 단정할 수
   없어 '사람 점검' 축이다.
그리고 공개 번들 비밀·클라이언트 전용 관문(GOV-AUTHZ-CLIENT-GATE-001).

인식하는 진입점: Flask·FastAPI·Django 데코레이터 라우트 / Express 계열 `app.verb(path, …)` / Next.js App Router
`route.ts` 의 `export GET|POST…` / `"use server"` 서버 액션 / NestJS `@Controller`+`@Get|@Post…` / tRPC `publicProcedure`.
구조 인식은 정규식·괄호 짝으로 한다(tree-sitter 는 쓰지 않는다 — 선언형 모양이라 충분하고, 없는 PC 에서도 같은 판정).

판정은 **경고**(likely 이하)다 — 외부 SSO·리버스 프록시·WAF 가 보호하는 배치는 제출물로 알 수 없으므로
"보호 근거 없음(미확인)"이라고 적지 "침해"라고 적지 않는다. 전역 보호(거부 분기가 있는 before_request·
`app.use(인증)`·Next.js middleware·FastAPI dependencies·Nest `APP_GUARD`)가 프로젝트 어디든 있으면 그 프레임워크의
라우트 발견을 내지 않는다(Nest 의 `@Public()` 처럼 명시적으로 뺀 메서드는 예외).
"""
from __future__ import annotations

import re
from pathlib import Path

from ..schema import Finding
from .ecosystem_surface import _HARD_EXCLUDE, _JS, _PY, EcoEntry, EcoResult, PolicyFn, _read, _rel, _walk
from .regex_scanner import build_finding, lookup_rule, redact_evidence
from .project_collector import CollectContext, CollectResult

ENGINE = "authz-posture"
CATEGORY = "access-control"
RULE_ADMIN = "GOV-AUTHZ-ADMIN-POSTURE-001"
RULE_CLIENT_GATE = "GOV-AUTHZ-CLIENT-GATE-001"
RULE_STATE_CHANGE = "GOV-AUTHZ-STATE-CHANGE-001"
RULE_OBJECT = "GOV-AUTHZ-OBJECT-001"
RULE_IDS = (RULE_ADMIN, RULE_CLIENT_GATE, RULE_STATE_CHANGE, RULE_OBJECT)

_MAX_PER_FILE = 6
#: 라우트 등록은 데이터 번들·압축 번들에 없다 — 큰 파일은 읽지 않는다(실측: 2.8MB catalog.js).
_MAX_SRC = 512_000
_MUTATING = {"POST", "PUT", "PATCH", "DELETE", "ALL"}

# 관리자·민감 경로. 사용자 자원의 삭제·역할·활성 토글도 포함한다.
_ADMIN_PATH = re.compile(
    r"/(?:admin|administrator|manage(?:ment|r)?|internal|backoffice|console|superuser|staff)(?:/|$|['\"`])"
    r"|/(?:users?|members?|accounts?)/[^'\"`\s]*(?:delete|remove|ban|role|toggle|activate|reset)",
    re.IGNORECASE,
)
# 설정·역할·권한 경로는 **쓰기 메서드일 때만** 민감 경로로 본다 — `GET /api/config` 는 공개 설정 응답이 흔하다(실측).
_SENSITIVE_WRITE_PATH = re.compile(r"/(?:settings?|config(?:uration)?|roles?|permissions?)(?:/|$|['\"`])", re.IGNORECASE)
_ADMIN_NAME = re.compile(r"(?:^|_)admin|Admin[A-Z_]|_staff|superuser", re.IGNORECASE)
# 함수·키 이름이나 본문이 말하는 관리자 동작(서버 액션·tRPC 프로시저처럼 경로가 없는 진입점용).
_ADMIN_ACTION = re.compile(
    r"delete_?users?|remove_?users?|ban_?users?|update_?roles?|set_?roles?|change_?roles?|assign_?roles?|promote|demote"
    r"|grant_?(?:admin|role|permission)|revoke_?(?:admin|role|permission)|\bis_?admin\s*[:=]|data:\s*\{[^}]*\brole\b",
    re.IGNORECASE,
)

# 거부 분기가 있는 검사의 흔적(핸들러 본문·전역 훅 본문). "검사"는 거부가 있어야 성립한다 — 토큰을 배정만
# 하는 before_request 는 보호가 아니다(실측).
_DENY = re.compile(
    r"abort\(\s*40[13]|status(?:_code)?\s*[=(:]\s*40[13]|\b40[13]\b[^\n]{0,40}(?:Unauthorized|Forbidden|unauth|forbidden|denied)"
    r"|(?:Unauthorized|Forbidden|PermissionDenied|HTTPException|AuthenticationError|TRPCError)\s*\("
    r"|res\.(?:status|sendStatus)\(\s*40[13]|\.status\(40[13]\)|NextResponse\.(?:redirect|json\([^)]*40[13])"
    r"|redirect\([^)]*(?:login|signin|auth)|raise\s+\w*(?:Auth|Perm|Forbid)\w*"
    # 프로젝트 자체 보조 함수 `require(cond, msg, 'FORBIDDEN', 403)` 류(실측).
    r"|\brequire\w*\([^\n]*\b40[13]\b|['\"](?:FORBIDDEN|UNAUTHORIZED)['\"]"
    # 서버 액션·프로시저의 거부: throw/return 으로 forbidden·unauthorized 를 말함.
    r"|throw\s+new\s+\w*Error\([^)]*(?:forbidden|unauthori[sz]ed|not\s+allowed|denied)|return\s+\{[^}]*error[^}]*(?:forbidden|unauthori[sz]ed)",
    re.IGNORECASE,
)
_CHECK = re.compile(
    r"session(?:\[|\.get\(|\?\.|\.user)|current_user|request\.user|\bg\.user|is_admin|is_staff|is_superuser|\brole|permission"
    r"|verify_token|decode_token|get_jwt|jwt\.verify|req\.(?:user|session|auth)|getServerSession|currentUser\(\)|\bauth\(\)"
    r"|headers?\(\)\.get\(\s*['\"]authorization|Authorization|cookies\(\)|\.cookies\.get\(|getToken\(|ctx\.(?:session|user|auth)|\buser\?\.(?:id|role)",
    re.IGNORECASE,
)
# 데코레이터·미들웨어 이름 — 인증·인가를 뜻하는 것만. csrf_exempt 같은 '면제'는 보호가 아니다.
_GUARD_NAME = re.compile(
    r"login_required|permission_required|roles?_required|admin_required|staff_member_required|superuser_required"
    r"|user_passes_test|jwt_required|requires?_(?:auth|login|role|permission|admin)|auth_required|authenticated"
    r"|authorize|authenticate|protect(?:ed)?|ensure(?:Auth|Logged|Admin)|is_?admin|require(?:Auth|Admin|Login|User|Role)"
    r"|passport\.|verify(?:Token|Jwt|Session)|checkAuth|withAuth|Depends\(",
    re.IGNORECASE,
)
# 공개 의도 표식 — 경로·함수·키 이름에 있으면 "인증 없음"이 설계다. 상태 변경 판정만 침묵한다(관리자 경로는 아니다).
_PUBLIC_INTENT = re.compile(
    r"public|webhook|callback|health|ping|readiness|liveness|metrics|login|sign-?in|sign-?up|register|logout|oauth|sso"
    r"|token|refresh|forgot|contact|subscribe|newsletter|search|captcha|verify-?email|invite|guest|anonymous|demo|sample",
    re.IGNORECASE,
)
# 일회용 토큰·서명 검증이 본문에 있으면 상태 변경의 인증 대체 수단으로 본다(비밀번호 재설정 링크 등).
_TOKEN_CHECK = re.compile(r"\btoken\b|\botp\b|signature|hmac|verification_code|verify_code", re.IGNORECASE)
# 상태를 실제로 바꾸는 호출 — ORM·SQL 쓰기. 메일 발송·로그만 하는 POST 는 상태 변경으로 세지 않는다(오탐 통제).
_DB_WRITE = re.compile(
    r"\.(?:delete|destroy|remove|update|update_?many|delete_?many|upsert|create|insert|save|set_password|add|commit|bulk_?create"
    r"|insert_?one|insert_?many|update_?one|delete_?one|find_?one_?and_?(?:update|delete)|replace_?one)\s*\("
    r"|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|session\.(?:add|delete|merge)\(",
    re.IGNORECASE,
)
# IDOR — 요청 식별자로 자원 하나를 바로 가져오는 호출. 캡처: (모델/테이블 이름, 식별자 식)
_ID_FETCH_PY = re.compile(
    r"(?P<model>\w+)\.(?:query\.get|objects\.get|query\.get_or_404|get_by_id|find_by_id)\(\s*(?P<arg>[^)]{1,80})\)"
    r"|get_object_or_404\(\s*(?P<model2>\w+)\s*,\s*(?P<arg2>[^)]{1,80})\)"
    r"|(?P<model3>\w+)\.query\.filter_by\(\s*(?P<arg3>(?:id|pk)\s*=\s*\w+)\s*\)\.(?:first|one)",
)
_ID_FETCH_JS = re.compile(
    r"(?P<model>\w+)\.(?:findByPk|findById|findOne|findUnique|findFirst|findOneBy|findOneOrFail)\(\s*(?P<arg>[^;\n]{1,120})",
)
# 요청자 식별·소유 비교의 흔적(핸들러 본문). 이게 있으면 IDOR 를 말하지 않는다 — 비교가 맞는지는 사람이 본다.
_REQUESTER = re.compile(
    r"current_user|request\.user|session\[|session\.get\(|\bg\.user|req\.user|req\.session|req\.auth|owner|user_?id\s*==|userId\s*===?"
    r"|\.sub\b|ctx\.(?:session|user)|getServerSession|\bauth\(\)|tenant|org_?id|created_?by|belongs|can_?(?:view|read|access)",
    re.IGNORECASE,
)
# 개인·업무 자원 이름 — 공개 콘텍츠(글·상품·공지)는 식별자 조회가 설계다. 이 이름이 경로나 모델에 있을 때만 IDOR 를 말한다.
_PRIVATE_RESOURCE = re.compile(
    r"user|account|member|order|invoice|payment|bill|document|\bdocs?\b|file|attachment|record|message|chat|profile|patient"
    r"|applic|complaint|minwon|petition|report|contract|employee|customer|transaction|history|address|phone|resume|grade|score"
    r"|submission|ticket|booking|reservation|certificate|license|wallet|card|secret|credential|session",
    re.IGNORECASE,
)

# 파이썬 라우트 데코레이터 / 전역 훅
_PY_ROUTE = re.compile(
    r"^\s*@(?P<obj>[\w.]+)\.(?P<verb>route|get|post|put|patch|delete|api_route)\(\s*['\"](?P<path>[^'\"]+)['\"](?P<rest>[^\n]*)",
)
_PY_METHODS = re.compile(r"methods\s*=\s*[\[(]([^\])]*)[\])]")
_PY_PATH_PARAM = re.compile(r"<(?:\w+:)?(?P<name>\w+)>|\{(?P<name2>\w+)\}")
# FastAPI 의존성 주입 — 시그니처의 Depends( 또는 Annotated 별칭 타입(AdminUser·CurrentUser 등, 실측).
_PY_SIG_GUARD = re.compile(r"Depends\(|:\s*(?:Annotated\[[^\]]*Depends|\w*(?:Admin|Current|Auth|Principal|Staff)\w*)\b")
_PY_GLOBAL_HOOK = re.compile(r"^\s*@[\w.]+\.(?:before_request|before_app_request)\b|dependencies\s*=\s*\[\s*Depends\(|MIDDLEWARE\s*=", re.M)
_PY_MIDDLEWARE_AUTH = re.compile(r"MIDDLEWARE\s*=\s*\[[^\]]*(?:Authentication|LoginRequired|auth)", re.I | re.S)

# JS 라우트 등록 / 전역 미들웨어 / Next.js. 라우트 "등록"은 서버 프레임워크를 쓰는 파일에서만 — 프런트의
# `api.delete('/admin/…')` 는 HTTP 호출이지 라우트가 아니다(실측 frontend).
_JS_SERVER_MARK = re.compile(
    r"require\(\s*['\"](?:express|koa|@koa/router|koa-router|fastify|hono|@hapi/hapi|restify|polka)['\"]\s*\)"
    r"|from\s+['\"](?:express|koa|@koa/router|koa-router|fastify|hono|@hapi/hapi|restify|polka)['\"]"
    r"|\bexpress\(\)|\bRouter\(\)|new\s+(?:Koa|Hono|Router)\(|\bfastify\(",
)
_JS_ROUTE = re.compile(
    r"^\s*(?P<obj>\w+)\.(?P<verb>get|post|put|patch|delete|all)\(\s*['\"`](?P<path>[^'\"`]+)['\"`]\s*,(?P<rest>[^\n]*)", re.M,
)
_JS_GLOBAL_USE = re.compile(r"\b(?:app|router|server)\.use\(\s*(?:['\"`][^'\"`]*['\"`]\s*,\s*)?(?P<mw>[^\n;]{1,120})")
_NEXT_EXPORT = re.compile(r"^export\s+(?:async\s+)?function\s+(?P<verb>GET|POST|PUT|PATCH|DELETE)\b"
                          r"|^export\s+(?:const|let)\s+(?P<verb2>GET|POST|PUT|PATCH|DELETE)\s*=", re.M)
_NEXT_MIDDLEWARE = re.compile(r"middleware\.(?:ts|js|mjs)$")
_NEXT_SERVER_IMPORT = re.compile(r"from\s+['\"]next/(?:server|headers)['\"]")
# 파일 머리 주석의 원래 경로(`// app/api/admin/users/[id]/route.ts`) — 합성 표본·복사된 파일에서 경로 뜻을 살린다.
_HEADER_PATH = re.compile(r"^\s*(?://|#)\s*(?P<path>(?:src/)?app/[\w\[\]./@()-]+route\.[tj]sx?)\s*$", re.M)
_USE_SERVER = re.compile(r"^\s*['\"]use server['\"]\s*;?\s*$", re.M)
_TS_EXPORT_FN = re.compile(r"^export\s+(?:default\s+)?(?:async\s+)?function\s+(?P<name>\w+)\s*\("
                           r"|^export\s+(?:const|let)\s+(?P<name2>\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>", re.M)
_NEST_CONTROLLER = re.compile(r"@Controller\(\s*(?:['\"`](?P<path>[^'\"`]*)['\"`])?")
_NEST_METHOD = re.compile(r"^\s*@(?P<verb>Get|Post|Put|Patch|Delete|All)\(\s*(?:['\"`](?P<path>[^'\"`]*)['\"`])?\s*\)", re.M)
_NEST_GLOBAL_GUARD = re.compile(r"provide\s*:\s*APP_GUARD|app\.useGlobalGuards\(")
_NEST_PUBLIC = re.compile(r"@(?:Public|SkipAuth|AllowAnonymous|NoAuth)\(")
_TRPC_PUBLIC = re.compile(r"(?P<key>\w+)\s*:\s*publicProcedure\b")
_TRPC_ROUTER = re.compile(r"(?:const|let|export\s+const)\s+(?P<name>\w+)\s*=\s*(?:\w+\.)?(?:router|createTRPCRouter|createRouter)\(")

# 공개 번들 비밀 · 클라이언트 전용 관문
_PUBLIC_ENV_SECRET = re.compile(
    r"(?:process\.env|import\.meta\.env)\.(?P<name>(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_\w*"
    r"(?:PIN|PASS(?:WORD|WD|CODE)?|SECRET|TOKEN|API_?KEY|ADMIN_?(?:KEY|CODE|PW)|SERVICE_?ROLE|PRIVATE_?KEY)\w*)",
)
_STORAGE_GATE = re.compile(
    r"(?:sessionStorage|localStorage)\.getItem\(\s*(?P<key>[\w.]+|['\"][^'\"]*(?:admin|auth|login|role|token)[^'\"]*['\"])\s*\)"
    r"\s*(?:===?|!==?)\s*['\"](?:true|1|ok|yes)['\"]",
    re.IGNORECASE,
)


def _methods_py(verb: str, rest: str) -> set[str]:
    if verb != "route" and verb != "api_route":
        return {verb.upper()}
    m = _PY_METHODS.search(rest)
    if not m:
        return {"GET"}
    return {x.strip().strip("'\"").upper() for x in m.group(1).split(",") if x.strip()}


def _body_lines(lines: list[str], start: int, indent: int, limit: int = 60) -> str:
    """start 다음 줄부터 같은(또는 얕은) 들여쓰기의 새 정의가 나올 때까지."""
    out: list[str] = []
    for ln in lines[start + 1: start + 1 + limit]:
        stripped = ln.lstrip()
        if stripped and (len(ln) - len(stripped)) <= indent and re.match(r"(?:@|def |async def |class |\}|export |app\.|router\.)", stripped):
            break
        out.append(ln)
    return "\n".join(out)


def _js_body(text: str, start: int, limit: int = 6000) -> str:
    """`start` 뒤 첫 `{` 부터 짝이 맞는 `}` 까지(문자열·주석은 대충 건너뜀). 짝을 못 찾으면 limit 만큼."""
    i = text.find("{", start)
    if i < 0:
        return text[start: start + limit]
    depth, j, n = 0, i, min(len(text), i + limit)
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
        elif ch == "/" and text.startswith("//", j):
            j = text.find("\n", j)
            if j < 0:
                break
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[i: j + 1]
        j += 1
    return text[i: n]


def _js_fn_body(text: str, pos: int) -> str:
    """함수 **본문** — `pos` 뒤의 매개변수 괄호 `( … )` 를 먼저 건너뛰고 그 다음 `{` 블록. 매개변수의 구조분해
    `({ params }: { params: { id: string } })` 를 본문으로 잘못 잡지 않기 위해(대조군 T01 오탐, 2026-12-12)."""
    i = text.find("(", pos)
    j = text.find("{", pos)
    if i < 0 or (0 <= j < i):              # 괄호가 없거나 `{` 가 먼저 — 화살표 함수 `x => {` 등
        return _js_body(text, pos)
    depth, k, n = 0, i, min(len(text), i + 4000)
    while k < n:
        ch = text[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return _js_body(text, k + 1)
        k += 1
    return _js_body(text, pos)


# 파일 저장 수신자 — `file.save(path)`·`f.save()` 는 DB 쓰기가 아니다(대조군 P08 업로드 오탐, 2026-12-12).
_FILE_RECEIVER = re.compile(r"\b(?:file|files?|f|fp|img|image|photo|avatar|upload(?:ed)?(?:_file)?|attachment|pic|blob|stream|wb|fh|fd|out)\s*\.save\s*\(", re.I)


# 기존 자원을 바꾸는 호출(수정·삭제) — 인증 없는 수정·삭제는 익명 접수(생성)보다 훨씬 드물다. 이것만 likely.
_DB_MUTATE_EXISTING = re.compile(
    r"\.(?:delete|destroy|remove|update|update_?many|delete_?many|upsert|set_password|update_?one|delete_?one"
    r"|find_?one_?and_?(?:update|delete)|replace_?one|merge)\s*\(|UPDATE\s+\w+\s+SET|DELETE\s+FROM|session\.delete\(",
    re.I,
)
# 사전·설정 객체의 `.update(` 는 DB 가 아니다.
_DICT_RECEIVER = re.compile(
    r"\b(?:data|payload|params|headers|kwargs|config|settings|options|opts|ctx|context|cache|state|meta|attrs|extra|env|d|result"
    r"|resp|response|body|json|obj|item|row|record|fields|values|defaults)\s*\.update\s*\(", re.I)


def _writes_state(body: str) -> str | None:
    """본문이 DB 상태를 바꾸는가. 기존 자원 수정·삭제면 'likely', 새 레코드 생성만이면 'pattern-only'(익명 접수·댓글·설문처럼
    공개가 설계인 생성이 흔하다), 아니면 None. 파일 객체의 `.save(` 와 사전의 `.update(` 는 뺀다."""
    stripped = _DICT_RECEIVER.sub("", _FILE_RECEIVER.sub("", body))
    if _DB_MUTATE_EXISTING.search(stripped):
        return "likely"
    if _DB_WRITE.search(stripped):
        return "pattern-only"
    return None


def _has_guard(body: str) -> bool:
    """본문에 거부 분기가 있는 검사가 있는가(이름으로 아는 가드 호출 포함)."""
    return bool(_GUARD_NAME.search(body) or (_DENY.search(body) and _CHECK.search(body)))


def _has_global_guard_py(text: str) -> bool:
    if _PY_MIDDLEWARE_AUTH.search(text) or re.search(r"include_router\([^)]*dependencies\s*=\s*\[\s*Depends\(", text):
        return True
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if re.match(r"^\s*@[\w.]+\.(?:before_request|before_app_request)\b", ln):
            body = _body_lines(lines, i + 1, len(ln) - len(ln.lstrip()))
            if _DENY.search(body) and _CHECK.search(body):
                return True
        if re.search(r"(?:APIRouter|FastAPI)\([^)]*dependencies\s*=\s*\[\s*Depends\(", ln):
            return True
    return False


def _has_global_guard_js(text: str, rel: str) -> bool:
    if _NEXT_MIDDLEWARE.search(rel) and (_CHECK.search(text) or _GUARD_NAME.search(text)) and _DENY.search(text):
        return True
    for m in _JS_GLOBAL_USE.finditer(text):
        mw = m.group("mw")
        if _GUARD_NAME.search(mw) and not re.search(r"\bstatic\b|json\(|urlencoded\(|cors\(|helmet\(|morgan\(", mw):
            return True
    return False


def _idor_py(body: str, path: str, params: set[str]) -> tuple[str, str] | None:
    """(모델, 식별자 식) — 요청의 식별자(경로 매개변수·request.args/json)로 자원을 바로 가져오는 호출이 있을 때."""
    for m in _ID_FETCH_PY.finditer(body):
        model = m.group("model") or m.group("model2") or m.group("model3")
        arg = m.group("arg") or m.group("arg2") or m.group("arg3") or ""
        names = set(re.findall(r"\b\w+\b", arg))
        from_request = bool(names & params) or bool(re.search(r"request\.(?:args|json|form|values|view_args)", arg))
        if not from_request:
            # 바로 위에서 요청 값을 담은 변수(`doc_id = request.args.get("id")`)를 쓰는 경우
            for nm in names:
                if re.search(rf"\b{re.escape(nm)}\s*=\s*(?:int\()?\s*request\.(?:args|json|form|values)", body):
                    from_request = True
                    break
        if from_request and (_PRIVATE_RESOURCE.search(model) or _PRIVATE_RESOURCE.search(path)):
            return model, arg.strip()
    return None


def _idor_js(body: str, path: str) -> tuple[str, str] | None:
    for m in _ID_FETCH_JS.finditer(body):
        arg = m.group("arg")
        if re.search(r"req\.(?:params|query|body)\.\w+|params\.\w+|input\.\w+", arg) and (
                _PRIVATE_RESOURCE.search(m.group("model")) or _PRIVATE_RESOURCE.search(path)):
            return m.group("model"), arg.split(")")[0][:60]
    return None


def judge_py_routes(text: str, rel: str, *, global_guard: bool) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        m = _PY_ROUTE.match(ln)
        if not m:
            continue
        path = m.group("path")
        methods = _methods_py(m.group("verb"), m.group("rest"))
        # def 줄과 데코레이터 묶음(위·아래) 찾기
        j = i + 1
        while j < len(lines) and lines[j].lstrip().startswith("@"):
            j += 1
        if j >= len(lines) or not re.match(r"\s*(?:async\s+)?def\s+\w+", lines[j]):
            continue
        name = re.match(r"\s*(?:async\s+)?def\s+(\w+)", lines[j]).group(1)
        k = i - 1
        while k >= 0 and lines[k].lstrip().startswith("@"):
            k -= 1
        decorators = "\n".join(lines[k + 1: j + 1])
        mutating = bool(methods & _MUTATING)
        admin = bool(_ADMIN_PATH.search(path) or _ADMIN_NAME.search(name) or (mutating and _SENSITIVE_WRITE_PATH.search(path)))
        sig_end = j
        while sig_end < len(lines) - 1 and not re.search(r"\)\s*(?:->[^:]*)?:\s*(?:#.*)?$", lines[sig_end]) and sig_end - j < 12:
            sig_end += 1
        signature = "\n".join(lines[j: sig_end + 1])
        body = _body_lines(lines, j, len(lines[j]) - len(lines[j].lstrip()))
        guarded = bool(global_guard or _GUARD_NAME.search(decorators) or _PY_SIG_GUARD.search(signature)
                       or (_DENY.search(body) and _CHECK.search(body)))
        verbs = "/".join(sorted(methods))
        if admin:
            if guarded:
                continue
            conf = "likely" if mutating else "pattern-only"
            ev = (f"관리자·민감 경로 {verbs} {path} ({name}) — 핸들러 데코레이터·본문·전역 훅에 "
                  f"거부 분기가 있는 인증·역할 검사 근거 없음(외부 SSO·프록시 보호는 제출물로 확인 불가)")
            f = _emit(RULE_ADMIN, rel=rel, line=i + 1, evidence=ev, confidence=conf)
        elif (mutating and not guarded and (ws := _writes_state(body)) and not _PUBLIC_INTENT.search(path + " " + name)
              and not _TOKEN_CHECK.search(body)):
            ev = (f"상태를 바꾸는 진입점 {verbs} {path} ({name}) — DB 를 쓰는데 인증·역할 검사 근거가 없고 "
                  f"공개 의도 표식·일회용 토큰 검증도 없음(외부 SSO·프록시 보호는 제출물로 확인 불가)")
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=i + 1, evidence=ev, confidence=ws)
        else:
            f = None
        if f is None and not guarded and not _REQUESTER.search(body):
            params = {g for pm in _PY_PATH_PARAM.finditer(path) for g in (pm.group("name"), pm.group("name2")) if g}
            hit = _idor_py(body, path, params)
            if hit is not None:
                model, arg = hit
                ev = (f"{verbs} {path} ({name}) — 요청 식별자 `{arg}` 로 {model} 을(를) 바로 조회, 요청자(세션·토큰 사용자)와의 "
                      f"소유 비교·인증 가드 근거 없음 — 소유권 모델은 사람이 확인")
                f = _emit(RULE_OBJECT, rel=rel, line=i + 1, evidence=ev, confidence="pattern-only")
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    return out


def judge_js_routes(text: str, rel: str, *, global_guard: bool) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    for m in (_JS_ROUTE.finditer(text) if _JS_SERVER_MARK.search(text) else ()):
        path, rest = m.group("path"), m.group("rest")
        verb = m.group("verb").upper()
        mutating = verb in _MUTATING
        admin = bool(_ADMIN_PATH.search(path) or (mutating and _SENSITIVE_WRITE_PATH.search(path)))
        # `^\s*` 는 앞 빈 줄에서 시작할 수 있다 — 줄 번호는 등록 객체 이름 위치로 센다(한 줄 어긋남 수정, 2026-12-12).
        ln = text.count("\n", 0, m.start("obj"))
        body = "\n".join(lines[ln: ln + 30])
        guarded = bool(global_guard or _GUARD_NAME.search(rest) or (_DENY.search(body) and _CHECK.search(body)))
        f = None
        if admin:
            if guarded:
                continue
            ev = (f"관리자·민감 경로 {verb} {path} — 미들웨어·본문·전역 use/middleware 에 "
                  f"거부 분기가 있는 인증·역할 검사 근거 없음(외부 SSO·프록시 보호는 제출물로 확인 불가)")
            f = _emit(RULE_ADMIN, rel=rel, line=ln + 1, evidence=ev, confidence="likely" if mutating else "pattern-only")
        elif mutating and not guarded and (ws := _writes_state(body)) and not _PUBLIC_INTENT.search(path) and not _TOKEN_CHECK.search(body):
            ev = (f"상태를 바꾸는 진입점 {verb} {path} — DB 를 쓰는데 미들웨어·본문·전역 use 에 인증 검사 근거가 없고 "
                  f"공개 의도 표식·일회용 토큰 검증도 없음")
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=ln + 1, evidence=ev, confidence=ws)
        if f is None and not guarded and not _REQUESTER.search(body):
            identity_lookup = (re.fullmatch(r"/(?:auth/)?(?:login|sign[-_]?in)/?",path,re.I)
                               and re.search(r"\b(?:bcrypt\.compare(?:Sync)?|argon2\.verify)\(",body)
                               and re.search(r"\bemail\s*:\s*\w+\.body\.email\b",body)
                               and not re.search(r"\.(?:params|query)\.|\.body\.(?:id|userId)\b",body))
            hit = None if identity_lookup else _idor_js(body, path)
            if hit is not None:
                model, arg = hit
                ev = (f"{verb} {path} — 요청 식별자 `{arg}` 로 {model} 을(를) 바로 조회, 요청자(세션·토큰 사용자)와의 소유 비교·"
                      f"인증 미들웨어 근거 없음 — 소유권 모델은 사람이 확인")
                f = _emit(RULE_OBJECT, rel=rel, line=ln + 1, evidence=ev, confidence="pattern-only")
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    out.extend(judge_next_routes(text, rel, global_guard=global_guard))
    return out


def _next_logical_path(text: str, rel: str) -> str:
    """Next.js 라우트의 논리 경로 — 저장소 경로에 app/ 이 있으면 그것, 아니면 파일 머리 주석의 경로."""
    if re.search(r"(?:^|/)app/", rel):
        return rel
    m = _HEADER_PATH.search(text[:600])
    return m.group("path") if m else rel


def judge_next_routes(text: str, rel: str, *, global_guard: bool) -> list[Finding]:
    """Next.js App Router 라우트 핸들러(`export GET|POST…`) — 관리자 경로 보호 부재 · 상태 변경 인증 부재."""
    out: list[Finding] = []
    is_route_file = bool(re.search(r"/route\.(?:ts|js|mjs|tsx)$", rel) or _HEADER_PATH.search(text[:600]))
    if global_guard or not (is_route_file or _NEXT_SERVER_IMPORT.search(text)):
        return out
    logical = _next_logical_path(text, rel)
    admin_path = bool(_ADMIN_PATH.search("/" + logical) or re.search(r"(?:^|/)admin(?:/|$)", logical, re.I))
    for m in _NEXT_EXPORT.finditer(text):
        verb = m.group("verb") or m.group("verb2")
        body = _js_fn_body(text, m.start())
        if _has_guard(body):
            continue
        ln = text.count("\n", 0, m.start()) + 1
        mutating = verb in _MUTATING
        if admin_path or _ADMIN_ACTION.search(body):
            f = _emit(RULE_ADMIN, rel=rel, line=ln,
                      evidence=f"관리자 경로 라우트 핸들러 {verb} ({logical}) — 세션·토큰 검사와 거부 분기 없음, middleware 도 없음",
                      confidence="likely" if mutating else "pattern-only")
        elif mutating and (ws := _writes_state(body)) and not _PUBLIC_INTENT.search(logical) and not _TOKEN_CHECK.search(body):
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=ln,
                      evidence=f"상태를 바꾸는 라우트 핸들러 {verb} ({logical}) — DB 를 쓰는데 세션·토큰 검사와 거부 분기가 없고 "
                               f"middleware 도 없음(공개 의도 표식 없음)",
                      confidence=ws)
        else:
            continue
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    return out


def judge_server_actions(text: str, rel: str, *, global_guard: bool) -> list[Finding]:
    """`"use server"` 서버 액션 — 내보낸 함수마다 HTTP 진입점이다(클라이언트가 직접 부른다)."""
    out: list[Finding] = []
    if global_guard or not _USE_SERVER.search(text[:400]):
        return out
    for m in _TS_EXPORT_FN.finditer(text):
        name = m.group("name") or m.group("name2") or ""
        body = _js_fn_body(text, m.start())
        if _has_guard(body) or _PUBLIC_INTENT.search(name):
            continue
        ln = text.count("\n", 0, m.start()) + 1
        if _ADMIN_NAME.search(name) or _ADMIN_ACTION.search(name) or _ADMIN_ACTION.search(body):
            f = _emit(RULE_ADMIN, rel=rel, line=ln,
                      evidence=f"관리자 동작 서버 액션 {name}() — 세션 확인·거부 분기 없음, middleware 도 없음(서버 액션은 URL 로 직접 호출됨)",
                      confidence="likely")
        elif (ws := _writes_state(body)) and not _TOKEN_CHECK.search(body):
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=ln,
                      evidence=f"상태를 바꾸는 서버 액션 {name}() — DB 를 쓰는데 세션 확인·거부 분기 없음(서버 액션은 URL 로 직접 호출됨)",
                      confidence=ws)
        else:
            continue
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    return out


def judge_nest_controllers(text: str, rel: str, *, global_guard: bool) -> list[Finding]:
    """NestJS `@Controller` 메서드 — `@UseGuards`(메서드·클래스) 또는 전역 `APP_GUARD` 가 가드. `@Public()` 은 명시적 공개."""
    out: list[Finding] = []
    cm = _NEST_CONTROLLER.search(text)
    if cm is None:
        return out
    class_path = "/" + (cm.group("path") or "")
    class_pos = text.find("class ", cm.end())
    # 클래스 데코레이터 묶음 — `class` 바로 위의 연속된 `@…` 줄 전체(`@UseGuards` 가 `@Controller` 앞에 와도 본다).
    head = text[:class_pos] if class_pos > 0 else text[:cm.end()]
    head_lines = head[: head.rfind("\n")].splitlines() if "\n" in head else []
    k = len(head_lines) - 1
    while k >= 0 and head_lines[k].lstrip().startswith("@"):
        k -= 1
    class_decos = "\n".join(head_lines[k + 1:]) or text[cm.start(): class_pos if class_pos > 0 else cm.end()]
    class_guard = bool(re.search(r"@UseGuards\(|@Auth\w*\(|@Roles\(", class_decos))
    lines = text.splitlines()
    for m in _NEST_METHOD.finditer(text):
        ln = text.count("\n", 0, m.start("verb"))      # `^\s*` 가 앞 빈 줄에서 시작해도 데코레이터 줄로 센다
        # 메서드 위·아래의 데코레이터 묶음
        k = ln - 1
        while k >= 0 and lines[k].lstrip().startswith("@"):
            k -= 1
        j = ln + 1
        while j < len(lines) and lines[j].lstrip().startswith("@"):
            j += 1
        decos = "\n".join(lines[k + 1: j])
        if j >= len(lines):
            continue
        sig = lines[j]
        name_m = re.match(r"\s*(?:async\s+)?(\w+)\s*\(", sig)
        name = name_m.group(1) if name_m else ""
        body = _js_fn_body(text, sum(len(x) + 1 for x in lines[:j]))
        explicit_public = bool(_NEST_PUBLIC.search(decos))
        method_guard = bool(re.search(r"@UseGuards\(|@Auth\w*\(|@Roles\(", decos))
        guarded = class_guard or method_guard or (global_guard and not explicit_public) or _has_guard(body)
        if guarded:
            continue
        verb = m.group("verb").upper()
        mutating = verb in _MUTATING
        path = class_path.rstrip("/") + "/" + (m.group("path") or "")
        admin = bool(_ADMIN_PATH.search(path) or re.search(r"(?:^|/)admin(?:/|$)", path, re.I) or _ADMIN_NAME.search(name))
        if admin:
            why = "@Public() 로 가드를 뺀 메서드" if explicit_public else "@UseGuards 가 메서드·클래스에 없고 전역 APP_GUARD 도 없음"
            f = _emit(RULE_ADMIN, rel=rel, line=ln + 1,
                      evidence=f"관리자 경로 컨트롤러 메서드 {verb} {path} ({name}) — {why}",
                      confidence="likely" if mutating else "pattern-only")
        elif mutating and (ws := _writes_state(body)) and not _PUBLIC_INTENT.search(path + " " + name) and not explicit_public:
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=ln + 1,
                      evidence=f"상태를 바꾸는 컨트롤러 메서드 {verb} {path} ({name}) — @UseGuards 가 메서드·클래스에 없고 전역 APP_GUARD 도 없음",
                      confidence=ws)
        else:
            continue
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    return out


def judge_trpc(text: str, rel: str) -> list[Finding]:
    """tRPC — `publicProcedure` 로 선언한 mutation(가드 없음). `protectedProcedure`·`adminProcedure`·`.use(미들웨어)` 는 가드."""
    out: list[Finding] = []
    if "publicProcedure" not in text:
        return out
    routers = [(m.start(), m.group("name")) for m in _TRPC_ROUTER.finditer(text)]
    for m in _TRPC_PUBLIC.finditer(text):
        key = m.group("key")
        chain = text[m.end(): m.end() + 600]
        kind_m = re.search(r"\.(mutation|query|subscription)\s*\(", chain)
        if kind_m is None:
            continue
        head = chain[: kind_m.start()]
        if ".use(" in head:                      # 프로시저 체인에 미들웨어 — 가드로 본다
            continue
        body = _js_fn_body(chain, kind_m.end())
        if _has_guard(body):
            continue
        router = next((n for pos, n in reversed(routers) if pos < m.start()), "")
        admin = bool(_ADMIN_NAME.search(router) or _ADMIN_NAME.search(key) or _ADMIN_ACTION.search(key) or _ADMIN_ACTION.search(body))
        mutating = kind_m.group(1) == "mutation"
        ln = text.count("\n", 0, m.start()) + 1
        where = f"{router}.{key}" if router else key
        if admin:
            f = _emit(RULE_ADMIN, rel=rel, line=ln,
                      evidence=f"관리자 동작 tRPC 프로시저 {where} — publicProcedure(인증 미들웨어 없음)로 선언됨",
                      confidence="likely" if mutating else "pattern-only")
        elif mutating and (ws := _writes_state(body)) and not _PUBLIC_INTENT.search(key) and not _TOKEN_CHECK.search(body):
            f = _emit(RULE_STATE_CHANGE, rel=rel, line=ln,
                      evidence=f"상태를 바꾸는 tRPC mutation {where} — publicProcedure(인증 미들웨어 없음)로 선언되고 DB 를 씀",
                      confidence=ws)
        else:
            continue
        if f:
            out.append(f)
        if len(out) >= _MAX_PER_FILE:
            break
    return out


def judge_client_gate(text: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    m = _PUBLIC_ENV_SECRET.search(text)
    if m:
        f = _emit(RULE_CLIENT_GATE, rel=rel, line=text.count("\n", 0, m.start()) + 1,
                  evidence=f"공개 번들에 포함되는 환경변수 `{m.group('name')}` 에 비밀·PIN 이름 — 브라우저에서 읽히므로 접근 통제가 아님",
                  confidence="likely")
        if f:
            out.append(f)
    g = _STORAGE_GATE.search(text)
    if g and ("admin" in rel.lower() or re.search(r"admin", g.group(0), re.I)):
        f = _emit(RULE_CLIENT_GATE, rel=rel, line=text.count("\n", 0, g.start()) + 1,
                  evidence="관리자 화면 관문이 sessionStorage/localStorage 값 비교뿐 — 서버 API 의 검사와 별개로 우회 가능",
                  confidence="pattern-only")
        if f:
            out.append(f)
    return out


def _emit(rule_id: str, *, rel: str, line: int, evidence: str, confidence: str) -> Finding | None:
    rule = lookup_rule(rule_id)
    if rule is None:
        return None
    return build_finding(rule, filename=rel, line_no=max(1, line), evidence=redact_evidence(evidence)[:240],
                         engine=ENGINE, confidence=confidence)


def _js_entry_kinds(text: str, rel: str) -> set[str]:
    kinds: set[str] = set()
    if _JS_ROUTE.search(text) or re.search(r"/route\.(?:ts|js|mjs|tsx)$", rel) or _NEXT_EXPORT.search(text):
        kinds.add("route")
    if _USE_SERVER.search(text[:400]):
        kinds.add("server-action")
    if "@Controller(" in text:
        kinds.add("nest")
    if "publicProcedure" in text:
        kinds.add("trpc")
    return kinds


def collect_authz_posture(root: Path, *, policy: PolicyFn) -> EcoResult:
    res = EcoResult()
    root = Path(root)
    if not root.is_dir():
        return res
    files: list[tuple[Path, str, str]] = []
    for p in _walk(root):
        suf = p.suffix.lower()
        if suf not in _JS and suf not in _PY:
            continue
        rel = _rel(p, root)
        if any(seg in _HARD_EXCLUDE for seg in rel.split("/")):
            continue
        try:
            if p.stat().st_size > _MAX_SRC:
                continue
        except OSError:
            continue
        text = _read(p)
        if text is None:
            continue
        files.append((p, rel, text))

    # 1차: 전역 보호 근거(프로젝트 어디든). Nest 의 APP_GUARD 는 Nest 메서드에만 적용된다(Express 라우트를 보호하지 않는다).
    global_py = any(suf == ".py" and _has_global_guard_py(t) for _, rel, t in files for suf in [Path(rel).suffix.lower()])
    global_js = any(Path(rel).suffix.lower() in _JS and _has_global_guard_js(t, rel) for _, rel, t in files)
    global_nest = any(Path(rel).suffix.lower() in _JS and _NEST_GLOBAL_GUARD.search(t) for _, rel, t in files)

    # 2차: 진입점·클라이언트 관문
    for p, rel, text in files:
        suf = Path(rel).suffix.lower()
        findings: list[Finding] = []
        kind = None
        if suf in _PY and ("route(" in text or "api_route(" in text or re.search(r"@\w+\.(?:get|post|put|patch|delete)\(", text)):
            findings += judge_py_routes(text, rel, global_guard=global_py)
            kind = "authz-route"
        elif suf in _JS:
            kinds = _js_entry_kinds(text, rel)
            if "route" in kinds:
                findings += judge_js_routes(text, rel, global_guard=global_js)
            if "server-action" in kinds:
                findings += judge_server_actions(text, rel, global_guard=global_js)
            if "nest" in kinds:
                findings += judge_nest_controllers(text, rel, global_guard=global_nest)
            if "trpc" in kinds:
                findings += judge_trpc(text, rel)
            if kinds:
                kind = "authz-route"
            cg = judge_client_gate(text, rel)
            if cg:
                findings += cg
                kind = kind or "client-gate"
        if not findings and kind != "authz-route":
            continue
        if kind == "authz-route" and not findings and not (_ADMIN_PATH.search(text)):
            continue
        findings = policy(findings, rel)
        res.findings.extend(findings)
        res.entries.append(EcoEntry(path=rel, kind=kind or "client-gate", finding_count=len(findings),
                                    note="전역 보호 근거 있음" if (global_py if suf in _PY else (global_js or global_nest)) else ""))
    return res


def collect(root: Path, ctx: CollectContext) -> CollectResult:
    """등록부 수집기 진입점(설계 21, 3단계)."""
    r = collect_authz_posture(root, policy=ctx.policy)
    return CollectResult(findings=r.findings, skipped=r.skipped, entries=[e.as_dict() for e in r.entries])

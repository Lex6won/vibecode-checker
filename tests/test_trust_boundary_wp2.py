"""설계 20 §3 WP2 — 신뢰 경계 엔진(trust-boundary): 검증되지 않은 값이 결정·실행에 그대로 쓰이는 여섯 꼴.

신설 룰 셋(GOV-AUTH-JWT-DECODE-001 · GOV-WEBHOOK-SIGNATURE-001 · GOV-JS-PROTOTYPE-POLLUTION-001)과 보강 셋
(GOV-AUTH-BYPASS-PARAM-001 · GOV-LLM-OUTPUT-HANDLING-001 · GOV-AGENT-EXCESSIVE-AUTHORITY-001). fixture 는 합성 모양만.
원칙: 모든 판정은 likely 이하 · 룰마다 정상 대조 5개 이상이 침묵해야 한다(설계 20 WP2 인수 조건).

주의 — 이 파일 자체가 체커의 자기 점검 대상이 될 수 있어, Python 소스 안의 LLM 응답 접근자는 인접 문자열로 쪼개 적는다.
"""
from __future__ import annotations

import pytest

from gvskb.scanner import scan_code
from gvskb.scanners.trust_boundary import (
    ENGINE,
    RULE_AGENT,
    RULE_BYPASS,
    RULE_IDS,
    RULE_JWT_DECODE,
    RULE_LLM_OUTPUT,
    RULE_PROTO,
    RULE_WEBHOOK,
    _direct_arg,
    _lang,
    _param_names,
)


def _tb(code: str, filename: str, rule_id: str | None = None):
    hits = [f for f in scan_code(code, filename=filename).findings if f.engine == ENGINE]
    return [f for f in hits if rule_id is None or f.rule_id == rule_id]


def _any(code: str, filename: str, rule_id: str) -> bool:
    return any(f.rule_id == rule_id for f in scan_code(code, filename=filename).findings)


# ---------------------------------------------------------------------------
# 등록·정책
# ---------------------------------------------------------------------------

def test_engine_registered_and_rules_warn_only() -> None:
    from gvskb import engines as eng
    from gvskb.scanners.regex_scanner import lookup_rule

    spec = eng.by_name(ENGINE)
    assert spec is not None and spec.scope == "code" and set(spec.rule_ids) == set(RULE_IDS)
    for rid in (RULE_JWT_DECODE, RULE_WEBHOOK, RULE_PROTO):
        rule = lookup_rule(rid)
        assert rule is not None
        assert rule["decision"].value == "warn"
        assert rule["confidence"] in ("likely", "pattern-only")
    # 보강 셋은 패턴(regex)과 이 엔진이 함께 발행한다고 머리말에 적혀 있다
    from pathlib import Path

    from gvskb.loader import load_all_rules
    by_id = {r.id: r for r in load_all_rules(Path(__file__).resolve().parent.parent / "rules")}
    for rid in (RULE_BYPASS, RULE_LLM_OUTPUT, RULE_AGENT):
        assert set(by_id[rid].engines) == {"regex", ENGINE}


def test_language_gate_and_helpers() -> None:
    assert _lang("a.py", None) == "py" and _lang("a.tsx", None) == "js" and _lang("a.html", None) is None
    assert _lang("x.pos.0", "typescript") == "js" and _lang("x.pos.0", "html") is None
    assert _param_names("{ command, cwd }: { command: string }") == ["command", "cwd"]
    assert _param_names("self, path: str, mode='r'") == ["path", "mode"]
    assert _direct_arg("cmd, { shell: true })", "cmd") and _direct_arg("f'tool {cmd}'", "cmd")
    assert _direct_arg("`ls ${cmd}`)", "cmd") and _direct_arg("\"SELECT \" + sql)", "sql")
    assert not _direct_arg("sanitize(cmd))", "cmd") and not _direct_arg("ALLOWED[cmd])", "cmd")


def test_block_rules_emitted_here_are_downgraded_to_warn() -> None:
    """보강 셋의 룰 기본값은 block 이지만 이 엔진의 근거는 likely 라 근거 정책이 경고로 내린다(차단 신설 없음)."""
    code = (
        "import { execSync } from 'child_process';\nimport { tool } from 'ai';\n"
        "export const shellTool = tool({\n  description: 'run',\n  parameters: z.object({ command: z.string() }),\n"
        "  execute: async ({ command }) => execSync(command).toString(),\n});\n"
    )
    hits = _tb(code, "tools.ts", RULE_AGENT)
    assert len(hits) == 1 and hits[0].decision.value == "warn" and hits[0].confidence == "likely"


# ---------------------------------------------------------------------------
# 1. JWT 디코드 결과로 인가 (JS/TS)
# ---------------------------------------------------------------------------
_JWT_POS_EXPRESS = (
    "const jwt = require('jsonwebtoken');\n"
    "app.get('/admin/users', (req, res) => {\n"
    "  const token = (req.headers.authorization || '').replace('Bearer ', '');\n"
    "  const claims = jwt.decode(token);\n"
    "  if (claims && claims.role === 'admin') return res.json(listUsers());\n"
    "  res.status(403).end();\n});\n"
)


def test_jwt_decode_role_branch_is_likely_at_decode_line() -> None:
    hits = _tb(_JWT_POS_EXPRESS, "admin.js", RULE_JWT_DECODE)
    assert [h.location.line for h in hits] == [4]
    assert hits[0].confidence == "likely" and "claims" in hits[0].evidence


def test_jwt_decode_next_route_with_cast_and_optional_chaining() -> None:
    code = (
        "import jwt, { JwtPayload } from 'jsonwebtoken';\nimport { NextRequest, NextResponse } from 'next/server';\n"
        "export async function GET(request: NextRequest) {\n"
        "  const token = request.cookies.get('token')?.value ?? '';\n"
        "  const claims = jwt.decode(token) as JwtPayload;\n"
        "  if (claims?.role !== 'admin') return NextResponse.json({ error: 'forbidden' }, { status: 403 });\n"
        "  return NextResponse.json(await listUsers());\n}\n"
    )
    assert [h.location.line for h in _tb(code, "app/api/admin/route.ts", RULE_JWT_DECODE)] == [5]


def test_jwt_decode_assigned_to_request_user_is_flagged() -> None:
    code = (
        "import { jwtDecode } from 'jwt-decode';\n"
        "export function attachUser(req, res, next) {\n"
        "  const payload = jwtDecode(req.cookies.session);\n"
        "  req.user = payload;\n  next();\n}\n"
    )
    assert len(_tb(code, "mw.ts", RULE_JWT_DECODE)) == 1


@pytest.mark.parametrize("code", [
    # 1. verify 로 검증
    _JWT_POS_EXPRESS.replace("jwt.decode(token)", "jwt.verify(token, process.env.JWT_KEY, { algorithms: ['HS256'] })"),
    # 2. jose jwtVerify 가 같은 파일에 있음(디코드는 kid 읽기)
    "import { decodeJwt, jwtVerify } from 'jose';\nexport async function auth(token) {\n  const peek = decodeJwt(token);\n"
    "  const { payload } = await jwtVerify(token, keyFor(peek.iss));\n  if (payload.role !== 'admin') throw new Error('forbidden');\n}\n",
    # 3. complete:true 로 헤더만 읽음
    "const jwt = require('jsonwebtoken');\nfunction keyFor(token) {\n  const decoded = jwt.decode(token, { complete: true });\n"
    "  return keys[decoded.header.kid];\n}\n",
    # 4. 로그 용도만
    "const jwt = require('jsonwebtoken');\nfunction logToken(token) {\n  const claims = jwt.decode(token);\n"
    "  console.log('token for', claims && claims.sub);\n}\n",
    # 5. 만료만 미리 보고 서버에 재요청(클라이언트 UX) — 분기가 역할·신원이 아님
    "import { jwtDecode } from 'jwt-decode';\nexport function isExpired(token) {\n  const { exp } = jwtDecode(token);\n"
    "  return exp * 1000 < Date.now();\n}\n",
    # 6. Python PyJWT 는 대상이 아니다(기본 검증) — 파일이 .py 면 침묵
    "import jwt\nclaims = jwt.decode(token, KEY, algorithms=['HS256'])\nif claims['role'] == 'admin':\n    pass\n",
])
def test_jwt_decode_negatives_are_silent(code: str) -> None:
    fn = "safe.py" if code.startswith("import jwt\n") else "safe.ts"
    assert _tb(code, fn, RULE_JWT_DECODE) == []


# ---------------------------------------------------------------------------
# 2. 웹훅 서명 미검증 (Python · JS/TS)
# ---------------------------------------------------------------------------
_WEBHOOK_NEXT = (
    "import { NextResponse } from 'next/server';\nimport { prisma } from '@/lib/prisma';\n"
    "export async function POST(request: Request) {\n"
    "  const event = await request.json();\n"
    "  if (event.type === 'payment.succeeded') {\n"
    "    await prisma.order.update({ where: { id: event.orderId }, data: { paid: true } });\n  }\n"
    "  return NextResponse.json({ received: true });\n}\n"
)


def test_webhook_next_route_under_webhooks_folder_is_flagged_at_handler() -> None:
    hits = _tb(_WEBHOOK_NEXT, "app/api/webhooks/payments/route.ts", RULE_WEBHOOK)
    assert [h.location.line for h in hits] == [3] and hits[0].confidence == "likely"
    assert ".update(" in hits[0].evidence


def test_webhook_flask_route_path_hint() -> None:
    code = (
        "from flask import Flask, request\napp = Flask(__name__)\n\n"
        "@app.route('/payments/webhook', methods=['POST'])\n"
        "def paid():\n    event = request.get_json()\n"
        "    db.execute('UPDATE orders SET paid=1 WHERE id=?', (event['orderId'],))\n    return 'ok'\n"
    )
    assert [h.location.line for h in _tb(code, "app.py", RULE_WEBHOOK)] == [5]


def test_webhook_express_path_hint() -> None:
    code = (
        "app.post('/api/webhooks/payments', async (req, res) => {\n  const event = req.body;\n"
        "  await db.orders.update({ id: event.orderId }, { status: event.status });\n  res.json({ ok: true });\n});\n"
    )
    assert len(_tb(code, "server.js", RULE_WEBHOOK)) == 1


@pytest.mark.parametrize("code, fn", [
    # 1. Stripe SDK 검증
    ("import Stripe from 'stripe';\nexport async function POST(request: Request) {\n  const sig = request.headers.get('stripe-signature')!;\n"
     "  const event = stripe.webhooks.constructEvent(await request.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!);\n"
     "  if (event.type === 'payment_intent.succeeded') await prisma.order.update({ where: { id: event.data.object.id }, data: { paid: true } });\n"
     "  return new Response('ok');\n}\n", "app/api/webhooks/stripe/route.ts"),
    # 2. HMAC 직접 비교(Python)
    ("import hmac, hashlib\n@app.route('/webhook', methods=['POST'])\ndef hook():\n    digest = hmac.new(SECRET, request.get_data(), hashlib.sha256).hexdigest()\n"
     "    if not hmac.compare_digest(digest, request.headers.get('X-Signature', '')):\n        abort(401)\n"
     "    event = request.get_json()\n    db.execute('UPDATE orders SET paid=1 WHERE id=?', (event['id'],))\n    return 'ok'\n", "app.py"),
    # 3. 주소 토큰 비교
    ("app.post('/api/webhooks/deploy', async (req, res) => {\n  if (req.query.token !== process.env.DEPLOY_HOOK_TOKEN) return res.status(401).end();\n"
     "  await deployments.create(req.body);\n  res.end();\n});\n", "server.js"),
    # 4. 상태를 바꾸지 않고 로그만
    ("app.post('/api/webhooks/log', async (req, res) => {\n  logger.info('webhook received', req.body.type);\n  res.json({ ok: true });\n});\n", "server.js"),
    # 5. OAuth 콜백은 웹훅이 아니다
    ("app.get('/auth/callback', async (req, res) => {\n  const user = await exchangeCode(req.query.code);\n  await users.upsert(user);\n  res.redirect('/');\n});\n",
     "server.js"),
    # 6. 웹훅 이름이 아닌 평범한 POST 는 이 룰의 대상이 아니다(인가 부재는 authz-posture 가 본다)
    (_WEBHOOK_NEXT, "app/api/orders/route.ts"),
    # 7. Authorization 헤더 검사
    ("@app.route('/notify', methods=['POST'])\ndef notify():\n    if request.headers.get('Authorization') != f'Bearer {os.environ[\"NOTIFY_KEY\"]}':\n        abort(401)\n"
     "    data = request.get_json()\n    Order.query.get(data['id']).update(paid=True)\n    return 'ok'\n", "app.py"),
])
def test_webhook_negatives_are_silent(code: str, fn: str) -> None:
    assert _tb(code, fn, RULE_WEBHOOK) == []


# ---------------------------------------------------------------------------
# 3. 프로토타입 오염 (JS/TS)
# ---------------------------------------------------------------------------
_DEEP_ASSIGN = (
    "const settings = {};\n"
    "function deepAssign(target, source) {\n"
    "  for (const key in source) {\n"
    "    if (typeof source[key] === 'object') {\n"
    "      target[key] = target[key] || {};\n"
    "      deepAssign(target[key], source[key]);\n"
    "    } else {\n"
    "      target[key] = source[key];\n"
    "    }\n  }\n}\n"
)


def test_recursive_merge_called_with_request_body_is_likely() -> None:
    code = _DEEP_ASSIGN + "app.post('/prefs', (req, res) => { deepAssign(settings, req.body); res.end(); });\n"
    hits = _tb(code, "prefs.js", RULE_PROTO)
    assert [h.location.line for h in hits] == [5] and hits[0].confidence == "likely"


def test_recursive_merge_without_external_caller_is_pattern_only() -> None:
    hits = _tb(_DEEP_ASSIGN, "util.js", RULE_PROTO)
    assert len(hits) == 1 and hits[0].confidence == "pattern-only"


def test_path_setter_descend_or_create_is_flagged() -> None:
    code = (
        "function setPath(obj, path, value) {\n  const parts = path.split('.');\n  for (const p of parts.slice(0, -1)) {\n"
        "    obj[p] = obj[p] || {};\n    obj = obj[p];\n  }\n  obj[parts[parts.length - 1]] = value;\n}\n"
        "app.post('/config', (req, res) => { setPath(config, req.body.path, req.body.value); res.end(); });\n"
    )
    assert [h.location.line for h in _tb(code, "config.ts", RULE_PROTO)] == [4]


@pytest.mark.parametrize("code", [
    # 1. 위험 키 거부
    _DEEP_ASSIGN.replace("  for (const key in source) {\n", "  for (const key in source) {\n    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n"),
    # 2. hasOwnProperty
    "function copyOwn(target, source) {\n  for (const key in source) {\n    if (!Object.prototype.hasOwnProperty.call(source, key)) continue;\n    target[key] = source[key];\n  }\n}\n",
    # 3. 재귀 없는 얕은 복사(프로토타입에 닿지 않음)
    "function assign(target, source) {\n  for (const key in source) target[key] = source[key];\n}\n",
    # 4. 허용 목록
    "function pick(target, source) {\n  for (const key of ALLOWED_KEYS) {\n    if (key in source) target[key] = source[key];\n  }\n}\n",
    # 5. 라이브러리 병합은 보지 않는다
    "app.post('/settings', (req, res) => {\n  const next = _.merge({}, defaults, req.body);\n  res.json(next);\n});\n",
    # 6. Map 사용
    "function toMap(target, source) {\n  const m = new Map();\n  for (const key in source) m.set(key, source[key]);\n  return m;\n}\n",
    # 7. 매개변수 하나(소스가 외부 입력일 수 없는 자기 순회)
    "function freezeDeep(obj) {\n  for (const key in obj) {\n    if (typeof obj[key] === 'object') freezeDeep(obj[key]);\n  }\n  return Object.freeze(obj);\n}\n",
])
def test_prototype_pollution_negatives_are_silent(code: str) -> None:
    assert _tb(code, "safe.js", RULE_PROTO) == []


# ---------------------------------------------------------------------------
# 4. 요청 값 리터럴 비교로 인증 부여 (보강)
# ---------------------------------------------------------------------------
_PY_LOGIN_DEBUG = (
    "from flask import Flask, request, redirect, session\napp = Flask(__name__)\n\n"
    "@app.route('/login', methods=['POST'])\ndef login():\n"
    "    if request.args.get('debug') == '1' or request.headers.get('X-Internal') == 'true':\n"
    "        session['user_id'] = 1\n        session['is_admin'] = True\n        return redirect('/admin')\n"
    "    return check_password(request.form['username'], request.form['password'])\n"
)
_TS_MIDDLEWARE = (
    "import { NextRequest, NextResponse } from 'next/server';\n\n"
    "export function middleware(request: NextRequest) {\n"
    "  if (request.headers.get('x-internal-request') === '1') return NextResponse.next();\n"
    "  if (request.headers.get('x-user-role') === 'admin') return NextResponse.next();\n"
    "  if (!request.cookies.get('session')) return NextResponse.redirect(new URL('/login', request.url));\n"
    "  return NextResponse.next();\n}\n"
)


def test_bypass_param_python_session_grant_from_query_literal() -> None:
    hits = _tb(_PY_LOGIN_DEBUG, "app.py", RULE_BYPASS)
    assert [h.location.line for h in hits] == [6] and hits[0].confidence == "likely"
    assert "debug" in hits[0].evidence and "session" in hits[0].evidence


def test_bypass_param_next_middleware_header_trust_two_lines() -> None:
    hits = _tb(_TS_MIDDLEWARE, "middleware.ts", RULE_BYPASS)
    assert [h.location.line for h in hits] == [4, 5]
    assert all(h.decision.value == "warn" for h in hits)


def test_bypass_param_express_next_from_query_literal() -> None:
    code = (
        "function requireLogin(req, res, next) {\n  if (req.query.preview === 'internal') return next();\n"
        "  if (!req.session.user) return res.status(401).end();\n  next();\n}\n"
    )
    assert [h.location.line for h in _tb(code, "auth.js", RULE_BYPASS)] == [2]


@pytest.mark.parametrize("code, fn", [
    # 1. 환경변수(비밀)와 비교
    (_TS_MIDDLEWARE.replace("=== '1'", "=== process.env.INTERNAL_TOKEN")
     .replace("  if (request.headers.get('x-user-role') === 'admin') return NextResponse.next();\n", ""), "middleware.ts"),
    # 2. 조건은 있지만 인증 부여가 아님(표시 형식)
    ("@app.route('/list')\ndef lst():\n    if request.args.get('format') == 'json':\n        return jsonify(items)\n    return render_template('list.html')\n", "app.py"),
    # 3. 자격증명 입력란 비교는 기본 계정 룰의 영역
    ("@app.route('/login', methods=['POST'])\ndef login():\n    if request.form['username'] == 'admin' and request.form['password'] == 'P@ssw0rd':\n"
     "        session['is_admin'] = True\n    return 'ok'\n", "app.py"),
    # 4. 검증된 세션의 역할로 분기
    ("export function middleware(request: NextRequest) {\n  const session = getSession(request);\n  if (session?.role === 'admin') return NextResponse.next();\n"
     "  return NextResponse.redirect(new URL('/login', request.url));\n}\n", "middleware.ts"),
    # 5. 인증 문맥이 없는 함수(콘텐츠 협상 미들웨어)
    ("function negotiate(req, res, next) {\n  if (req.headers['x-requested-with'] === 'XMLHttpRequest') return next();\n  res.locals.full = true;\n  next();\n}\n", "mw.js"),
    # 6. 인증 문맥은 있으나 분기가 거부(401)
    ("export function middleware(request: NextRequest) {\n  if (request.headers.get('x-client') === 'legacy') return new NextResponse('gone', { status: 401 });\n"
     "  return NextResponse.next();\n}\n", "middleware.ts"),
    # 7. 상수(settings)와 비교
    ("if request.headers.get('X-Api-Version') == settings.API_VERSION:\n    session['v'] = 2\n", "app.py"),
])
def test_bypass_param_negatives_are_silent(code: str, fn: str) -> None:
    assert _tb(code, fn, RULE_BYPASS) == []


def test_bypass_param_regex_rule_still_fires_on_named_params() -> None:
    assert _any('if request.args.get("bypass") == "1":\n    return admin()\n', "a.py", RULE_BYPASS)


# ---------------------------------------------------------------------------
# 5. LLM 응답 → 실행·SQL·HTML·파일 (보강)
# ---------------------------------------------------------------------------
# 이 파일이 자기 점검을 받을 때 소스 줄이 판정에 걸리지 않도록 접근자를 인접 문자열로 쪼갠다.
_ACC = ".choices[0]" ".message.content"
_PY_LLM_SQL = (
    "import sqlite3\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n"
    "def ask_db(question: str):\n"
    "    resp = client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': question}])\n"
    f"    sql = resp{_ACC}\n"
    "    return sqlite3.connect('app.db').execute(sql).fetchall()\n"
)
_JS_LLM_EXEC = (
    "const { exec } = require('child_process');\nconst OpenAI = require('openai');\nconst client = new OpenAI();\n\n"
    "async function runTask(userRequest) {\n"
    "  const completion = await client.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: userRequest }] });\n"
    f"  const command = completion{_ACC};\n"
    "  return new Promise((resolve) => exec(command, (err, stdout) => resolve(stdout)));\n}\n"
)


def test_llm_output_python_sql_execute_at_sink_line() -> None:
    hits = _tb(_PY_LLM_SQL, "ask.py", RULE_LLM_OUTPUT)
    assert [h.location.line for h in hits] == [9] and hits[0].confidence == "likely"
    assert "sql" in hits[0].evidence and "8행" in hits[0].evidence


def test_llm_output_js_exec_at_sink_line_and_warn() -> None:
    hits = _tb(_JS_LLM_EXEC, "task.js", RULE_LLM_OUTPUT)
    assert [h.location.line for h in hits] == [8] and hits[0].decision.value == "warn"


def test_llm_output_anthropic_and_alias_hop() -> None:
    code = (
        "import anthropic\nclient = anthropic.Anthropic()\n"
        "def run(q):\n    msg = client.messages.create(model='claude-sonnet-4-5', max_tokens=200, messages=[{'role': 'user', 'content': q}])\n"
        "    code = msg" ".content[0].text\n    src = code.strip()\n    exec(src)\n"
    )
    hits = _tb(code, "agent.py", RULE_LLM_OUTPUT)
    assert [h.location.line for h in hits] == [7] and "src" in hits[0].evidence


def test_llm_output_vercel_generate_text_to_inner_html() -> None:
    code = (
        "import { generateText } from 'ai';\nexport async function render(prompt) {\n"
        "  const { text } = await generateText({ model, prompt });\n  document.getElementById('out').innerHTML = text;\n}\n"
    )
    assert [h.location.line for h in _tb(code, "render.ts", RULE_LLM_OUTPUT)] == [4]


@pytest.mark.parametrize("code, fn", [
    # 1. 응답을 화면 텍스트로만 반환
    (_PY_LLM_SQL.replace("    return sqlite3.connect('app.db').execute(sql).fetchall()\n", "    return {'sql': sql}\n"), "ask.py"),
    # 2. 허용 목록 대조 뒤 사용
    ("def run_action(resp):\n    action = resp" + _ACC + "\n    if action not in ALLOWED_ACTIONS:\n        raise ValueError()\n    os.system(ACTIONS[action])\n", "agent.py"),
    # 3. JSON 파싱 뒤 고정 키만
    ("async function plan(client) {\n  const completion = await client.chat.completions.create({ model: 'gpt-4o', messages });\n"
     "  const raw = completion" + _ACC + ";\n  const parsed = JSON.parse(raw);\n  await db.query('INSERT INTO plans(title) VALUES ($1)', [parsed.title]);\n}\n", "plan.js"),
    # 4. 정화 함수를 거쳐 싱크로
    (_JS_LLM_EXEC.replace("exec(command,", "exec(shellQuote(command),"), "task.js"),
    # 5. HTTP 응답 객체의 .text 는 LLM 이 아니다
    ("import requests\nr = requests.get(url)\nbody = r.text\ncursor.execute(body)\n", "fetch.py"),
    # 6. 매개변수화 쿼리의 값으로만(직접 인자가 아님)
    (_PY_LLM_SQL.replace("execute(sql)", "execute('INSERT INTO log(q) VALUES (?)', (sql,))"), "ask.py"),
    # 7. 응답을 로그에만
    (_JS_LLM_EXEC.replace("  return new Promise((resolve) => exec(command, (err, stdout) => resolve(stdout)));\n", "  logger.info(command);\n  return command;\n"), "task.js"),
])
def test_llm_output_negatives_are_silent(code: str, fn: str) -> None:
    assert _tb(code, fn, RULE_LLM_OUTPUT) == []


def test_llm_output_regex_rule_still_fires_on_one_liners() -> None:
    assert _any("exec(llm_response)", "app.py", RULE_LLM_OUTPUT)


# ---------------------------------------------------------------------------
# 6. AI 도구가 인자를 그대로 실행 (보강)
# ---------------------------------------------------------------------------
_TS_SHELL_TOOL = (
    "import { execSync } from 'child_process';\nimport { tool } from 'ai';\nimport { z } from 'zod';\n\n"
    "export const shellTool = tool({\n  description: 'Run a shell command on the server',\n"
    "  parameters: z.object({ command: z.string() }),\n"
    "  execute: async ({ command }) => execSync(command).toString(),\n});\n"
)
_PY_MCP_TOOL = (
    "import subprocess\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('ops')\n\n"
    "@mcp.tool()\ndef run(command: str) -> str:\n    \"\"\"Run a maintenance command.\"\"\"\n"
    "    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n"
)


def test_agent_tool_vercel_execute_shell_as_is() -> None:
    hits = _tb(_TS_SHELL_TOOL, "tools.ts", RULE_AGENT)
    assert [h.location.line for h in hits] == [8] and "shellTool" in hits[0].evidence and "command" in hits[0].evidence


def test_agent_tool_fastmcp_decorator_shell_as_is() -> None:
    hits = _tb(_PY_MCP_TOOL, "server.py", RULE_AGENT)
    assert [h.location.line for h in hits] == [9] and hits[0].confidence == "likely"


def test_agent_tool_mcp_ts_server_tool_with_template_string() -> None:
    code = (
        "server.tool('read', { path: z.string() }, async ({ path }) => {\n"
        "  const out = execSync(`cat ${path}`).toString();\n  return { content: [{ type: 'text', text: out }] };\n});\n"
    )
    assert [h.location.line for h in _tb(code, "mcp.ts", RULE_AGENT)] == [2]


def test_agent_tool_langchain_tool_decorator_rmtree() -> None:
    code = (
        "from langchain_core.tools import tool\nimport shutil\n\n@tool\ndef cleanup(folder: str) -> str:\n"
        "    \"\"\"Delete a folder.\"\"\"\n    shutil.rmtree(folder)\n    return 'done'\n"
    )
    assert [h.location.line for h in _tb(code, "tools.py", RULE_AGENT)] == [7]


@pytest.mark.parametrize("code, fn", [
    # 1. 허용 목록
    (_TS_SHELL_TOOL.replace("execute: async ({ command }) => execSync(command).toString(),",
                            "execute: async ({ command }) => {\n    if (!ALLOWED.includes(command)) throw new Error('not allowed');\n    return execSync(command).toString();\n  },"), "tools.ts"),
    # 2. 사용자 확인 단계
    (_PY_MCP_TOOL.replace("    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n",
                          "    if not confirm_with_user(command):\n        return 'cancelled'\n    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n"), "server.py"),
    # 3. 인자를 쓰지 않는 고정 명령
    (_PY_MCP_TOOL.replace("subprocess.run(command, shell=True", "subprocess.run(['git', 'status'], check=True"), "server.py"),
    # 4. 경로 제한
    ("server.tool('read', { path: z.string() }, async ({ path }) => {\n  const full = resolve(ROOT, path);\n  if (!full.startsWith(ROOT)) throw new Error('outside');\n"
     "  return { content: [{ type: 'text', text: readFileSync(full, 'utf8') }] };\n});\n", "mcp.ts"),
    # 5. 도구 정의가 아닌 평범한 함수
    ("import subprocess\ndef run(command: str) -> str:\n    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n", "util.py"),
    # 6. 도구가 조회만(검색 API 호출)
    ("export const searchTool = tool({\n  description: 'search docs',\n  parameters: z.object({ q: z.string() }),\n"
     "  execute: async ({ q }) => (await fetch(`${API}/search?q=${encodeURIComponent(q)}`)).json(),\n});\n", "tools.ts"),
    # 7. 집합 연산(기존 음성 D-08)
    ("def register(tools: set[str], name: str) -> None:\n    tools.delete(name)\n    tools.add(name)\n", "agent_tools.py"),
])
def test_agent_tool_negatives_are_silent(code: str, fn: str) -> None:
    assert _tb(code, fn, RULE_AGENT) == []


def test_agent_regex_rule_still_fires_on_destructive_method_calls() -> None:
    assert _any("await agent.delete_file(path)", "agent.ts", RULE_AGENT)


# ---------------------------------------------------------------------------
# 범위·안전
# ---------------------------------------------------------------------------

def test_non_source_files_and_other_languages_are_ignored() -> None:
    assert _tb(_JWT_POS_EXPRESS, "README.md") == []
    assert _tb(_PY_LLM_SQL, "notes.txt") == []
    assert _tb(_WEBHOOK_NEXT, "handler.go") == []


def test_categories_filter_narrows_judges() -> None:
    from gvskb.scanners.trust_boundary import scan_trust_boundary

    assert scan_trust_boundary(_TS_SHELL_TOOL, filename="tools.ts", categories={"secret"}) == []
    assert len(scan_trust_boundary(_TS_SHELL_TOOL, filename="tools.ts", categories={"agent-safety"})) == 1


def test_never_raises_on_garbage() -> None:
    from gvskb.scanners.trust_boundary import scan_trust_boundary

    for junk in ("", "{{{{((((", "if (\n", "def (:\n  @tool\n", "const x = jwt.decode(", "function f(a, b) {"):
        assert scan_trust_boundary(junk, filename="x.ts") == []
        assert scan_trust_boundary(junk, filename="x.py") == []

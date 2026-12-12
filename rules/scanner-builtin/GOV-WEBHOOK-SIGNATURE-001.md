---
id: GOV-WEBHOOK-SIGNATURE-001
title_ko: 웹훅 진입점이 서명·비밀 검증 없이 요청 본문대로 상태를 바꿉니다 (미확인)
title_en: Webhook endpoint mutates state from the request body with no signature verification evidence
status: approved
source_layer: baseline
sources:
  - publisher: OWASP
    document: OWASP API Security Top 10 2023
    item: API2 Broken Authentication · API5 Broken Function Level Authorization
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 제4장 제2절-1 (적절한 인증 없는 중요 기능 허용)
cwe: [CWE-345, CWE-306]
severity: high
decision_default: warn
domains: [web-appsec]
languages: [python, javascript, typescript]
scenarios: [web-app, backend-node, llm-integration]
related_baseline: [MOIS-49-SEC-01, GOV-AUTHZ-STATE-CHANGE-001]
verified_at: 2026-12-12
review_due: 2027-06-12
engines: [trust-boundary]
tests: [tests/test_trust_boundary_wp2.py]
detection:
  # trust-boundary 엔진(설계 20 WP2). 경로·파일·함수 이름이 webhook·ipn·notify 인 진입점(Flask/FastAPI 데코레이터 라우트,
  # Express `app.post`, Next.js `export async function POST`, `handleWebhook` 류 함수)이 요청 본문(`request.json()`·`req.body`·
  # `get_json()`)을 읽어 DB 쓰기·`.execute`·발송까지 가는데, 그 파일 어디에도 서명·비밀 검증 흔적(`hmac`·`compare_digest`·
  # `timingSafeEqual`·`constructEvent`·`signature`·`secret`·`token`·`Authorization`·발신 IP 허용 목록)이 없을 때.
  # 흔적이 하나라도 있으면 침묵한다(비교가 맞는지는 사람이 본다). OAuth 콜백·로그인 경로는 웹훅으로 보지 않는다.
  patterns: []
  confidence: likely
  category: web-appsec
  why_it_matters: >-
    결제·배포·메신저 서비스가 보내는 웹훅은 누구나 같은 모양의 요청을 보낼 수 있는 공개 주소입니다. 서명(HMAC)이나 비밀을
    확인하지 않으면 공격자가 "결제 완료" 이벤트를 꾸며 주문을 결제됨으로 바꾸거나, 가짜 배포 알림으로 작업을 실행시킬 수
    있습니다. 공급자 SDK 는 모두 검증 함수를 제공하는데(`stripe.webhooks.constructEvent`·`svix`·`X-Hub-Signature-256`),
    바이브코딩 코드는 본문만 받아 처리하는 경우가 많습니다.
  public_sector_impact:
    - 결제·승인 상태 위조로 서비스 무단 이용
    - 가짜 이벤트로 업무 처리·알림 발송 유발
  safe_fix: |
    공급자가 주는 서명을 **원문 바이트**로 검증한 뒤에만 본문을 믿으세요.
        event = stripe.webhooks.constructEvent(rawBody, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET);
        digest = hmac.new(SECRET, request.get_data(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, request.headers["X-Signature"]): abort(401)
    서명을 주지 않는 공급자라면 주소에 임의 토큰을 넣어 비교하고 발신 IP 를 제한하세요. 처리 전에 이벤트 id 로 중복을 걸러 재전송 공격도 막으세요.
  references:
    - CWE-345 Insufficient Verification of Data Authenticity
    - CWE-306 Missing Authentication for Critical Function
    - OWASP API2:2023 Broken Authentication
  can_auto_fix: false
examples:
  language: typescript
  positive:
    - "import { NextResponse } from 'next/server';\nimport { prisma } from '@/lib/prisma';\nexport async function handlePaymentWebhook(request: Request) {\n  const event = await request.json();\n  if (event.type === 'payment.succeeded') {\n    await prisma.order.update({ where: { id: event.orderId }, data: { paid: true } });\n  }\n  return NextResponse.json({ received: true });\n}"
    - "app.post('/api/webhooks/payments', async (req, res) => {\n  const event = req.body;\n  await db.orders.update({ id: event.orderId }, { status: event.status });\n  res.json({ ok: true });\n});"
  negative:
    - "import Stripe from 'stripe';\nexport async function handlePaymentWebhook(request: Request) {\n  const sig = request.headers.get('stripe-signature')!;\n  const event = stripe.webhooks.constructEvent(await request.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!);\n  if (event.type === 'payment_intent.succeeded') await prisma.order.update({ where: { id: event.data.object.id }, data: { paid: true } });\n  return new Response('ok');\n}"
    - "app.post('/api/webhooks/github', async (req, res) => {\n  const expected = 'sha256=' + crypto.createHmac('sha256', SECRET).update(req.rawBody).digest('hex');\n  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(req.headers['x-hub-signature-256'] || ''))) return res.status(401).end();\n  await deployments.create(req.body);\n  res.end();\n});"
    - "app.post('/api/webhooks/log', async (req, res) => {\n  logger.info('webhook received', req.body.type);\n  res.json({ ok: true });\n});"
    - "app.get('/auth/callback', async (req, res) => {\n  const user = await exchangeCode(req.query.code);\n  await users.upsert(user);\n  res.redirect('/');\n});"
---

# 웹훅 진입점이 서명·비밀 검증 없이 요청 본문대로 상태를 바꿉니다 (미확인)

진입점이 **웹훅임**(경로·파일·함수 이름), **본문을 읽음**, **상태를 바꿈**(DB 쓰기·실행·발송) 세 가지가 모두 보이고, 파일 어디에도
검증 흔적이 없을 때만 낸다. "미확인"이라 적는 까닭은 서명 검증이 전역 미들웨어·API 게이트웨이·다른 파일에 있을 수 있어서다 — 그런
배치는 제출물만으로 알 수 없으므로 경고로 두고 사람이 확인한다.

침묵하는 경우: `hmac`·`compare_digest`·`timingSafeEqual`·`constructEvent`·`signature`·`secret`·`token`·`Authorization`·발신 IP 허용
목록 가운데 하나라도 파일에 있으면. 본문을 로그만 하고 상태를 바꾸지 않으면. OAuth 콜백·로그인 경로이면.

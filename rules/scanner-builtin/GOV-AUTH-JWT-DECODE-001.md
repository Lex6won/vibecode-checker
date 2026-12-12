---
id: GOV-AUTH-JWT-DECODE-001
title_ko: 서명을 검증하지 않은 JWT 디코드 결과로 권한을 판단합니다
title_en: Authorization decided from an unverified JWT decode result
status: approved
source_layer: baseline
sources:
  - publisher: OWASP
    document: OWASP API Security Top 10 2023
    item: API2 Broken Authentication
  - publisher: OWASP
    document: JSON Web Token Cheat Sheet
    item: Token signature must be verified before any claim is trusted
cwe: [CWE-347, CWE-287]
severity: high
decision_default: warn
domains: [web-appsec]
languages: [javascript, typescript]
scenarios: [auth, web-app, backend-node]
related_baseline: [GOV-AUTH-JWT-VERIFY-001, CWE-347]
verified_at: 2026-12-12
review_due: 2027-06-12
engines: [trust-boundary]
tests: [tests/test_trust_boundary_wp2.py]
detection:
  # trust-boundary 엔진(설계 20 WP2). `jwt.decode(token)`·`jwtDecode(token)`·`decodeJwt(token)` 의 결과 변수가 같은 함수 안에서
  # 역할·사용자 식별 필드(`role`·`sub`·`userId`·`isAdmin`…)로 분기·조회·신원 배정에 쓰이고, 그 파일 어디에도 `verify`·`jwtVerify`·
  # JWKS 검증이 없을 때. `{ complete: true }` 로 헤더(kid)만 읽거나 결과를 로그에만 쓰면 잡지 않는다. JS/TS 만 — PyJWT 의
  # `jwt.decode` 는 기본이 서명 검증이고, 검증을 끈 호출은 GOV-AUTH-JWT-VERIFY-001 이 확증으로 잡는다.
  patterns: []
  confidence: likely
  category: authentication
  why_it_matters: >-
    `jsonwebtoken` 의 `decode()` 와 `jwt-decode`·`jose.decodeJwt()` 는 서명을 확인하지 않고 내용만 풉니다. 그 값으로 역할이나
    사용자를 정하면 누구나 `{"role":"admin"}` 을 넣은 토큰을 만들어 들어올 수 있습니다. 바이브코딩 코드에서 `verify()` 가
    키 설정 오류로 실패하자 `decode()` 로 바꿔 넘어가는 일이 잦습니다.
  public_sector_impact:
    - 위조 토큰으로 관리자·타인 권한 획득
    - 접속 기록상 정상 로그인처럼 보여 사후 추적 곤란
  safe_fix: |
    권한 판단은 **검증된** 결과로만 하세요.
        const claims = jwt.verify(token, process.env.JWT_KEY, { algorithms: ["HS256"] });
        const { payload } = await jose.jwtVerify(token, JWKS, { issuer, audience });
    `decode()` 는 키 선택을 위해 헤더(`kid`)를 읽는 용도로만 두고, 그 결과를 분기에 쓰지 마세요.
  references:
    - CWE-347 Improper Verification of Cryptographic Signature
    - OWASP API2:2023 Broken Authentication
    - OWASP JSON Web Token Cheat Sheet
  can_auto_fix: false
examples:
  language: javascript
  positive:
    - "const jwt = require('jsonwebtoken');\napp.get('/admin/users', (req, res) => {\n  const token = (req.headers.authorization || '').replace('Bearer ', '');\n  const claims = jwt.decode(token);\n  if (claims && claims.role === 'admin') return res.json(listUsers());\n  res.status(403).end();\n});"
    - "import { jwtDecode } from 'jwt-decode';\nexport function requireAdmin(req, res, next) {\n  const payload = jwtDecode(req.cookies.session);\n  if (payload.isAdmin) return next();\n  return res.status(401).end();\n}"
  negative:
    - "const jwt = require('jsonwebtoken');\napp.get('/admin/users', (req, res) => {\n  const token = (req.headers.authorization || '').replace('Bearer ', '');\n  const claims = jwt.verify(token, process.env.JWT_KEY, { algorithms: ['HS256'] });\n  if (claims.role === 'admin') return res.json(listUsers());\n  res.status(403).end();\n});"
    - "const jwt = require('jsonwebtoken');\nfunction keyFor(token) {\n  const decoded = jwt.decode(token, { complete: true });\n  return keys[decoded.header.kid];\n}\nfunction auth(token) { return jwt.verify(token, keyFor(token)); }"
    - "const jwt = require('jsonwebtoken');\nfunction logToken(token) {\n  const claims = jwt.decode(token);\n  console.log('token for', claims && claims.sub);\n}"
---

# 서명을 검증하지 않은 JWT 디코드 결과로 권한을 판단합니다

`decode` 는 봉투를 여는 것이고 `verify` 는 봉인을 확인하는 것이다. 이 룰은 **열기만 한 봉투의 내용으로 문을 여는** 코드를 찾는다 —
디코드 결과 변수가 같은 함수에서 `role`·`sub`·`userId`·`isAdmin` 류로 분기·조회·`req.user =` 배정에 쓰이는지 본다.

잡지 않는 것: 같은 파일에 `verify`·`jwtVerify`·JWKS 검증이 있으면(헤더만 읽는 정상 용법일 수 있어) 침묵한다. 결과를 로그에만
쓰거나 `.header.kid` 만 읽으면 침묵한다. Python 은 대상이 아니다(PyJWT `decode` 는 기본 검증, 검증 끈 호출은 GOV-AUTH-JWT-VERIFY-001).

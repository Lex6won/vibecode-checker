---
id: GOV-EXTERNAL-PLAINTEXT-001
title_ko: 외부 서버와 암호화하지 않은 통신(http://·ws://)
title_en: Plaintext HTTP/WebSocket call to an external host
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 외부 연계구간 암호화 통신(HTTPS) 적용
cwe: [CWE-319]
severity: medium
decision_default: warn
domains: [misconfig]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [MOIS-49-SEC-05, KISA-PY-SEC-05, KISA-JS-SEC-05]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # JS·TS — fetch·axios·jQuery·got 의 외부 http:// (페이로드 무관). 민감 페이로드가 함께면 KISA-JS-SEC-05(차단)가 대표로 남는다.
    - '(?:\bfetch|\baxios(?:\.(?:get|post|put|patch|delete|request))?|\$\.(?:ajax|get|post)|\bgot(?:\.(?:get|post|put))?)\s*\(\s*[`''\"]http://(?!(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]))[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?!(?:local|internal|lan|intra|corp)\b)[A-Za-z]{2,}(?=[:/`''\"])'
    # WebSocket 평문(ws://) 외부 연결
    - '\bnew\s+WebSocket\s*\(\s*[`''\"]ws://(?!(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]))[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?!(?:local|internal|lan|intra|corp)\b)[A-Za-z]{2,}(?=[:/`''\"])'
    # Python — httpx·aiohttp·세션/클라이언트의 외부 http:// (requests·urllib 는 KISA-PY-SEC-05 가 본다)
    - '(?:\bhttpx\.(?:get|post|put|patch|delete|request|stream)|\b(?:session|client|http_client|sess)\.(?:get|post|put|patch|delete))\s*\(\s*f?[''\"]http://(?!(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]))[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?!(?:local|internal|lan|intra|corp)\b)[A-Za-z]{2,}(?=[:/`''\"])'
  dedup_group: plaintext-transport
  category: misconfig
  why_it_matters: >-
    외부 구간을 http:// 로 통신하면 경로상의 누구나 내용을 보고 바꿀 수 있습니다. 보안성검토 결과는 외부 연계구간에 HTTPS 를 요구합니다.
  public_sector_impact:
    - 연계 데이터 도청·위변조
    - 응답 바꿔치기로 내부망에 악성 데이터 유입
  safe_fix: |
    주소를 https:// 로 바꾸고 인증서 검증을 끄지 마세요. 상대가 HTTPS 를 지원하지 않으면 DMZ 연계서버에서 종단하고 보안담당자와 협의하세요.
  references:
    - CWE-319
    - 국가 망 보안체계 보안 가이드라인
  can_auto_fix: false
examples:
  language: javascript
  positive:
    - 'fetch("http://api.partner.example.com/v1/items")'
    - 'const ws = new WebSocket(''ws://push.example.net/feed'');'
  negative:
    - 'fetch("https://api.partner.example.com/v1/items")'
    - 'fetch("http://localhost:3000/api")'
    - 'fetch("http://10.0.0.5:8080/api")'
    - 'fetch("http://api.corp.internal/v1")'
    - 'fetch("/api/items")'
---

# 외부 서버와 암호화하지 않은 통신(http://·ws://)

JS·TS 의 fetch·axios·jQuery·got·WebSocket, Python 의 httpx·aiohttp 세션이 외부 호스트에 평문(http·ws)으로 붙는 줄을 찾는다. 사설 대역·루프백·사내 접미사는 제외.

---
id: GOV-DEBUG-ENDPOINT-001
title_ko: 운영 코드에 남은 개발·시험용 경로(/debug·/test·/console 등)
title_en: Debug or test endpoint left in application routes
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 개발·시험용 코드, 디버깅 기능 및 불필요한 서비스 제거
cwe: [CWE-489, CWE-215]
severity: medium
decision_default: warn
domains: [misconfig]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [MOIS-49-ENCAP-02, GOV-FLASK-DEBUG-001]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # Flask·FastAPI·Django 류 데코레이터·경로 등록
    - '@\w+(?:\.\w+)*\.(?:route|get|post|put|delete|patch|api_route|websocket)\s*\(\s*[''\"]/(?:_{0,2}debug_{0,2}|test|tests|dev|sample|samples|phpinfo|console|h2-console|shell|exec|eval|actuator/(?:env|heapdump|shutdown|threaddump|configprops))(?:/[^''\"]*)?[''\"]'
    # Express·Koa·Fastify 경로 등록
    - '\b(?:app|router|server|api|fastify)\.(?:get|post|put|delete|patch|all|use|route)\s*\(\s*[`''\"]/(?:_{0,2}debug_{0,2}|test|tests|dev|sample|samples|phpinfo|console|h2-console|shell|exec|eval|actuator/(?:env|heapdump|shutdown|threaddump|configprops))(?:/[^`''\"]*)?[`''\"]'
  dedup_group: debug-exposure
  category: misconfig
  why_it_matters: >-
    개발·시험용 경로는 인증 없이 내부 상태·환경 변수·명령 실행을 노출하는 경우가 많습니다. 보안성검토 결과는 개발·시험용 코드와 디버깅 기능을 운영에서 제거하라고 합니다.
  public_sector_impact:
    - 환경 변수·설정·비밀값 노출
    - 원격 명령 실행 통로
  safe_fix: |
    운영 빌드에서 이 경로를 지우거나, 환경(개발에서만)으로 등록을 감싸고 인증·IP 제한을 두세요.
  references:
    - CWE-489
    - MOIS-49-ENCAP-02
  can_auto_fix: false
examples:
  language: python
  positive:
    - '@app.route("/debug")'
    - '@app.get("/test/echo")'
    - 'app.get(''/console'', handler)'
    - '@router.get("/actuator/env")'
  negative:
    - '@app.route("/devices")'
    - '@app.get("/testimonials")'
    - 'app.get(''/api/users'', handler)'
    - '@app.route("/contest")'
---

# 운영 코드에 남은 개발·시험용 경로(/debug·/test·/console 등)

웹 프레임워크의 경로 등록에서 /debug·/test·/dev·/sample·/console·/shell·/exec·/eval·/phpinfo·/actuator/env 류 경로를 찾는다.

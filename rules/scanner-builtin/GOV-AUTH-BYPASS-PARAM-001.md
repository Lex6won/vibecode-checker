---
id: GOV-AUTH-BYPASS-PARAM-001
title_ko: 요청 값으로 인증을 건너뛰는 숨은 매개변수(bypass·backdoor·skip_auth 등)
title_en: Hidden request parameter that bypasses authentication
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 악성기능 삽입 금지(보안기능 우회) · 접근권한 통제
cwe: [CWE-912, CWE-288]
severity: high
decision_default: warn
domains: [access-control]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [GOV-AUTHZ-ADMIN-POSTURE-001]
verified_at: 2026-12-10
review_due: 2027-06-10
engines: [regex, trust-boundary]
tests: [tests/test_trust_boundary_wp2.py]
detection:
  patterns:
    # 요청 매개변수·헤더·쿠키 이름이 그 자체로 우회를 뜻한다
    - '(?i)(?:request\.(?:args|form|values|headers|cookies|GET|POST|query_params)(?:\.get)?|req\.(?:query|body|headers|cookies|params)|searchParams\.get|params)\s*(?:\(\s*|\[\s*|\.)[''\"]?(?:x-)?(?:bypass(?:[_-]?auth)?|backdoor|skip[_-]?auth|no[_-]?auth|god[_-]?mode|master[_-]?(?:key|pass(?:word)?)|auth[_-]?override|debug[_-]?login|test[_-]?login|letmein|admin[_-]?bypass)\b[''\"]?'
  category: access-control
  why_it_matters: >-
    요청에 특정 값을 넣으면 인증을 건너뛰는 코드는 백도어입니다. 개발 중 편의로 넣었더라도 운영에 남으면 누구나 관리자 기능에 들어갈 수 있습니다.
  public_sector_impact:
    - 인증·권한 우회
    - 관리자 기능 무단 사용
  safe_fix: |
    우회 경로를 지우세요. 시험용 로그인이 필요하면 개발 환경 설정으로만 켜고 운영 빌드에서 빠지게 하세요.
  references:
    - CWE-912
    - CWE-288
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'if request.args.get("bypass") == "1":'
    - 'if (req.query.backdoor === ''on'') next();'
    - 'skip = request.headers.get("X-Skip-Auth")'
  negative:
    - 'if request.args.get("page") == "1":'
    - 'const sort = req.query.sort;'
    - 'mode = request.args.get("debug_view")'
---

# 요청 값으로 인증을 건너뛰는 숨은 매개변수(bypass·backdoor·skip_auth 등)

요청 매개변수·헤더·쿠키 이름이 bypass·backdoor·skip_auth·no_auth·god_mode·master_key·auth_override·debug_login·letmein 류인 줄을 찾는다.

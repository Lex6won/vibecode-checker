---
id: GOV-AUTHZ-STATE-CHANGE-001
title_ko: 상태를 바꾸는 진입점에 인증 검사 근거가 없습니다 (미확인)
title_en: State-changing entry point has no authentication evidence (unverified)
status: approved
source_layer: baseline
sources:
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 제4장 제2절-1 (적절한 인증 없는 중요기능 허용)
  - publisher: OWASP
    document: OWASP ASVS 5.0
    item: V4 Access Control
  - publisher: OWASP
    document: OWASP API Security Top 10 2023
    item: API5 (Broken Function Level Authorization)
cwe: [CWE-306, CWE-862]
severity: high
decision_default: warn
domains: [gov-secure-coding]
languages: [python, javascript, typescript]
scenarios: [web-app]
related_baseline: [MOIS-49-SEC-01, KISA-PY-SEC-02, KISA-JS-SEC-02]
verified_at: 2026-12-12
review_due: 2027-06-12
engines: [authz-posture]
tests: [tests/test_authz_structure_wp1.py]
detection:
  # authz-posture 수집기(프로젝트 단위, 설계 20 WP1). 상태를 바꾸는 진입점(POST·PUT·PATCH·DELETE 라우트 · tRPC mutation ·
  # "use server" 서버 액션 · Nest @Post/@Put/@Patch/@Delete)이 DB 를 쓰는데(ORM·SQL 쓰기 호출) 인증 가드(데코레이터·미들웨어·
  # @UseGuards·protectedProcedure·본문의 검사+거부 분기·전역 훅/미들웨어/APP_GUARD)가 없고, 공개 의도 표식(login·signup·webhook·
  # health·public…)도 일회용 토큰 검증도 없을 때. 관리자·민감 경로는 GOV-AUTHZ-ADMIN-POSTURE-001 이 먼저 맡는다.
  patterns: []
  confidence: likely
  category: access-control
  why_it_matters: >-
    로그인 없이 누구나 부를 수 있는 진입점이 데이터를 바꾸면(비밀번호 재설정·삭제·수정) 그 자체가 원격 무인증 결함입니다.
    개발보안 가이드는 중요 기능에 서버측 인증을 요구합니다. 외부 SSO·프록시가 보호하는 배치는 제출물로 알 수 없으므로
    이 발견은 "근거 없음(미확인)"이며 사람이 확인해야 합니다.
  public_sector_impact:
    - 비밀번호 재설정·회원 정보 수정·게시물 삭제가 로그인 없이 가능
  safe_fix: |
    1. 진입점에 인증 데코레이터·미들웨어·가드(@UseGuards · protectedProcedure · Depends(현재 사용자))를 붙이거나,
       본문 첫 줄에서 세션·토큰을 확인하고 실패 시 401/403 으로 거부하세요.
    2. 의도적으로 공개하는 진입점(회원가입·로그인·웹훅)은 경로·함수 이름에 그 뜻을 적고, 웹훅은 서명을 검증하세요.
    3. 외부 SSO·리버스 프록시가 보호한다면 그 설정을 제출물에 포함하거나 검토 의견에 적으세요 — 이 발견은 "미확인"입니다.
  references:
    - MOIS-49 SEC-01
    - CWE-306 Missing Authentication for Critical Function
    - OWASP API5:2023 Broken Function Level Authorization
  can_auto_fix: false
examples:
  positive:
    - "from flask import Flask, request, jsonify\napp = Flask(__name__)\n@app.route('/api/reset-password', methods=['POST'])\ndef reset_password():\n    user = User.query.get(request.json['user_id'])\n    user.set_password(request.json['new_password'])\n    db.session.commit()\n    return jsonify(ok=True)"
  negative:
    - "from flask import Flask, request, jsonify\napp = Flask(__name__)\n@app.route('/api/reset-password', methods=['POST'])\n@login_required\ndef reset_password():\n    current_user.set_password(request.json['new_password'])\n    db.session.commit()\n    return jsonify(ok=True)"
---

전역 보호(거부 분기가 있는 `before_request` · `app.use(인증 미들웨어)` · Next.js `middleware` · FastAPI `dependencies` · Nest `APP_GUARD`)가
있으면 잡지 않는다. 메일 발송·로그만 하는 POST(DB 쓰기 없음)도 잡지 않는다 — 상태 변경이 입증될 때만.
근거 수준: 기존 자원의 **수정·삭제**(update·delete·destroy·upsert·set_password…)는 likely, 새 레코드 **생성**(create·insert·add·save)만 하면
pattern-only — 익명 접수·댓글·설문처럼 로그인 없는 생성은 공개가 설계인 경우가 흔하다. 파일 객체의 `.save(`·사전의 `.update(` 는 쓰기로 세지 않는다.

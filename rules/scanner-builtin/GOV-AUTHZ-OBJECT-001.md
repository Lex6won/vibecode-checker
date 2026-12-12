---
id: GOV-AUTHZ-OBJECT-001
title_ko: 요청 식별자로 개인 자원을 바로 조회하며 소유 확인 근거가 없습니다 (사람 점검)
title_en: Object fetched by request-supplied id without ownership check evidence (human review)
status: approved
source_layer: baseline
sources:
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 제4장 제2절-2 (부적절한 인가)
  - publisher: OWASP
    document: OWASP API Security Top 10 2023
    item: API1 (Broken Object Level Authorization)
cwe: [CWE-639, CWE-284]
severity: medium
decision_default: warn
domains: [gov-secure-coding]
languages: [python, javascript, typescript]
scenarios: [web-app]
related_baseline: [MOIS-49-SEC-02, KISA-PY-SEC-02, KISA-JS-SEC-02]
verified_at: 2026-12-12
review_due: 2027-06-12
engines: [authz-posture]
tests: [tests/test_authz_structure_wp1.py]
detection:
  # authz-posture 수집기(프로젝트 단위, 설계 20 WP1). 핸들러가 요청의 식별자(경로 매개변수·request.args/json·req.params)로
  # 개인·업무 자원(사용자·주문·문서·파일·메시지·민원…)을 기본키 조회(query.get · findByPk · findUnique …)하면서 같은 핸들러에
  # 요청자 식별(세션·토큰 사용자·owner·user_id 비교)과 인증 가드가 모두 없을 때. 공개 콘텐츠(글·상품·공지)는 보지 않는다.
  # 소유권 모델은 코드만으로 단정할 수 없으므로 **pattern-only** 고정 — 보고서의 '사람 점검' 축이다.
  patterns: []
  confidence: pattern-only
  category: access-control
  why_it_matters: >-
    식별자만 바꿔 다른 사람의 자료를 보거나 고치는 결함(IDOR/BOLA)은 공공 서비스에서 가장 흔한 개인정보 노출 경로입니다.
    자동 점검은 "소유 비교가 보이지 않는다"까지만 말할 수 있고, 그 자원이 정말 개인 자원인지·비교가 다른 계층에 있는지는
    사람이 확인해야 합니다.
  public_sector_impact:
    - 민원·신청·문서 번호만 바꿔 타인의 자료 열람
  safe_fix: |
    1. 조회·수정·삭제 조건에 요청자 식별자를 함께 넣으세요(`filter_by(id=doc_id, owner_id=current_user.id)` ·
       `where: { id, userId: session.user.id }`).
    2. 핸들러에 인증 가드를 붙이고, 공개 자원이면 경로·이름에 그 뜻을 적으세요.
  references:
    - MOIS-49 SEC-02
    - CWE-639 Authorization Bypass Through User-Controlled Key
    - OWASP API1:2023 Broken Object Level Authorization
  can_auto_fix: false
examples:
  positive:
    - "from flask import Flask, jsonify\napp = Flask(__name__)\n@app.route('/api/documents/<int:doc_id>')\ndef get_document(doc_id):\n    doc = Document.query.get(doc_id)\n    return jsonify(doc.to_dict())"
  negative:
    - "from flask import Flask, jsonify\napp = Flask(__name__)\n@app.route('/api/documents/<int:doc_id>')\n@login_required\ndef get_document(doc_id):\n    doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()\n    return jsonify(doc.to_dict())"
---

인증 가드가 있으면(로그인한 사용자끼리의 IDOR 는 소유권 모델 없이 판단할 수 없어) 잡지 않는다. 요청자 식별·소유 비교의 흔적
(`current_user`·`req.user`·`owner`·`user_id ==`…)이 핸들러에 하나라도 있으면 잡지 않는다 — 비교가 맞는지는 사람이 본다.

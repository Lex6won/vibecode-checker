---
id: GOV-PII-PASSPORT-001
title_ko: 여권번호로 보이는 값이 코드에 포함되어 있습니다
title_en: Korean passport number detected next to a passport keyword
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보 보호법
    item: 제24조(고유식별정보의 처리 제한)
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조제2항제2호(여권번호 암호화 저장)
cwe: [CWE-359]
severity: high
decision_default: warn
domains: [privacy-public-sector]
languages: []
scenarios: [data-pipeline, llm-integration, web-app, agent]
related_baseline: [OWASP-LLM-2025-02, MOIS-49-SW-17]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    # 여권번호는 형태만으로는 식별할 수 없다 — 영문 1자 + 숫자 8자(구형, 예 M12345678)나
    # 영문1+숫자3+영문1+숫자4(2021~ 신형, 예 M123A4567)는 주문번호·상품코드와 구분이 안 된다.
    # Presidio 도 이 두 패턴을 점수 0.05·0.1(very weak)로 둔다. 그래서 **같은 줄 앞 60자 안에
    # 여권/passport 낱말이 있을 때만** 본다. 첫 글자는 여권 종류 M(일반)·S(관용)·R(긴급)·O(외교)·D(외교관).
    - '(?i)(?:여권|passport).{0,60}?(?<![A-Za-z0-9])[MSROD]\d{3}[A-Z]\d{4}(?![A-Za-z0-9])'
    - '(?i)(?:여권|passport).{0,60}?(?<![A-Za-z0-9])[MSROD]\d{8}(?![A-Za-z0-9])'
  exclude_patterns:
    # 마스킹·형식 안내의 예시 줄 · 자리표시자
    - '(?i)(?:^|[^가-힣A-Za-z])(?:예|예시|예를 들어|example|sample|e\.g\.)\s*[:：)]|마스킹|masking|placeholder'
    # 문서·폼 안내에 쓰이는 대표 더미 번호(연속·반복 숫자)
    - '(?<![A-Za-z0-9])[MSROD](?:12345678|00000000|11111111|99999999|123A4567)(?![A-Za-z0-9])'
    # 정규식 자체(입력 검증 코드)는 값이 아니다
    - '\\d\{|\[A-Z\]|\[MSROD\]'
  category: privacy-public-sector
  confidence: likely
  why_it_matters: >-
    여권번호는 개인정보 보호법상 고유식별정보이고, 안전성 확보조치 기준 제7조는 저장 시 암호화를 의무로 둡니다.
    코드·로그·프롬프트에 평문 여권번호가 남으면 여행·출입국 민원 시스템의 유출 사고로 이어집니다.
  public_sector_impact:
    - 개인정보 유출
    - 감사 지적
    - 과태료 또는 징계 위험
  safe_fix: 실제 여권번호를 코드에 넣지 말고 더미 값을 쓰세요. 저장이 필요하면 암호화하고, 로그에는 앞 1자와 뒤 2자만 남기세요.
  references:
    - 개인정보 보호법 제24조
    - 개인정보의 안전성 확보조치 기준 제7조
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'passport_no = "M12345679"'
    - 'row = {"여권번호": "M123A4568", "name": "홍길동"}'
    - 'logger.info("passport=%s", "S98765432")'
  negative:
    # 여권 낱말이 없는 같은 형태 — 주문번호·상품코드와 구분 불가라 침묵
    - 'order_id = "M12345679"'
    - 'sku = "D123A4568"'
    # 값이 아니라 변수·입력에서 읽음
    - 'passport_no = request.form.get("passport_no")'
    # 대표 더미·예시
    - 'passport = "M12345678"  # 예시'
    - '# 여권번호 예: M123A4567'
    # 입력 검증 정규식
    - 'PASSPORT_RE = re.compile(r"^[MSROD]\d{8}$")  # passport'
---
# 여권번호로 보이는 값이 코드에 포함되어 있습니다

## 왜 위험한가

여권번호는 개인정보 보호법 제24조의 고유식별정보이고, 안전성 확보조치 기준 제7조제2항은 저장 시 암호화를 요구합니다.

## 어떻게 보나

여권번호 형태(영문 1자 + 숫자 8자, 또는 영문1+숫자3+영문1+숫자4)만으로는 주문번호와 구별할 수 없어, **같은 줄에
"여권"/"passport" 낱말이 함께 있을 때만** 봅니다. 그래서 근거 수준은 '유력'이고 결정은 '검토'입니다. Microsoft Presidio 의
`KrPassportRecognizer` 두 패턴(신형·구형)과 같은 형태를 쓰되, 낱말 동반 조건과 더미·정규식 제외를 더 둡니다(2026-12-12 대조).

## 어떻게 고치나

실제 번호를 지우고 더미 값으로 바꿉니다. 운영 데이터는 암호화해 저장하고 로그에는 마스킹합니다.

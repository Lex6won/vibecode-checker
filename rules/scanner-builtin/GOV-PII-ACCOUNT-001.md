---
id: GOV-PII-ACCOUNT-001
title_ko: 계좌번호로 보이는 값이 코드에 포함되어 있습니다
title_en: Bank account number literal next to an account keyword
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조제2항제6호(계좌번호 암호화 저장)
  - publisher: 개인정보보호위원회
    document: 개인정보 보호법
    item: 제29조(안전조치의무)
cwe: [CWE-359]
severity: medium
decision_default: warn
domains: [privacy-public-sector]
languages: []
scenarios: [data-pipeline, llm-integration, web-app, agent]
related_baseline: [OWASP-LLM-2025-02, MOIS-49-SW-17]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    # 국내 계좌번호는 은행마다 자릿수(10~14)와 묶음이 달라 검증식이 없다. 형태만 보면 주문번호·전표번호와 같다.
    # 그래서 **계좌/account 낱말이 같은 줄에 있고, 값이 따옴표 안의 리터럴**일 때만 본다. 하이픈으로 2~4 묶음(묶음 2~8자리, 카카오뱅크 3333-02-1234567 식 7자리 포함)이거나
    # 하이픈 없는 10~14자리.
    - '(?i)(?:계좌|account[_\s-]?(?:no|num|number)|bank[_\s-]?account|acct[_\s-]?(?:no|num)|iban).{0,40}?["''](?<![\d.])\d{2,8}(?:-\d{2,8}){1,3}(?![\d.])["'']'
    - '(?i)(?:계좌번호|계좌\s*번호|account[_\s-]?(?:no|num|number)|bank[_\s-]?account|acct[_\s-]?(?:no|num)).{0,40}?["''](?<![\d.])\d{10,14}(?![\d.])["'']'
  exclude_patterns:
    # 마스킹·형식 안내의 예시 줄 · 자리표시자
    - '(?i)(?:^|[^가-힣A-Za-z])(?:예|예시|예를 들어|example|sample|e\.g\.)\s*[:：)]|마스킹|masking|placeholder'
    # 대표 더미(반복·연속 숫자) · 마스킹된 값
    - '["''](\d)\1{9,13}["'']|(?<!\d)1234-?5678(?!\d)|(?<!\d)0000-?0000(?!\d)|\*{2,}'
    # 설정 키 이름(계정 식별자)은 계좌가 아니다 — account_id, aws_account_id, 계정
    - '(?i)account[_\s-]?id|계정'
  category: privacy-public-sector
  confidence: pattern-only
  why_it_matters: >-
    계좌번호는 안전성 확보조치 기준 제7조제2항이 저장 시 암호화를 의무로 둔 정보입니다. 보조금·환급·급여 처리 코드와
    테스트 데이터에 실제 계좌가 섞여 Git 이력에 남는 일이 잦습니다. 낱말과 리터럴만 보는 패턴이라 값의 출처를 사람이 확인해야 합니다.
  public_sector_impact:
    - 개인정보 유출
    - 금전 피해 연결 위험
    - 감사 지적
  safe_fix: 실제 계좌번호를 코드에 넣지 말고 더미 값을 쓰세요. 저장이 필요하면 암호화하고, 화면·로그에는 뒤 4자리만 남기세요.
  references:
    - 개인정보의 안전성 확보조치 기준 제7조
    - 개인정보 보호법 제29조
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'account_no = "110-234-567890"'
    - 'row = {"계좌번호": "3333-02-1234561", "bank": "카카오뱅크"}'
    - 'bank_account = "35698765432109"'
  negative:
    # 낱말 없는 같은 형태 — 전표번호와 구분 불가라 침묵
    - 'slip_no = "110-234-567890"'
    # 변수·입력에서 읽음(리터럴 아님)
    - 'account_no = request.form.get("account_no")'
    # 더미·마스킹·예시
    - 'account_no = "1234-5678-9012"'
    - 'account_no = "110-***-567890"'
    - '# 계좌번호 예: 110-234-567890'
    # 계정 식별자
    - 'aws_account_id = "123456789012"'
---
# 계좌번호로 보이는 값이 코드에 포함되어 있습니다

## 왜 위험한가

계좌번호는 안전성 확보조치 기준 제7조제2항 제6호가 저장 시 암호화를 의무로 둔 정보입니다.

## 어떻게 보나

국내 계좌번호는 은행별로 자릿수와 묶음이 달라 검증식이 없습니다. 그래서 **같은 줄에 계좌/account 낱말이 있고 값이 따옴표
안의 숫자 리터럴**일 때만 봅니다. 근거 수준은 '패턴 일치만'이고 결정은 '검토'입니다 — 전표번호·계정 식별자일 수 있으니
값의 출처를 사람이 확인해야 합니다. Presidio 에는 한국 계좌번호 인식기가 없어(2026-12-12 확인) 대조 대상이 없습니다.

## 어떻게 고치나

실제 번호를 지우고 더미 값으로 바꿉니다. 운영 데이터는 암호화해 저장하고 화면·로그에는 뒤 4자리만 남깁니다.

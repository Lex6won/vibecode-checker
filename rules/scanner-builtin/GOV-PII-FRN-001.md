---
id: GOV-PII-FRN-001
title_ko: 외국인등록번호로 보이는 값이 코드에 포함되어 있습니다
title_en: Korean foreigner registration number detected
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보 보호법
    item: 제24조(고유식별정보의 처리 제한)
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조제2항제4호(외국인등록번호 암호화 저장)
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 별표3 보안약점
cwe: [CWE-359]
severity: high
# 주민등록번호(GOV-PII-RRN-001, critical·block)의 형제 룰. 형태·검증식이 같은 구조지만
# 7번째 자리 5~8 과 검증식 상수(13)가 다르고, 실측 사례가 아직 없어 한 단계 아래(high·warn·likely)로 시작한다.
# 실측에서 정탐이 쌓이면 RRN 수준으로 올린다(설계 20 후속 3단계, 2026-12-12).
decision_default: warn
domains: [privacy-public-sector]
languages: []
scenarios: [data-pipeline, llm-integration, web-app, agent]
related_baseline: [OWASP-LLM-2025-02, MOIS-49-SW-17]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    # YYMMDD-[5-8]NNNNNN. 앞 6자리는 날짜여야 한다(RRN 룰과 같은 교훈 — 13자리 정수의 40%가 매치하던 사고).
    # 7번째 자리: 5·6 = 1900년대 외국인 남·여, 7·8 = 2000년대 외국인 남·여(Presidio KrFrnRecognizer 와 같은 범위).
    - '\b\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[5-8]\d{6}\b'
    # 하이픈 없는 형태는 더 긴 숫자열·소수부의 일부를 후보에서 뺀다(RRN 룰 주석 참고) — 검증식까지 요구한다.
    - '(?<![\d.])\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[5-8]\d{6}(?![\d.])'
  exclude_patterns:
    # 마스킹·형식 안내의 예시 줄 — RRN·PHONE 룰과 같은 가드
    - '(?i)(?:^|[^가-힣A-Za-z])(?:예|예시|예를 들어|example|sample|e\.g\.)\s*[:：)]|마스킹|masking|placeholder'
  # 외국인등록번호 검증식: 가중치 2~9,2~5 · mod 11 은 주민등록번호와 같고 상수만 11 → 13 이다
  # ((13 - 합%11) % 10 = 마지막 자리). 하이픈이 있으면 검증기를 적용하지 않는다(RRN 과 같은 이유 — 2020.10 이후
  # 번호에 검증식이 성립한다고 단정할 근거가 없고, 확실하지 않은 규칙을 '탐지 취소' 쪽에 쓰지 않는다).
  validators: [frn_checksum]
  category: privacy-public-sector
  confidence: likely
  why_it_matters: >-
    외국인등록번호는 주민등록번호와 같은 고유식별정보입니다(개인정보 보호법 제24조). 안전성 확보조치 기준 제7조는
    저장 시 암호화를 의무로 두므로, 코드·로그·프롬프트·Git 이력에 평문으로 남는 것 자체가 위반입니다.
  public_sector_impact:
    - 개인정보 유출
    - 감사 지적
    - 과태료 또는 징계 위험
  safe_fix: 실제 외국인등록번호를 코드에 넣지 말고, 테스트에는 비식별 더미 데이터를 사용하세요. 저장할 때는 안전한 암호 알고리즘으로 암호화합니다.
  references:
    - 개인정보 보호법 제24조
    - 개인정보의 안전성 확보조치 기준 제7조
    - OWASP LLM02:2026 Sensitive Information Disclosure
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'frn = "900101-5234567"'
    - 'user = {"name": "John", "alien_no": "051231-8567890"}'
    # 하이픈 없는 형태 — 날짜 유효 + 검증식 통과 ((13 - 합%11)%10)
    - 'query = "SELECT * FROM 외국인 WHERE 등록번호 = 9001015234561"'
  negative:
    # 주민등록번호 범위(7번째 자리 1~4)는 형제 룰이 본다
    - 'rrn = "900101-1234567"'
    # Unix 밀리초 타임스탬프
    - '{"when": 1784654517497, "tag": "0000_init"}'
    # 13자리·날짜 유효·7번째 자리 5 지만 검증식 불일치
    - 'order_no = 9001015234567'
    # 앞 6자리가 날짜가 아님
    - 'seq = 1784722095319'
    # 실수의 소수부
    - '{"ratio": 12.9001015234561}'
    # 예시 줄
    - '# 예: 900101-5******'
---
# 외국인등록번호로 보이는 값이 코드에 포함되어 있습니다

## 왜 위험한가

외국인등록번호는 주민등록번호·여권번호·운전면허번호와 함께 개인정보 보호법이 정한 **고유식별정보**입니다.
안전성 확보조치 기준 제7조제2항은 이 번호를 저장할 때 안전한 암호 알고리즘으로 암호화하도록 의무화합니다.
소스 코드·로그·테스트 데이터·LLM 프롬프트에 평문으로 들어 있으면 Git 이력과 외부 서비스 로그까지 퍼집니다.

## 어떻게 보나

- `YYMMDD-[5-8]NNNNNN` 형태(하이픈)와 하이픈 없는 13자리를 봅니다. 앞 6자리는 실제 날짜여야 합니다.
- 하이픈 없는 값은 검증식까지 통과해야 합니다 — 외국인등록번호의 검증식은 주민등록번호와 가중치·mod 11 이 같고
  상수만 13 입니다. Microsoft Presidio 의 `KrFrnRecognizer` 와 같은 범위·검증식을 쓰며(2026-12-12 대조), 거기서
  없는 "날짜 유효성"과 "숫자열 일부 제외" 가드를 더 둡니다.
- 주민등록번호(7번째 자리 1~4)는 `GOV-PII-RRN-001` 이 봅니다.

## 어떻게 고치나

실제 번호를 코드에서 지우고 더미 값으로 바꿉니다. 저장이 꼭 필요하면 암호화하고, 로그에는 마스킹한 값만 남깁니다.

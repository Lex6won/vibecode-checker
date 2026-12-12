---
id: GOV-PII-DRIVER-LICENSE-001
title_ko: 운전면허번호로 보이는 값이 코드에 포함되어 있습니다
title_en: Korean driver's license number detected next to a license keyword
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보 보호법
    item: 제24조(고유식별정보의 처리 제한)
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조제2항제3호(운전면허번호 암호화 저장)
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
    # 운전면허번호: 지역(2) - 발급연도(2) - 일련(6) - 검증(2) = 12자리. 검증 두 자리의 계산식은 공개돼 있지 않아
    # (Presidio KrDriverLicenseRecognizer 도 지역코드 11~26·28 만 검사, 점수 0.05) 형태만으로는 다른 12자리 번호와
    # 구분할 수 없다. 그래서 **같은 줄 앞 60자 안에 면허/driver 낱말이 있을 때만** 보고, 지역코드 범위를 함께 본다.
    # 하이픈·공백 구분은 선택이지만 네 묶음이 모두 같은 구분자여야 한다(예 11-19-123456-01, 11 19 123456 01, 111912345601).
    - '(?i)(?:운전면허|면허번호|면허\s*번호|driver[''’]?s?[_\s-]?licen[cs]e|licen[cs]e[_\s-]?(?:no|num|number)).{0,60}?(?<![\d.])(?:1[1-9]|2[0-6]|28)([- ]?)\d{2}\1\d{6}\1\d{2}(?![\d.])'
  exclude_patterns:
    # 마스킹·형식 안내의 예시 줄 · 자리표시자
    - '(?i)(?:^|[^가-힣A-Za-z])(?:예|예시|예를 들어|example|sample|e\.g\.)\s*[:：)]|마스킹|masking|placeholder'
    # 대표 더미(연속·반복 숫자)
    - '(?<![\d.])\d{2}[- ]?\d{2}[- ]?(?:123456|000000|111111|999999)[- ]?\d{2}(?![\d.])'
    # 소프트웨어 라이선스 키 문맥(license_key · 라이선스)은 사람 면허가 아니다
    - '(?i)licen[cs]e[_\s-]?key|라이선스|라이센스'
  category: privacy-public-sector
  confidence: likely
  why_it_matters: >-
    운전면허번호는 개인정보 보호법상 고유식별정보이고, 안전성 확보조치 기준 제7조는 저장 시 암호화를 의무로 둡니다.
    차량·주차·교통 민원 코드와 테스트 데이터에 실제 번호가 섞여 들어가기 쉽습니다.
  public_sector_impact:
    - 개인정보 유출
    - 감사 지적
    - 과태료 또는 징계 위험
  safe_fix: 실제 면허번호를 코드에 넣지 말고 더미 값을 쓰세요. 저장이 필요하면 암호화하고, 화면·로그에는 뒤 두 묶음을 마스킹하세요.
  references:
    - 개인정보 보호법 제24조
    - 개인정보의 안전성 확보조치 기준 제7조
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'driver_license = "11-19-234567-01"'
    - 'row = {"운전면허번호": "28-21-345678-12"}'
    - 'license_no = "131923456701"  # driver'
  negative:
    # 낱말 없는 같은 형태 — 다른 12자리 번호와 구분 불가라 침묵
    - 'tracking = "11-19-234567-01"'
    # 지역코드 범위 밖
    - 'driver_license = "99-19-234567-01"'
    # 변수·입력에서 읽음
    - 'driver_license = request.form.get("driver_license")'
    # 대표 더미 · 예시 · 라이선스 키
    - 'driver_license = "11-19-123456-01"'
    - '# 운전면허번호 예: 11-19-234567-01'
    - 'license_key = "11-19-234567-01"'
---
# 운전면허번호로 보이는 값이 코드에 포함되어 있습니다

## 왜 위험한가

운전면허번호는 개인정보 보호법 제24조의 고유식별정보이고, 안전성 확보조치 기준 제7조제2항은 저장 시 암호화를 요구합니다.

## 어떻게 보나

12자리(지역 2·연도 2·일련 6·검증 2) 형태와 지역코드 범위(11~26, 28)를 보되, 검증 두 자리의 계산식이 공개되지 않아
**같은 줄에 면허/driver 낱말이 함께 있을 때만** 봅니다. Microsoft Presidio 의 `KrDriverLicenseRecognizer`(지역코드 검사만,
점수 0.05)와 같은 범위를 쓰며, 낱말 동반 조건·구분자 일관성·더미·라이선스 키 제외를 더 둡니다(2026-12-12 대조).

## 어떻게 고치나

실제 번호를 지우고 더미 값으로 바꿉니다. 운영 데이터는 암호화해 저장하고 화면·로그에는 마스킹합니다.

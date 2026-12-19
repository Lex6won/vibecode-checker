---
id: GOV-PII-LOG-001
title_ko: 개인정보를 로그에 그대로 출력합니다 - 로그 파일·콘솔에 주민번호·연락처가 남습니다
title_en: Personal data written to logs in clear text
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조(개인정보의 암호화) · 제8조(접속기록의 보관 및 점검)
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 암호화되지 않은 중요정보(SEC-05)
  - publisher: 한국인터넷진흥원
    document: Python 시큐어코딩 가이드
    version: 2023년 개정본
    item: 중요정보 평문 저장
  - publisher: 한국인터넷진흥원
    document: JavaScript 시큐어코딩 가이드
    version: 2023년 개정본
    item: 중요정보 평문 저장
cwe: [CWE-532, CWE-359]
severity: high
decision_default: warn
domains: [privacy-public-sector]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, agent]
related_baseline: [MOIS-49-SEC-05, GOV-PII-STORE-001]
verified_at: 2026-12-04
review_due: 2027-06-04
engines: [python-flow, js-flow]
tests: [tests/test_pii_flows_r8.py, tests/test_pii_flows_adv_r8.py]
detection:
  # 흐름 엔진(python-flow · js-flow 의 pii_flows)만 발행합니다.
  patterns: []
  category: privacy-public-sector
  why_it_matters: >-
    로그는 보통 평문 파일로 오래 보관되고, 운영자·개발자·외부 모니터링 도구가 폭넓게 읽습니다.
    `logger.info("가입: %s", phone)`·`console.log(req.body.email)` 처럼 개인정보를 로그에 쓰면 접근 통제가
    느슨한 경로로 개인정보가 복제됩니다. 접속기록에는 정보주체를 식별할 값이 필요하지만 주민번호·
    연락처 원문이 아니라 내부 식별자나 마스킹 값으로 충분합니다.
  public_sector_impact:
    - 로그 파일·모니터링 도구를 통한 개인정보 유출
    - 로그 보관 기간 동안 개인정보가 암호화 없이 잔존
    - 감사 지적(로그 내 개인정보)
  safe_fix: |
    로그에는 내부 식별자(회원번호·요청 ID)나 마스킹 값만 남기세요.
        logger.info("가입 user_id=%s phone=%s", user_id, phone[:3] + "-****-" + phone[-4:])
        console.log("join", { userId, phoneMasked: mask(phone) });
  references:
    - 개인정보의 안전성 확보조치 기준 제7조·제8조
    - MOIS-49-SEC-05
    - CWE-532
  can_auto_fix: false
examples:
  language: python
  positive:
    - |
      import logging
      logger = logging.getLogger(__name__)
      def join(rrn, phone):
          logger.info("가입 rrn=%s phone=%s", rrn, phone)
    - |
      def debug(user):
          print("card:", user.card_no)
  negative:
    - |
      import logging, hashlib
      logger = logging.getLogger(__name__)
      def join(rrn, phone):
          logger.info("가입 rrn=%s phone=%s", hashlib.sha256(rrn.encode()).hexdigest(), phone[-4:])
    - |
      import logging
      logger = logging.getLogger(__name__)
      def join(user_id, phone):
          logger.info("가입 user_id=%s phone_len=%d", user_id, len(phone))
---

## 무엇이 위험한가
로그는 "잠깐 보고 지우는 것"이 아닙니다. 파일로 쌓이고, 중앙 로그 서버로 복제되고, 장애 분석 때 메일로 오갑니다.
그 안에 주민번호·전화번호가 평문으로 있으면 그 모든 경로가 유출 경로가 됩니다.

## 이 룰이 보는 것
- `logging.*`·`logger.*`·`print(...)`·`console.*`·`winston`·`pino` 류 로그 호출의 인자에 개인정보 **이름표가 붙은 값**이
  정화 없이 들어갈 때. 이름 판정과 정화·마스킹 기준은 GOV-PII-STORE-001 과 같습니다.
- `len(phone)`·`phone[-4:]`·`hash(rrn)` 처럼 길이·일부·해시만 남기면 보지 않습니다.

## 조치
로그 문장에서 원문을 빼고 내부 식별자나 마스킹 값으로 바꾸세요. 디버그용 `print(user)` 는 배포 전에 지우세요.

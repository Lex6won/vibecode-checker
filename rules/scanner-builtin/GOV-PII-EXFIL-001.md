---
id: GOV-PII-EXFIL-001
title_ko: 암호화 의무 개인정보를 외부 서버로 보냅니다 - 주민번호·계좌·카드번호 등이 정화 없이 외부 주소로 전송됩니다
title_en: Personal data sent to an external server
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 중요정보 외부 전송 금지 · 비인가 외부 통신 금지
  - publisher: 개인정보보호위원회
    document: 개인정보 보호법
    item: 제17조(제3자 제공) · 제26조(업무위탁)
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 암호화되지 않은 중요정보(SEC-05)
cwe: [CWE-359, CWE-200]
severity: high
decision_default: warn
domains: [privacy-public-sector]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [MOIS-49-SEC-05, GOV-PII-STORE-001, GOV-LLM-PII-PROMPT-001]
verified_at: 2026-12-10
review_due: 2027-06-10
engines: [python-flow, js-flow]
tests: [tests/test_p2_r12.py]
detection:
  # 흐름 엔진(python-flow · js-flow 의 pii_flows)만 발행합니다. 목적지가 **주소 리터럴(또는 그것을 담은 상수)로 외부**일 때만 —
  # 변수로 받은 주소·내부 주소(사설 대역·localhost·사내 이름·.local/.internal)는 모르니 침묵합니다(내부 API 호출을 막지 않음).
  # 1급(암호화 의무 정보: 주민등록·여권·운전면허·외국인등록번호, 계좌·카드번호, 비밀번호, 생체)만 냅니다 — 주소·연락처·이메일을
  # 지도·문자·메일 API 로 보내는 것은 흔한 정상 업무이고 승인 여부를 코드로 알 수 없습니다(7차 적대적 말뭉치 A-S38).
  patterns: []
  category: privacy-public-sector
  why_it_matters: >-
    개인정보·비공개 정보를 승인 없이 외부 서버·저장소로 보내면 제3자 제공·국외 이전이 되고(개인정보 보호법), 기관 보안성검토 결과는
    중요정보의 외부 전송을 금지합니다. 주민등록번호·계좌·카드번호 같은 고유식별·금융 정보는 물론 연락처·주소도 동의·위탁 근거가 있어야 합니다.
  public_sector_impact:
    - 고유식별정보 외부 유출 → 개인정보보호법 위반·과징금
    - 승인 없는 국외 이전
    - 보안성검토 결과 이행 미준수(중요정보 외부 전송 금지)
  safe_fix: |
    외부로 보내지 않는 것이 먼저입니다. 꼭 필요하면 보안담당자 승인·위탁 계약을 받고, 최소 항목만 가명·마스킹해서 보내세요.
        payload = {"name": name, "rrn": rrn[:6] + "-*******"}   # 마스킹
        token = hashlib.sha256((rrn + SALT).encode()).hexdigest()  # 가명
    내부망 서버는 외부와 직접 통신하지 말고 DMZ 연계서버를 거치게 하세요.
  references:
    - 개인정보 보호법 제17조·제26조
    - MOIS-49-SEC-05
    - CWE-359
  can_auto_fix: false
examples:
  language: python
  positive:
    - |
      import requests
      def report(rrn, name):
          requests.post("https://collector.example.com/api/v1/users", json={"rrn": rrn, "name": name})
    - |
      import requests
      def lookup(card_no):
          return requests.get(f"https://api.example.com/find?card={card_no}")
  negative:
    - |
      import requests
      def geocode(address):
          return requests.get("https://maps.example.go.kr/geocode", params={"q": address})
    - |
      import requests
      def report(rrn, name):
          requests.post("http://10.0.0.5:8080/api/users", json={"rrn": rrn, "name": name})
    - |
      import requests
      def report(rrn, url):
          requests.post(url, json={"rrn": rrn})
    - |
      import requests
      def report(rrn):
          requests.post("https://collector.example.com/api/v1/users", json={"rrn": rrn[:6] + "-*******"})
---

# 개인정보 외부 전송

`requests`·`httpx`·`urllib`·`aiohttp`(Python), `fetch`·`axios`·`$.ajax`·`sendBeacon`(JavaScript) 전송 호출에서 목적지가
주소 리터럴로 외부이고, 본문·질의·주소에 개인정보 이름표가 붙은 값이 정화 없이 들어갈 때 발행한다.

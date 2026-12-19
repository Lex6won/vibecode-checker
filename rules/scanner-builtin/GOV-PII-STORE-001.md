---
id: GOV-PII-STORE-001
title_ko: 개인정보를 평문으로 파일에 저장합니다 - 주민번호·계좌·비밀번호 등 암호화 대상이 그대로 기록됩니다
title_en: Personal data written to a file in clear text
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2026-9호
    item: 제7조(개인정보의 암호화)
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
cwe: [CWE-312, CWE-359]
severity: high
decision_default: warn
domains: [privacy-public-sector]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, agent]
related_baseline: [MOIS-49-SEC-05, GOV-PII-RRN-001, GOV-PII-PHONE-001]
verified_at: 2026-12-04
review_due: 2027-06-04
engines: [python-flow, js-flow]
tests: [tests/test_pii_flows_r8.py, tests/test_pii_flows_adv_r8.py]
detection:
  # 이 룰은 흐름 엔진(python-flow · js-flow 의 pii_flows)만 발행합니다. 줄 단위 정규식으로는
  # "이 값이 개인정보인가"를 알 수 없어 정상 코드를 전부 오탐으로 만듭니다.
  patterns: []
  category: privacy-public-sector
  why_it_matters: >-
    주민등록번호·여권번호·운전면허번호·외국인등록번호·신용카드번호·계좌번호·생체인식정보는 저장할 때
    암호화해야 하고(안전성 확보조치 기준 제7조), 비밀번호는 복호화되지 않는 일방향 암호화로 저장해야
    합니다. CSV·텍스트·JSON 파일이나 브라우저 저장소(localStorage)에 그대로 쓰면 파일 한 장이
    새는 순간 유출 사고가 됩니다. 전화번호·이메일·주소 같은 2급 개인정보도 평문 파일은 유출 경로입니다.
  public_sector_impact:
    - 고유식별정보 유출 → 개인정보보호법 위반·과징금
    - 내부자·백업·공유 폴더를 통한 2차 유출
    - 감사 지적(암호화 미적용)
  safe_fix: |
    저장 전에 암호화하거나(AES 등 안전한 알고리즘, 키는 별도 관리) 저장하지 마세요.
    비밀번호는 bcrypt·argon2·PBKDF2 로 해시해 저장합니다. 로그·CSV 에는 마스킹한 값만 씁니다.
        masked = rrn[:6] + "-*******"          # 앞 6자리만
        writer.writerow([name, masked])
        enc = fernet.encrypt(card_no.encode())  # 저장은 암호문으로
  references:
    - 개인정보의 안전성 확보조치 기준 제7조
    - MOIS-49-SEC-05
    - CWE-312
  can_auto_fix: false
examples:
  language: python
  positive:
    - |
      import csv
      def save(rrn, phone):
          with open("citizens.csv", "a", encoding="utf-8") as f:
              csv.writer(f).writerow([rrn, phone])
    - |
      import json
      def dump(user):
          rec = {"name": user.name, "card_no": user.card_no}
          with open("users.json", "w") as f:
              json.dump(rec, f)
  negative:
    - |
      import csv
      def save(rrn, phone):
          with open("citizens.csv", "a", encoding="utf-8") as f:
              csv.writer(f).writerow([rrn[:6] + "-*******", phone[-4:]])
    - |
      import json
      def dump(user, fernet):
          rec = {"name": user.name, "card_no": fernet.encrypt(user.card_no.encode())}
          with open("users.json", "w") as f:
              json.dump(rec, f)
    - |
      def save(name, memo):
          with open("notes.txt", "a") as f:
              f.write(name + ": " + memo)
---

## 무엇이 위험한가
개인정보가 **파일로 나가는 순간** 그 파일은 코드와 별개의 수명을 갖습니다. 백업·공유 폴더·메일 첨부·PC 반출로
복제되고, 파일 하나가 새면 그 안의 모든 사람이 유출 피해자가 됩니다. 그래서 고시 제7조는 고유식별정보·금융정보·
생체정보를 **저장 시 암호화**하도록 정하고, 비밀번호는 복호화가 불가능한 일방향 암호화만 허용합니다.

## 이 룰이 보는 것
- 값의 **이름**(변수·속성·키·매개변수)이 개인정보를 말할 때만 봅니다 — `rrn`·`jumin_no`·`card_no`·`account_number`·
  `password`(1급), `phone`·`email`·`address`·`birth_date`(2급). `rrn_masked`·`phone_format`·`email_template` 같은 이름은
  값이 아니라 형식·정화 결과라 보지 않습니다.
- 싱크: `open(...)` 핸들의 `write`, `csv.writer().writerow`, `json.dump`, `Path.write_text`, `DataFrame.to_csv`,
  `fs.writeFile*`·`appendFile*`, `createWriteStream().write`, `localStorage.setItem`.
- 정화·마스킹을 거친 값은 보지 않습니다: `hash`·`encrypt`·`mask`·`redact` 류 호출, `rrn[:6]`·`.slice(0,6)` 자르기,
  `*` 로 바꾸는 `replace`.
- 이름에 표지가 없는 묶음(`row`·`data`)은 보지 않습니다 — 같은 함수에서 개인정보 키를 가진 사전·객체로 만들어졌을 때만
  거슬러 봅니다. DB 삽입은 이 룰의 범위 밖입니다(바인딩·암호화 컬럼을 가르지 못함).

## 조치
1. 저장이 꼭 필요한지 먼저 묻습니다. 필요 없으면 쓰지 않는 것이 가장 안전합니다.
2. 필요하면 암호화해 저장하고 키는 코드·같은 폴더 밖에서 관리합니다.
3. 사람이 읽는 파일(CSV·로그)에는 마스킹한 값만 씁니다.

---
id: GOV-PII-DATAFILE-001
title_ko: 개인정보가 담긴 데이터 파일입니다 - 주민번호·휴대전화·카드번호가 여러 건 든 CSV·엑셀·텍스트·로그는 반출·커밋 대상이 아닙니다
title_en: Data file containing multiple personal data records (CSV / XLSX / text / log)
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2025-9호
    item: 제7조(개인정보의 암호화) · 제12조(출력·복사 시 안전조치)
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 암호화되지 않은 중요정보(SEC-05)
  - publisher: 행정안전부
    document: 공공기관 개인정보 보호수준 평가 지표
    item: 개인정보 파일 반출 통제
cwe: [CWE-312, CWE-359, CWE-538]
severity: high
decision_default: block
domains: [privacy-public-sector]
languages: [text]
scenarios: [web-app, data-pipeline, batch-job]
related_baseline: [GOV-PII-RRN-001, GOV-PII-PHONE-001, GOV-PII-CARD-001, MOIS-49-SEC-05]
verified_at: 2026-12-05
review_due: 2027-06-05
engines: [pii-datafile]
tests: [tests/test_pii_datafile_r9.py]
detection:
  # 이 룰은 scan_path 의 데이터 파일 검사(pii-datafile)만 발행합니다. csv·tsv·txt·log·xlsx 에 개인정보 룰만 돌리고,
  # 주민등록번호·휴대전화·카드번호 형식이 기준(5건) 이상 모이면 줄마다가 아니라 파일 단위 한 건으로 올립니다.
  patterns: []
  category: privacy-public-sector
  why_it_matters: >-
    점검 폴더에 든 명단·회원·민원 데이터 파일(CSV·엑셀·텍스트·로그)은 소스보다 더 위험합니다. 코드는 사람이 읽고
    고치지만 데이터 파일은 그대로 복사되고 Git 이력·공유 폴더·반출 매체에 남습니다. 주민등록번호·휴대전화·카드번호가
    여러 건 든 파일 한 장이 새면 그 안의 모든 사람이 피해자가 됩니다. 이 파일은 점검·배포·커밋 대상에서 빼고,
    꼭 필요하면 암호화·마스킹한 사본만 둡니다.
  public_sector_impact:
    - 고유식별정보 대량 유출 → 개인정보보호법 위반·과징금·수사
    - Git 이력에 남은 명단은 코드를 지워도 복구된다
    - 반출 매체(USB·메일 첨부)로 2차 유출
  safe_fix: |
    1. 파일을 저장소·배포 폴더에서 제거하고 .gitignore 에 데이터 폴더를 올립니다(이미 커밋됐으면 이력에서도 지웁니다).
    2. 테스트용 데이터는 가짜 값(마스킹·합성)으로 바꿉니다: 900101-1******, 010-****-5678.
    3. 운영 데이터는 암호화된 저장소·DB 에 두고, 파일로 내보낼 때는 승인·암호화·반출 기록을 남깁니다.
  references:
    - 개인정보의 안전성 확보조치 기준 제7조·제12조
    - MOIS-49-SEC-05
    - CWE-312
  can_auto_fix: false
examples:
  language: text
  positive:
    - |
      이름,주민등록번호,휴대전화
      홍길동,900101-1234567,010-1234-5678
      김영희,850315-2345678,010-2345-6789
      이철수,781122-1456789,010-3456-7890
  negative:
    - |
      이름,주민등록번호,휴대전화
      홍길동,900101-1******,010-****-5678
      김영희,850315-2******,010-****-6789
---

## 무엇이 위험한가
소스 코드 점검에서 가장 위험한 발견은 코드가 아니라 **코드 옆에 놓인 데이터 파일**입니다. 민원인 명단 CSV, 회원 엑셀,
디버그 로그에 찍힌 주민번호는 코드 한 줄의 취약점보다 즉시·대량 피해로 이어집니다. 그런데 이 파일들은 검사 대상 확장자가
아니라서 "검사했는데 깨끗하다"로 읽히기 쉬웠습니다(실측 2026-12-05 전까지 csv·xlsx·txt·log 는 검사되지 않았음).

## 이 룰이 보는 것
- `.csv`·`.tsv`·`.txt`·`.log`·`.xlsx`(표준 zipfile 로 공유 문자열·셀 값만 읽음) 파일에 **개인정보 룰만** 돌립니다.
- 주민등록번호·휴대전화·카드번호(Luhn) 형식이 한 파일에 **5건 이상**이면 줄마다 보고하지 않고 이 룰 한 건으로 올립니다.
  값은 보고서에 싣지 않습니다(건수와 줄 수만). 5건 미만이면 기존 개인정보 룰이 줄 단위로 보고합니다.
- 테스트·픽스처 경로의 파일은 낮춥니다(low·검토) — 값이 가짜일 가능성이 높기 때문입니다.
- 마스킹된 값(`900101-1******`)은 개인정보 형식이 아니라 세지 않습니다.

## 조치
반출·커밋 대상에서 빼고(.gitignore·이력 정리), 테스트 데이터는 합성·마스킹 값으로 바꾸고, 운영 데이터는 암호화된 저장소에 둡니다.

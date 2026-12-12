---
id: GOV-PII-ORGPATTERN-001
title_ko: 기관이 정한 개인정보·식별자 패턴이 발견됐습니다 - 사번·민원번호 등 기관 패턴 파일(--pii-patterns)에 등록된 형식
title_en: Institution-defined personal data / identifier pattern matched (--pii-patterns)
status: approved
source_layer: baseline
sources:
  - publisher: 개인정보보호위원회
    document: 개인정보의 안전성 확보조치 기준
    version: 고시 제2025-9호
    item: 제7조(개인정보의 암호화)
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 암호화되지 않은 중요정보(SEC-05)
cwe: [CWE-312, CWE-359]
severity: medium
decision_default: warn
domains: [privacy-public-sector]
languages: [text, python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, agent]
related_baseline: [GOV-PII-RRN-001, GOV-PII-DATAFILE-001]
verified_at: 2026-12-05
review_due: 2027-06-05
engines: [org-pii-patterns]
tests: [tests/test_pii_datafile_r9.py]
detection:
  # 이 룰은 scan_path 가 `--pii-patterns <yaml>` 로 받은 기관 패턴(이름·정규식·등급·검증기)으로만 발행합니다.
  # 패턴은 기관 파일에 있어 룰셋 지문에 들어가지 않습니다 — 보고서가 "기관 패턴 N건 적용"으로 밝힙니다.
  patterns: []
  category: privacy-public-sector
  why_it_matters: >-
    주민등록번호·휴대전화처럼 모든 기관에 공통인 형식 밖에도, 기관마다 사번·민원 접수번호·내부 식별번호·보안 등급 표기처럼
    유출되면 안 되는 형식이 있습니다. 공통 룰은 그것을 모릅니다. 기관 보안담당자가 패턴 파일에 적어 두면 같은 검사에서
    함께 찾습니다. 등급(severity)은 기관이 패턴마다 정합니다.
  public_sector_impact:
    - 기관 고유 식별자(사번·민원번호)로 개인을 재식별
    - 내부 시스템 식별 정보의 외부 노출
  safe_fix: |
    값을 코드·데이터 파일에서 제거하고, 필요하면 마스킹·암호화합니다. 패턴 파일 예:
        name: 기관 개인정보 패턴 v1
        patterns:
          - { name: 사번, regex: '\bGG-\d{7}\b', severity: medium }
          - { name: 민원접수번호, regex: '\b\d{4}-\d{6}-\d{2}\b', severity: low }
  references:
    - 개인정보의 안전성 확보조치 기준 제7조
    - MOIS-49-SEC-05
  can_auto_fix: false
examples:
  language: text
  positive:
    - "담당자 사번 GG-2026001 — 민원 2026-000123-01 처리"
  negative:
    - "담당자 사번 GG-******* — 민원 ****-******-** 처리"
---

## 이 룰이 보는 것
`gvskb scan <경로> --pii-patterns 기관패턴.yaml` 로 준 패턴을 검사 대상 **모든 텍스트 파일**(소스·데이터 파일)에
줄 단위로 대조합니다. 패턴마다 `name`(필수)·`regex`(필수)·`severity`(low|medium|high|critical, 기본 medium)·
`validator`(선택, 체커 내장 검증기 이름 — 예: luhn)를 적습니다. 틀린 정규식·모르는 검증기는 건너뛰고 보고서 「검토 범위」에
무시된 건수를 적습니다. 한 파일에서 최대 50건까지만 보고합니다.

## 왜 룰셋 지문에 넣지 않나
룰셋 지문은 "같은 판정 기준으로 검사했는가"를 기관 간에 비교하는 값입니다. 기관 패턴은 기관마다 다르므로 지문에 섞이면
비교가 깨집니다. 대신 보고서가 어떤 패턴 파일(이름)을 몇 건 적용했는지 밝힙니다.

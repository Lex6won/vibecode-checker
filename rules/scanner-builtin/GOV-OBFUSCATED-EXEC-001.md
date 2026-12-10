---
id: GOV-OBFUSCATED-EXEC-001
title_ko: 인코딩·압축으로 감춘 코드를 실행합니다(Python exec·eval + base64·zlib·marshal)
title_en: Execution of encoded or compressed code (Python)
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 악성기능 삽입 금지 — 악성코드·백도어·보안기능 우회 기능의 생성·삽입·은닉 금지
cwe: [CWE-506, CWE-95]
severity: critical
decision_default: block
domains: [hidden-code]
languages: [python]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [GOV-CODE-EXEC-001, KISA-PY-INPUT-02]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # exec·eval 안에서 바로 디코드·압축 해제·역직렬화
    - '\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.(?:b64decode|b32decode|b85decode|a85decode|urlsafe_b64decode|decodebytes)|zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex|binascii\.(?:a2b_base64|unhexlify)|__import__\s*\(\s*[''\"](?:base64|zlib|marshal|codecs|binascii)[''\"]\s*\))'
    # chr() 로 문자열을 조립해 실행
    - '\b(?:exec|eval)\s*\(\s*[''\"]{2}\.join\s*\(\s*(?:map\s*\(\s*)?chr\b'
  dedup_group: py-code-exec
  # 구문 자체가 증거다(입력 출처와 무관) — '패턴 일치만이면 차단하지 않는다' 근거 정책의 대상이 아니다.
  confidence: confirmed
  category: hidden-code
  why_it_matters: >-
    인코딩·압축으로 감춘 코드를 실행하는 것은 악성코드·백도어가 정적 검사를 피하는 전형적인 방법입니다. 보안성검토 결과는 악성기능의 생성·삽입·은닉을 금지합니다. 정상 업무 코드가 이렇게 할 이유는 거의 없습니다.
  public_sector_impact:
    - 백도어·정보탈취 코드 은닉
    - 공급망 악성코드(설치 시 실행)
  safe_fix: |
    감춘 코드를 실행하지 마세요. 필요한 기능은 평문 소스로 두고 검토를 받으세요. 출처를 모르는 코드면 제거하고 보안담당자에게 알리세요.
  references:
    - CWE-506
    - CWE-95
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'exec(base64.b64decode(payload))'
    - 'exec(zlib.decompress(base64.b64decode(blob)))'
    - 'eval(marshal.loads(data))'
    - 'exec(''''.join(chr(c) for c in codes))'
  negative:
    - 'data = base64.b64decode(payload)'
    - 'exec(open(''setup_helpers.py'').read())'
    - 'result = eval(expr, {''__builtins__'': {}})'
---

# 인코딩·압축으로 감춘 코드를 실행합니다(Python exec·eval + base64·zlib·marshal)

exec·eval 의 인자가 곧바로 base64·zlib·gzip·bz2·lzma 해제, marshal 역직렬화, hex·rot13 디코드, chr 조립인 줄을 찾는다.

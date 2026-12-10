---
id: GOV-OBFUSCATED-EXEC-002
title_ko: 인코딩으로 감춘 코드를 실행합니다(JS eval·Function + atob·Buffer·fromCharCode)
title_en: Execution of encoded code (JavaScript)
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
languages: [javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [KISA-JS-INPUT-02]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # eval·Function·setTimeout·setInterval 안에서 바로 디코드
    - '\b(?:eval|Function|setTimeout|setInterval)\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\([^)]*[''\"](?:base64|hex)[''\"]\s*\)\s*\.toString|String\.fromCharCode\s*\(|unescape\s*\(|decodeURIComponent\s*\(\s*escape\s*\()'
    # new Function 에 디코드 결과
    - '\bnew\s+Function\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\(|String\.fromCharCode\s*\()'
  dedup_group: js-code-exec
  # 구문 자체가 증거다(입력 출처와 무관) — '패턴 일치만이면 차단하지 않는다' 근거 정책의 대상이 아니다.
  confidence: confirmed
  category: hidden-code
  why_it_matters: >-
    인코딩·압축으로 감춘 코드를 실행하는 것은 악성코드·백도어가 정적 검사를 피하는 전형적인 방법입니다. 보안성검토 결과는 악성기능의 생성·삽입·은닉을 금지합니다. 정상 업무 코드가 이렇게 할 이유는 거의 없습니다.
  public_sector_impact:
    - 백도어·정보탈취 코드 은닉
    - 브라우저·서버 원격 코드 실행
  safe_fix: |
    감춘 코드를 실행하지 마세요. 출처를 모르는 코드면 제거하고 보안담당자에게 알리세요.
  references:
    - CWE-506
    - CWE-95
  can_auto_fix: false
examples:
  language: javascript
  positive:
    - 'eval(atob(payload));'
    - 'new Function(Buffer.from(code, ''base64'').toString())();'
    - 'eval(Buffer.from(blob, ''base64'').toString(''utf8''));'
    - 'setTimeout(String.fromCharCode(97,108,101,114,116), 10);'
  negative:
    - 'const text = atob(payload);'
    - 'eval(expr);'
    - 'JSON.parse(Buffer.from(b, ''base64'').toString());'
---

# 인코딩으로 감춘 코드를 실행합니다(JS eval·Function + atob·Buffer·fromCharCode)

eval·Function·setTimeout·setInterval 의 인자가 곧바로 atob·Buffer.from(…,'base64').toString·String.fromCharCode·unescape 인 줄을 찾는다.

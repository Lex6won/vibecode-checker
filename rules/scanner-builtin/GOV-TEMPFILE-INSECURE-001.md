---
id: GOV-TEMPFILE-INSECURE-001
title_ko: 예측 가능한 임시 파일(mktemp·/tmp 고정 이름)에 업무자료를 씁니다
title_en: Insecure temporary file (mktemp or fixed /tmp path)
status: approved
source_layer: baseline
sources:
  - publisher: 기관 보안성검토 결과
    document: AI활용 프로그램 개발 보안성검토 결과
    item: 생성문서·참고자료·일정정보 및 임시파일의 비인가 접근 및 정보유출 방지
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: 안전하지 않은 임시 파일 사용
cwe: [CWE-377, CWE-379]
severity: medium
decision_default: warn
domains: [gov-secure-coding]
languages: [python, javascript, typescript]
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [MOIS-49-TIME-01, KISA-PY-SEC-03]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # tempfile.mktemp 는 이름만 돌려주고 파일을 만들지 않는다 — 그 사이에 다른 사용자가 같은 이름을 선점할 수 있다(경쟁 조건).
    - '\btempfile\.mktemp\s*\('
    # 공유 임시 폴더의 **고정 이름**에 쓰기 — 같은 서버의 다른 계정이 읽거나 미리 만들어 둔 링크로 바꿔칠 수 있다.
    #   이름에 보간(`{uuid}`·`${id}`)이 있으면 예측할 수 없으니 뺀다.
    - '\bopen\s*\(\s*f?[''"](?:/tmp|/var/tmp|/dev/shm)/[^''"{}\s]+[''"]\s*,\s*[''"][wax]'
    - '\bfs\.(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream)\s*\(\s*[`''"](?:/tmp|/var/tmp|/dev/shm)/[^`''"$\{\}\s]+[`''"]'
  exclude_patterns: []
  category: gov-secure-coding
  why_it_matters: >-
    공유 임시 폴더의 예측 가능한 이름에 생성 문서·내려받은 자료를 쓰면 같은 서버의 다른 계정이 내용을 읽거나, 미리 만들어 둔 링크로
    다른 파일을 덮어쓰게 할 수 있습니다. 보안성검토 결과는 생성문서·임시파일의 비인가 접근과 정보유출 방지를 요구합니다.
  public_sector_impact:
    - 생성 문서·업무자료 유출
    - 임시 파일 바꿔치기로 파일 덮어쓰기
  safe_fix: |
    tempfile.NamedTemporaryFile(delete=True) · tempfile.mkstemp() · tempfile.TemporaryDirectory() 를 쓰세요(이름이 예측되지 않고 권한이 제한됨).
    Node 는 fs.mkdtemp(path.join(os.tmpdir(), "app-")) 로 전용 폴더를 만들고, 다 쓰면 지우세요.
  references:
    - CWE-377
    - MOIS-49-TIME-01
  can_auto_fix: false
examples:
  language: python
  positive:
    - "path = tempfile.mktemp(suffix='.xlsx')"
    - "with open('/tmp/report.xlsx', 'wb') as f:"
  negative:
    - "with tempfile.NamedTemporaryFile(suffix='.xlsx') as f:"
    - "fd, path = tempfile.mkstemp()"
    - "with open(f'/tmp/{uuid.uuid4()}.xlsx', 'wb') as f:"
    - "with open('/tmp/report.xlsx', 'rb') as f:"
---

# 안전하지 않은 임시 파일

`tempfile.mktemp()` 와, 공유 임시 폴더(`/tmp`·`/var/tmp`·`/dev/shm`)의 **고정 이름**에 쓰는 줄을 찾는다(읽기는 제외, 이름에 보간이 있으면 제외).

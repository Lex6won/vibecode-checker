---
id: GOV-SECRET-APIKEY-001
title_ko: API 키 또는 비밀번호로 보이는 값이 코드에 포함되어 있습니다
title_en: Secret or API key detected
status: approved
source_layer: baseline
sources:
  - publisher: NIST
    document: SP 800-218 SSDF
  - publisher: OWASP
    document: OWASP ASVS 5.0
    item: V6 Authentication and Session Management
cwe: [CWE-798]
severity: critical
decision_default: block
domains: [secret-scanning]
# 언어를 제한하지 않는다. 노출 위험은 **언어를 가리지 않는다** — 주민등록번호는
# Go 로 적으나 Rust 로 적으나 주민등록번호다. 예전에는 여기에 목록이 있었고,
# 그 목록에 typescript 가 없어 `.ts`/`.tsx` 에서 이 룰이 **한 번도 돌지 않았다**
# (실측 2026-08-09). 공공 웹앱의 주력이 TypeScript 다. GOV-PII-PHONE-001 에서
# 같은 구멍을 고쳤는데 형제 룰 셋에 그대로 남아 있었다.
languages: []
scenarios: [llm-integration, web-app, data-pipeline, agent]
related_baseline: [OWASP-LLM-2025-02]
verified_at: 2026-05-31
review_due: 2026-11-30
detection:
  patterns:
    # 이름 뒤에 한 마디가 더 붙는 형태(SECRET_KEY, JWT_SECRET_KEY)도 받는다.
    # 예전 패턴은 키워드 바로 뒤에 `[:=]` 를 요구해 Django 의 SECRET_KEY —
    # 파이썬 웹앱에서 가장 흔히 하드코딩되는 시크릿 — 를 통째로 놓쳤다.
    #
    # 뒷마디는 **아무 단어나 받지 않는다.** 처음엔 `[_-][A-Za-z]+` 로 열었다가
    # `token_endpoint`(URL) · `secret_name`(이름) · `password_hint`(안내문) ·
    # `api_key_header`(헤더명) 가 전부 걸렸다 — 시크릿을 *가리키는* 이름이지
    # 시크릿을 *담은* 이름이 아니다. 이름 전체가 여전히 "비밀값"을 뜻하는
    # 단어만 허용한다.
    #
    # 값이 명백한 플레이스홀더(YOUR_KEY_HERE, XXXX…, <your-token>, CHANGEME, 예시 등)면
    # 실제 시크릿이 아니므로 부정 전방탐색으로 제외한다. 실제 키 값에는 이 토큰들이
    # 사실상 나타나지 않으므로 미탐 위험은 무시할 수 있다.
    #
    # `${VAR}` · `{{ var }}` · `%VAR%` 도 같은 부류다 — 오히려 **비밀값을 코드에
    # 두지 않았다는 증거**인데, 실측에서 `DB_PASSWORD = "${DB_PASSWORD}"` 가
    # '치명·차단'으로 잡혀 모범 사례를 막고 있었다. `%VAR%` 는 **대문자만**
    # 받는다: 소문자까지 열면 `pa%ss%word` 같은 실제 비밀번호가 미탐이 된다.
    # 이때 `(?-i:...)` 로 대소문자 구분을 되살려야 한다 — 패턴 앞의 `(?i)` 가
    # 전역이라 그냥 `[A-Z_]` 로 쓰면 소문자까지 먹어 실제로 미탐이 났다(실측).
    # 맨몸 `$VAR` 는 제외하지 않는다 — 실제 비밀번호에 흔한 문자라 미탐 위험이 크다.
    #
    # 두 번째 전방탐색은 *테스트 픽스처*를 제외한다. test-only-key·join_new 처럼
    # 구분자로 끊긴 자리에 test/dummy/fake/mock/sample 등이 오는 값은 가짜다.
    # 구분자를 요구하므로 latest·contest 같은 단어에는 걸리지 않는다.
    #
    # 키 이름을 감싼 **마크다운 강조**를 통과시킨다. AI 코딩 도구는 주석과
    # 인수인계 문서에 `**password** = 값` 처럼 쓰는데, 강조 하나 때문에
    # `키워드 다음 구분자` 모양이 깨져 **다섯 가지 형태가 통째로 미탐**이었다
    # (실측: 주석·.env·.properties·YAML·따옴표 대입 전부). 강조를 떼면 전부
    # 잡히던 것들이라, 새 탐지 영역을 여는 것이 아니라 같은 것을 마저 보는 것이다.
    #
    # `(\*\*)?` 로 열고 `(?(1)\*\*)` 로 **짝이 맞을 때만** 닫는다. 그냥
    # `\*{0,2}` 로 열어 두면 파이썬 거듭제곱 대입 연산자 `password **= …` 가
    # 걸린다 — 짝을 강제하면 그 자리는 애초에 후보가 되지 않는다.
    - '(?i)(\*\*)?(api[_-]?key|secret|password|passwd|token)(?:[_-](?:key|token|secret|password|passwd|pwd|pass))?(?(1)\*\*)["'']?\s*[:=]\s*["''](?![^"'']*(?:YOUR[_-]|[_-]HERE|X{6,}|CHANGE[_-]?ME|PLACEHOLDER|<[A-Za-z]|\*\*\*|\$\{|\{\{|(?-i:%[A-Z_][A-Z0-9_]*%)|예시|여기))(?!(?:[^"'']*[_\-.])?(?:test|dummy|fake|mock|sample|example|fixture|stub|foo|bar|old|new)(?:[_\-.]|["'']))[^"'']{8,}["'']'
    # 한정어가 앞에 붙은 키 이름 — `AWS_SECRET_ACCESS_KEY`·`PRIVATE_KEY`·`ENCRYPTION_KEY`·
    # `signingKey`·`MASTER_KEY`·`SESSION_SECRET`. 첫 패턴은 키워드 **바로 뒤**에 `[:=]` 를
    # 요구해 이 모양이 전부 미탐이었다(전면 점검 2026-10-13 §3-4: 전부 0건). 한정어 목록을
    # 닫아 두는 이유: `*_key` 전부를 받으면 `cache_key`·`sort_key`·`primary_key` 가 걸린다.
    # 플레이스홀더·픽스처 가드는 첫 패턴과 같다. 값은 숫자·기호·대소문자 혼합 중 하나를 가져야 한다 —
    # `SESSION_KEY = "admin_authenticated"` 처럼 소문자 낱말뿐인 값은 sessionStorage 키 **이름**이다(실측 2026-10-15). 키 이름 뒤의 `"'` 는 JSON(`"password": "…"`) —
    # 따옴표 때문에 `[:=]` 가 바로 못 와 JSON 설정 파일의 비밀값이 전부 미탐이었다(31차 실측).
    - '(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]+[_-])*(?:private|signing|sign|encryption|encrypt|secret[_-]?access|access|session|master|client|service|app|auth|api|aws|azure|gcp|jwt|hmac|webhook|bot|oauth)[_-]?(?:key|secret|token|password|passwd)(?:[_-]?(?:id|secret|key|token))?["'']?\s*[:=]\s*["''](?=[^"'']*\d|[^"'']*[^\w\s"'']|(?=[^"'']*(?-i:[a-z]))[^"'']*(?-i:[A-Z]))(?![^"'']*(?:YOUR[_-]|[_-]HERE|X{6,}|CHANGE[_-]?ME|PLACEHOLDER|<[A-Za-z]|\*\*\*|\$\{|\{\{|(?-i:%[A-Z_][A-Z0-9_]*%)|예시|여기))(?!(?:[^"'']*[_\-.])?(?:test|dummy|fake|mock|sample|example|fixture|stub|foo|bar|old|new)(?:[_\-.]|["'']))[^"'']{8,}["'']'
    # ── 벤더 접두사 토큰은 전부 **좌측 경계**를 건다 ──
    # 접두사 패턴에 경계가 없으면 단어 중간에서 시작한다: `ai-risk-management-
    # framework`(NIST 공개 URL)에서 ri 뒤의 sk- 이하가 정확히 20자라
    # 제품 설정 파일이 치명·차단으로 올라왔다(실측 2026-08-29). `desk-`·`task-`·
    # `mask_token…`·`NAKIA…`·`laughp_…` 도 같은 결함. `\b` 대신 lookbehind 를
    # 쓰는 이유: `_sk-…` 처럼 식별자 끝에 붙으면 `\b` 는 통과시킨다. `sk-` 는
    # URL 경로 조각(`/risk-…`, `example.sk-…`)까지 막으려고 `/`·`.` 도 넣는다.
    # `Bearer sk-…`·`="sk-…"`·`=sk-…`(.env)·`?key=sk-…`·`{"key":"sk-…"}` 는
    # 전부 계속 잡힌다(회귀 테스트).
    - '(?<![A-Za-z0-9_\-/.])sk-[A-Za-z0-9_-]{20,}'
    # sk_<벤더>_<본문> 형태 — Stripe(sk_live_·sk_test_), 기관 발급 키 등.
    # `sk_` 만으로는 잡지 않는다: 하이픈과 달리 언더스코어는 식별자에 흔해
    # sk_some_long_variable_name 같은 정상 코드가 오탐이 된다. 그래서
    #   ① 벤더 구절(sk_xxx_)을 요구하고
    #   ② 본문에 숫자나 대문자가 최소 1개 있을 것을 요구한다(전부 소문자면
    #      키가 아니라 식별자일 가능성이 높다. 32자 난수 키가 숫자·대문자를
    #      하나도 안 가질 확률은 무시할 수준).
    - '(?<![A-Za-z0-9_\-])sk_[A-Za-z0-9]{2,}_(?=[A-Za-z0-9]*[0-9A-Z])[A-Za-z0-9]{16,}'
    - '(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])'
    # ── 벤더 접두사 토큰 ──
    # 접두사가 곧 신원이라 **오탐이 구조적으로 거의 없다**. 값 이름을 보지
    # 않으므로 `headers: {Authorization: "Bearer ghp_..."}` 처럼 변수명 없이
    # 문자열로만 박힌 자리도 잡는다 — 실측(2026-08-08)에서 GitHub 토큰이
    # 통째로 미탐이었고, 이는 실제 유출 사고 유형 1위다.
    # 자릿수를 함께 요구해 `ghp_something` 같은 평범한 식별자와 가른다.
    - '(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}'
    - '(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{60,}'
    - '(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}'
    - '(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}'
    - '(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9])dop_v1_[a-f0-9]{64}'
    - '(?<![A-Za-z0-9])SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}'
    # (삭제 2026-08-29) PEM 개인키 블록은 GOV-SECRET-PRIVATEKEY-001 이 더 넓게
    # (ENCRYPTED·PuTTY 포함) 잡는다 — 같은 줄 2건이 9곳 있었다.
  # 값이 키 이름 그 자체면 변수 참조지 비밀값이 아니다 — TypeScript 로 룰을
  # 열자 객체 리터럴 `access_token: accessToken` 이 차단으로 올라왔다.
  # 실제 비밀값이 자기 키 이름과 같을 수는 없어 진짜를 가릴 위험이 없다.
  exclude_patterns:
    # 벤더 접두사 토큰의 **자리표시자** — `sk-ant-api03-XXXX…AA`·`ghp_XXXXXXXX…` 처럼 뒷부분을 X 로 채운 형식 설명은 값이 아니다.
    # 낱말형 패턴은 전방탐색으로 X{6,} 을 이미 빼지만 접두사 패턴은 값만 보므로 빠져 있었다(비밀값 말뭉치 n01, 2026-12-12).
    # 실제 키에 X 가 8개 연달아 올 확률은 무시할 수준이라 미탐 위험은 없다.
    - 'X{8,}'
    # 값이 한글 낱말을 담은 화면 문구 — i18n 사전·안내문(`"password": "비밀번호를 입력하세요"`). 실측 2026-12-10 탐침에서 차단으로 올라왔다.
    # 한글 두 글자 이상이 값 안에 있으면 뺀다(키보드로 치는 실제 비밀번호에 한글 음절이 연달아 들어갈 일은 드물다).
    - '(?i)(?:api[_-]?key|secret|password|passwd|pwd|token)["'']?\s*[:=]\s*["''][^"'']*[가-힣]{2,}[^"'']*["'']'
    # 문자열 **연결**의 사이 조각 — `"Server=" + host + ";Password=" + pwd + ";"` 에서 `Password="` 뒤 ` + pwd + ` 가 따옴표 값처럼 읽혔다
    # (2026-12-10 적대적 탐침). 값이 `+` 로 시작하면 리터럴이 끝나고 변수가 이어지는 것이다.
    - '(?i)(?:api[_-]?key|secret|password|passwd|pwd|token)["'']?\s*[:=]\s*["'']\s*\+\s*[A-Za-z_$]'
    # 저장소·쿠키·헤더의 **키 이름** 상수 — `TOKEN_KEY = 'nyh_admin_session_v1'`·`SESSION_KEY = "admin_authenticated"`.
    # 값이 식별자 모양(소문자·숫자·밑줄·점)이면 비밀이 아니라 이름이다(실측 2026-10-15 챗봇).
    - '(?i)\b(?:session|token|storage|cookie|cache|local|header|query|param|field|column|redis|setting|config|state)[_-]?key\s*[:=]\s*["''][a-z][a-z0-9_.:-]*["'']'
  validators: [not_self_named_value]
  # 같은 코드를 다른 각도로 보는 룰과 한 묶음(KISA-PY-SEC-06, KISA-JS-SEC-06). 같은 줄에 함께 걸리면
  # 가장 확실한 엔진의 발견 하나만 남고 나머지는 also_matched 로 합쳐진다(개선요청 #34 C).
  dedup_group: hardcoded-credential
  category: secret-scanning
  why_it_matters: 키가 저장소나 LLM 프롬프트에 노출되면 행정시스템, 클라우드, 외부 API가 탈취될 수 있습니다.
  public_sector_impact:
    - 계정 탈취
    - 비용 발생
    - 내부 시스템 침해
  safe_fix: 키는 환경변수, 기관 secret manager, 배포 시스템의 안전한 비밀 저장소로 옮기세요.
  references:
    - NIST SSDF
    - OWASP ASVS V6
  can_auto_fix: false
examples:
  language: python
  positive:
    - '{"password": "gg2026SecureP@ss"}'
    - 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzQ9kL2pQ"'
    - 'ENCRYPTION_KEY = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"'
    - 'const signingKey = "H3xK9mQ2pR7sT1uV5wY8zB4nC6";'
    - 'OPENAI_API_KEY = "sk-proj-aaabbbcccdddeeefffggghhhiiijjj"'
    - 'password = "supersecretvalue123"'
    - 'token = "AKIAABCDEFGHIJKLMNOP"'
    # 변수명 없이 값만 인자로 넘기는 형태 — 변수명 기반 패턴이 놓치는 자리
    - 'client = RegistryClient(base_url, "sk_ggtrust_Ab3xK9mQ2pR7sT1uV5wY8zC4dE6fG0hJ")'
    # 실제 벤더 접두사(sk_live_·sk_test_ 등)는 예시에도 쓰지 않는다 — GitHub
    # 푸시 보호가 이 파일을 실제 유출로 판단해 푸시를 거부한다(실측). 형태만
    # 같으면 패턴 검증에는 충분하다.
    - 'client = VendorSDK(api_key="sk_vendor_Ab3xK9mQ2pR7sT1uV5wY8zC4")'
    # 이름 뒤에 한 마디 더 — Django 의 SECRET_KEY 가 대표 사례(예전엔 미탐)
    - 'SECRET_KEY = "d9f2ka83jdkq0zmx84hsly26rbtv51cn"'
    - 'JWT_SECRET_KEY = "Ab3xK9mQ2pR7sT1uV5wY8zC4dE6f"'
    # 'latest' 는 test 를 품지만 구분자로 끊기지 않으므로 제외되지 않는다 —
    # 테스트 픽스처 제외가 평범한 단어를 삼키지 않는지 고정하는 예시
    - 'password = "latestbuild9x2"'
    # % 를 대문자로 한정했으므로 소문자 사이의 % 는 여전히 실제 비밀번호로 본다
    - 'password = "pa%ss%word12"'
    - 'password = "P4ss$WORD123x"'
  negative:
    - 'const SESSION_KEY = "admin_authenticated";'
    - 'token: string;'
    - 'g.auth_token = auth_token'
    - 'api_key_header = "X-Upstream-Api-Key"'
    - 'ENCRYPTION_KEY = os.environ["ENCRYPTION_KEY"]'
    - 'PRIVATE_KEY = "${PRIVATE_KEY}"'
    - "pi = 3.14"
    - 'greeting = "hello world"'
    - "api_key = 'YOUR_KEY_HERE'"
    - 'api_key = "<your-api-key>"'
    - 'password = "XXXXXXXXXXXX"'
    # 언더스코어 식별자는 키가 아니다 — 벤더 구절이 있어도 본문이 전부 소문자면 제외
    - "sk_model_pipeline_transformer = build()"
    # 테스트 픽스처 — 실측 오탐(wiggle_web tests/). 값이 가짜임이 이름에 드러난다
    - 'apiKey = "test-only-key"'
    - 'joinToken = "join_new"'
    - 'password = "dummy_password_1"'
    # 시크릿을 *가리키는* 이름은 시크릿이 아니다 — 뒷마디를 아무 단어나 받았을 때
    # 실제로 걸렸던 네 가지. 이름 전체가 "비밀값"을 뜻해야 한다.
    - 'token_endpoint = "https://auth.acme.invalid/oauth/token"'
    - 'secret_name = "prod-db-credential"'
    - 'password_hint = "생일 8자리를 입력하세요"'
    - '{"password": "비밀번호를 입력하세요"}'
    - 'var cs = "Server=" + host + ";Password=" + pwd + ";";'
    - 'api_key_header = "X-Api-Key-Value"'
    # 환경변수·템플릿 주입 표기 — 실측 오탐. 비밀값이 코드에 '없다'는 증거다
    - 'DB_PASSWORD = "${DB_PASSWORD}"'
    - 'api_key = "${CIVIL_AI_API_KEY}"'
    - 'VAULT_SECRET = "{{ vault_secret }}"'
    - 'DEPLOY_TOKEN = "%DEPLOY_TOKEN%"'
---

## 무엇이 위험한가
하드코딩된 API 키·비밀번호·토큰은 Git history에 영구 보존되며, LLM 프롬프트로 흘러가면 외부 서비스 로그에도 남습니다. 한 번 노출된 자격증명은 *즉시 폐기·재발급*이 원칙입니다.

## 안전한 패턴
```python
import os
api_key = os.environ["OPENAI_API_KEY"]  # 환경변수
# 또는 secret manager (AWS Secrets Manager / Azure Key Vault / 기관 내부 vault)
```

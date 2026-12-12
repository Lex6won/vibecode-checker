---
id: GOV-SECRET-PROVIDER-TOKEN-001
title_ko: 서비스 공급자 토큰 형식의 값이 코드에 포함되어 있습니다 — 접두·길이가 그 공급자 발급 키와 같습니다
title_en: Provider-issued token literal (fixed prefix/format) detected
status: approved
source_layer: baseline
sources:
  - publisher: gitleaks
    document: gitleaks 기본 룰 설정
    version: v8.30.1
    item: anthropic-api-key · anthropic-admin-api-key · aws-access-token · aws-amazon-bedrock-api-key-long-lived · gitlab-deploy-token · gitlab-runner-authentication-token · gitlab-ptt · gitlab-oauth-app-secret · gitlab-kubernetes-agent-token · gitlab-feed-token · gitlab-incoming-mail-token · gitlab-scim-token · gitlab-cicd-job-token · huggingface-access-token · huggingface-organization-api-token · perplexity-api-key · slack-webhook-url · slack-app-token · microsoft-teams-webhook · pypi-upload-token · notion-api-token · linear-api-key · postman-api-token · databricks-api-token · digitalocean-access-token · digitalocean-refresh-token · grafana-cloud-api-token · grafana-service-account-token · sentry-user-token · vault-service-token · vault-batch-token · shopify-access-token · shopify-custom-access-token · shopify-private-app-access-token · shopify-shared-secret · stripe-access-token · square-access-token · sendinblue-api-token · planetscale-api-token · planetscale-oauth-token · planetscale-password · doppler-api-token · dynatrace-api-token · age-secret-key · 1password-service-account-token · heroku-api-key-v2 · flyio-access-token · pulumi-api-token · rubygems-api-token · prefect-api-token · readme-api-token · alibaba-access-key-id · twilio-api-key · hashicorp-tf-api-token · openshift-user-token · sourcegraph-access-token
  - publisher: NIST
    document: SP 800-218 SSDF
    item: PW.9 (보안 기본 설정) · PS.1 (코드 보호)
  - publisher: OWASP
    document: OWASP ASVS 5.0
    item: V6 Authentication and Session Management
cwe: [CWE-798]
severity: critical
# 새 룰은 likely 이하·경고로 시작한다(설계 20 §6). 값 형식이 공급자 발급 키와 같으면 다른 것일 가능성이 매우 낮지만,
# 폐기된 키·문서의 예시일 수 있어 사람이 확인한다. 실측에서 오탐 0 이 확인되면 차단으로 올리는 것을 검토한다(2026-12-12).
decision_default: warn
domains: [secret-scanning]
languages: []
scenarios: [llm-integration, web-app, data-pipeline, agent]
related_baseline: [OWASP-LLM-2025-02]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    # 공급자가 발급하는 토큰은 접두와 길이가 정해져 있어 **낱말(api_key 등) 없이 값만으로** 식별된다. 기존 GOV-SECRET-APIKEY-001 이
    # 이미 보는 형식(sk-… · sk_live… · AKIA · gh[pousr]_ · github_pat_ · glpat- · xox[baprs]- · npm_ · dop_v1_ · SG.)은 여기 넣지 않는다
    # (같은 줄에 두 발견이 나는 것을 피한다). 각 형식은 gitleaks v8.30.1 기본 룰의 정규식과 대조했다(2026-12-12).
    # AI·LLM 공급자
    - '(?<![A-Za-z0-9_\-])sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,}'
    - '(?<![A-Za-z0-9_\-])hf_[A-Za-z]{34}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])api_org_[A-Za-z]{34}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])pplx-[A-Za-z0-9]{48}(?![A-Za-z0-9])'
    # 클라우드
    - '(?<![A-Za-z0-9])(?:A3T[A-Z0-9]|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9+/])ABSK[A-Za-z0-9+/]{109,269}={0,2}'
    - '(?<![A-Za-z0-9])LTAI[A-Za-z0-9]{20}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])(?:doo|dor)_v1_[a-f0-9]{64}'
    - '(?<![A-Za-z0-9_\-])HRKU-AA[0-9A-Za-z_\-]{58}'
    - '(?<![A-Za-z0-9_\-])fo1_[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])'
    - '(?<![A-Za-z0-9_\-])pul-[a-f0-9]{40}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])dapi[a-f0-9]{32}(?:-\d)?(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70}'
    - '(?<![A-Za-z0-9_\-])sha256~[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])'
    # 소스 저장소·CI·패키지 저장소
    - '(?<![A-Za-z0-9_\-])gl(?:dt|rt|soat|ft|agent|oas)-[A-Za-z0-9_\-]{20,}'
    - '(?<![A-Za-z0-9_\-])glptt-[0-9a-f]{40}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])glimt-[A-Za-z0-9_\-]{25,}'
    - '(?<![A-Za-z0-9_\-])glcbt-[0-9A-Za-z]{1,5}_[0-9A-Za-z_\-]{20,}'
    - '(?<![A-Za-z0-9_\-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}'
    - '(?<![A-Za-z0-9_\-])rubygems_[a-f0-9]{48}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}(?![A-Za-z0-9])'
    # 협업·알림 (웹훅 URL 은 그 자체가 인증 수단)
    - 'hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}'
    - '(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]{20,}'
    - 'https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9\-]{36}@'
    - '(?<![A-Za-z0-9_\-])ntn_[0-9]{11}[A-Za-z0-9]{35}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])lin_api_[A-Za-z0-9]{40}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])PMAK-[a-f0-9]{24}-[a-f0-9]{34}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])rdme_[a-z0-9]{70}(?![A-Za-z0-9])'
    # 관측·비밀 금고·배포
    - '(?<![A-Za-z0-9_\-])glc_[A-Za-z0-9+/]{32,400}={0,3}'
    - '(?<![A-Za-z0-9_\-])glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])sntryu_[a-f0-9]{64}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])hvs\.[A-Za-z0-9_\-]{90,120}(?![A-Za-z0-9_\-])'
    - '(?<![A-Za-z0-9_\-])hvb\.[A-Za-z0-9_\-]{138,300}'
    - '(?<![A-Za-z0-9_\-])dp\.pt\.[A-Za-z0-9]{43}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}'
    - 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}'
    - '(?<![A-Za-z0-9_\-])ops_eyJ[A-Za-z0-9+/]{250,}={0,3}'
    - '(?<![A-Za-z0-9_\-])pnu_[A-Za-z0-9]{36}(?![A-Za-z0-9])'
    # 결제·커머스·메시징
    - '(?<![A-Za-z0-9_\-])rk_(?:test|live|prod)_[A-Za-z0-9]{10,99}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])sq0atp-[A-Za-z0-9_\-]{22,60}(?![A-Za-z0-9_\-])'
    - '(?<![A-Za-z0-9_\-])xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}(?![A-Za-z0-9])'
    - '(?<![A-Za-z0-9_\-])pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_=.\-]{32,64}'
    - '(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])'
  exclude_patterns:
    # 자리표시자·예시·문서 — 값의 뒷부분이 X·0·점·별로 채워졌거나 예시 줄
    - 'X{6,}|0{10,}|\.{3}|…|\*{4,}|<[A-Za-z_-]+>|\$\{|\{\{|YOUR[_-]|[_-]HERE|CHANGE[_-]?ME|PLACEHOLDER'
    - '(?i)(?:^|[^가-힣A-Za-z])(?:예|예시|예를 들어|example|sample|e\.g\.)\s*[:：)]|마스킹|masking|placeholder|redacted|\bfake\b|\bdummy\b'
    # 정규식·형식 설명(입력 검증 코드·문서 표)은 값이 아니다
    - '\\d\{|\[A-Za-z|\[a-f0-9\]|\{\d+,?\d*\}'
    # 테스트용으로 공개된 Twilio 형식 예시(SK 뒤 32자가 전부 같은 글자)
    - '(?<![A-Za-z0-9])SK([0-9a-fA-F])\1{31}(?![A-Za-z0-9])'
  # 같은 줄에 GOV-SECRET-APIKEY-001(낱말형)이 함께 걸리면 하나로 합친다 — `HF_TOKEN = "hf_…"` 는 두 룰이 다 본다.
  dedup_group: hardcoded-credential
  category: secret-scanning
  confidence: likely
  why_it_matters: >-
    공급자가 발급한 토큰은 접두와 길이가 정해져 있어 코드·설정·로그·Git 이력에 들어 있으면 그 자체로 바로 쓸 수 있는 자격증명입니다.
    한 번 커밋되면 이력에서 지우기 어렵고, 공개 저장소·제출 자료로 나가면 즉시 도용됩니다. 특히 AI 공급자 키는 과금과 데이터 접근에 직결됩니다.
  public_sector_impact:
    - 자격증명 유출·도용
    - 과금 피해·외부 서비스 오남용
    - 감사 지적
  safe_fix: |
    값을 코드에서 지우고 환경변수·비밀 관리자(KMS·Vault·GitHub Secrets)로 옮기세요. 노출된 키는 공급자 콘솔에서 **즉시 폐기·재발급**하고,
    Git 이력에 남았다면 이력 재작성과 함께 폐기가 끝났는지 확인하세요. 문서에는 형식 설명(`sk-ant-api03-…`)만 적습니다.
  references:
    - gitleaks 기본 룰(접두 형식)
    - NIST SSDF PW.9 · PS.1
    - CWE-798
  can_auto_fix: false
examples:
  language: python
  positive:
    - 'ANTHROPIC_API_KEY = "sk-ant-api03-Qm5uZ3k0d2t2cWxzZ2NqbmV3bXJ0cGZ6a3h2dXk0d2t2cWxzZ2NqbmV3bXJ0cGZ6a3h2dXk0d2t2cXdlcnR5dWlvcGFzZGZnAA"'
    - 'token = "hf_abcdefghijklmnopqrstuvwxyzABCDEFGH"'
    - 'webhook = "https://hooks.slack.com/services/T0A1B2C3D4E/B0F6G7H8I9J/abcdefghijklmnopqrstuvwx"'
    - 'deploy_token = "gldt-Ab3dEf6hIj9kLmN0pQrS"'
    - 'aws_key = "ASIAQ7XYZ2ABCDEFGHIJ"'
  negative:
    # 형식 설명·자리표시자
    - 'ANTHROPIC_API_KEY = "sk-ant-api03-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"'
    - '# 예: hf_ 로 시작하는 34자 토큰'
    - 'webhook = "https://hooks.slack.com/services/<team>/<channel>/<token>"'
    # 환경변수에서 읽음
    - 'ANTHROPIC_API_KEY = os.environ["ANTHROPIC_API_KEY"]'
    # 정규식(입력 검증)
    - 'HF_RE = re.compile(r"hf_[A-Za-z]{34}")'
    # 길이가 짧은 비슷한 글자
    - 'tag = "hf_small"'
    - 'region = "ASIA-PACIFIC-1"'
---
# 서비스 공급자 토큰 형식의 값이 코드에 포함되어 있습니다

## 왜 위험한가

공급자(AI·클라우드·저장소·협업 도구·결제)가 발급하는 토큰은 접두와 길이가 정해져 있어, 코드·설정·로그에 들어 있으면
그 자체로 바로 쓸 수 있는 자격증명입니다. 공개 저장소나 제출 자료로 나가면 즉시 도용됩니다.

## 어떻게 보나

`sk-ant-api03-…`, `hf_…`, `ASIA…`, `gldt-…`, `hooks.slack.com/services/…` 처럼 **값 형식만으로** 식별되는 토큰 50여 종을 봅니다.
각 형식은 gitleaks v8.30.1 기본 룰의 정규식과 대조했습니다(2026-12-12). 이미 `GOV-SECRET-APIKEY-001` 이 보는 형식(OpenAI `sk-`,
Stripe `sk_live`, AWS `AKIA`, GitHub `gh?_`, GitLab `glpat-`, Slack `xox?-`, npm, DigitalOcean `dop_v1_`, SendGrid)은 겹치지 않게 뺐습니다.
자리표시자(X·0·점·`<…>`·`${}`)·예시 줄·정규식 리터럴·환경변수 읽기는 제외합니다. Google `AIza…` 키는 Firebase·Maps 의 **공개 웹 키**와
형식이 같아 넣지 않았습니다(형식만으로 비밀 여부를 가릴 수 없음 — 낱말형 `GOV-SECRET-APIKEY-001` 이 `apiKey = "…"` 로 봅니다).

## 어떻게 고치나

값을 환경변수·비밀 관리자로 옮기고 노출된 키는 공급자 콘솔에서 즉시 폐기·재발급합니다.

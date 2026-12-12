---
id: GOV-SECRET-CONNSTR-001
title_ko: DB·서비스 접속 문자열 안의 비밀번호(URL 자격증명·ConnectionString)
title_en: Credentials embedded in connection strings or service URLs
status: approved
source_layer: baseline
sources:
  - publisher: NIST
    document: SP 800-218 SSDF
  - publisher: OWASP
    document: OWASP ASVS 5.0
    item: V6 Authentication and Session Management
cwe: [CWE-798, CWE-260]
severity: critical
decision_default: block
domains: [secret-scanning]
# 언어 제한 없음 — `create_engine("postgresql://u:p@h/db")`(코드)·`db_url: …`(YAML)·`web.config` 의
# connectionString(XML)·appsettings.json 모두 같은 비밀이다.
scenarios: [web-app, data-pipeline, batch-job, llm-integration, agent]
related_baseline: [MOIS-49-SEC-06]
verified_at: 2026-12-10
review_due: 2027-06-10
detection:
  patterns:
    # ⓐ URL 자격증명 — `scheme://user:password@host`. 보안성검토 결과(2026-08-25)가 「DB 접속정보 하드코딩 금지」를 명시했는데,
    #    기존 비밀값 룰은 키=값 모양만 봐서 `db_url: postgresql://svc:S3cret@10.1.2.3/main` 이 통째로 미탐이었다(실측 2026-12-10 탐침).
    #    값 전체가 변수 참조(`${…}`·`$VAR`·`%VAR%`·`{{ }}`)·가림(`***`·`xxx`)·흔한 예시 낱말이면 빼고, 그 낱말은 **값 전체**일 때만 뺀다
    #    (`@` 앞에서 끝나야 함 — `postgres1234` 같은 진짜 값은 남는다).
    - '(?i)\b(?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mariadb|mssql(?:\+\w+)?|sqlserver|oracle(?:\+\w+)?|mongodb(?:\+srv)?|rediss?|amqps?|jdbc:[a-z0-9]+|ftps?|sftp|smtps?|ldaps?|clickhouse|cockroachdb)://[^\s:/@"''`<>]{1,64}:(?!(?:\$\{|\$[A-Za-z_]|%[A-Za-z_]|\{\{|<|\*{3,}|x{3,}))(?!(?:password|passwd|pass|pwd|secret|changeme|change_me|example|test|dummy|postgres|root|admin|user|guest|my_?pass(?:word)?|your_?pass(?:word)?|dbpass|db_password|placeholder|pw)@)[^\s:/@"''`$<>{}]{4,}@[A-Za-z0-9.\-\[\]_]+'
    # ⓑ ConnectionString — `Server=…;…;Password=값;`(ADO.NET·ODBC·JDBC 속성 문자열). **같은 줄에 서버 지정이 먼저** 있어야 한다:
    #    코드의 `password = x` 대입·`Password=` 안내문을 먹지 않게 접속 문자열 모양을 요구한다. 값이 참조·가림·자리표시(`{0}`)면 뺀다.
    - '(?i)\b(?:server|data\s*source|host|address|addr|network\s*address|dsn)\s*=\s*[^;\n]*;[^\n]*?\b(?:password|pwd)\s*=\s*(?!(?:\$\{|\$[A-Za-z_]|%[A-Za-z_]|\{\{|<|\*{3,}|\{\w*\}|(?:my_?|your_?)?password[;"''\s]|changeme))[^;"''\s<>{}]{4,}'
  exclude_patterns:
    # 비밀 저장소 참조는 값이 아니다.
    - '(?i)(?:vault:|arn:aws:(?:secretsmanager|ssm):|secretsmanager:|keyvault:|op://|sm://)'
  dedup_group: hardcoded-credential
  category: secret-scanning
  why_it_matters: >-
    접속 문자열에 박힌 DB·메시지큐·메일 서버 비밀번호는 저장소·배포 파일·로그로 그대로 새어 나갑니다. 키=값 모양이 아니라
    URL·속성 문자열 안에 들어 있어 일반 비밀값 탐지로는 놓치기 쉽습니다.
  public_sector_impact:
    - 운영 DB 계정 탈취(개인정보·행정자료 대량 유출)
    - 내부 서비스(메시지큐·메일·디렉터리) 접근
  safe_fix: |
    접속 문자열에서 비밀번호를 빼고 배포 환경의 비밀 저장소(Vault·OS keyring·CI secret·환경변수)에서 주입하세요.
    예: `postgresql://svc@db/main` + `PGPASSWORD`, `Password=${DB_PASSWORD}`. 노출된 비밀번호는 바꾸세요.
  references:
    - NIST SSDF PW.4
    - CWE-798
    - 국가 사이버보안 기본지침(2026.5.1) — 인증정보 보호
  can_auto_fix: false
examples:
  language: config
  positive:
    - "db_url: postgresql://svc_user:S3cr3tPassw0rd@10.1.2.3:5432/main"
    - "DATABASE_URL=mysql+pymysql://app:Rk8!mQ2zvX@db.internal/app"
    - '"Default": "Server=10.0.0.5;Database=app;User Id=sa;Password=Str0ng!Pass99;"'
    - '<add name="d" connectionString="Data Source=10.0.0.5;User ID=sa;Password=XmlP@ss123!" />'
  negative:
    - "db_url: postgresql://svc_user:${DB_PASSWORD}@10.1.2.3:5432/main"
    - "db_url: postgresql://user:password@localhost/db"
    - "db_url: postgresql://svc@10.1.2.3/main"
    - '"Default": "Server=10.0.0.5;Database=app;User Id=sa;Password={0};"'
    - 'redis_url: redis://:***@cache:6379/0'
    - "Password=비밀번호를 입력하세요"
    - "Server=myServerAddress;Database=myDataBase;User Id=myUsername;Password=myPassword;"
    - 'engine = create_engine(f"mysql://{DB_USER}:{DB_PASS}@{DB_HOST}/app")'
---

# 접속 문자열 안의 비밀번호

`scheme://user:password@host` 형태의 URL 자격증명과 `Server=…;Password=…;` 형태의 ConnectionString 을 찾는다.
값이 변수 참조·가림·자리표시이거나 흔한 예시 낱말(password·changeme·example 등) **그 자체**면 울리지 않는다.

---
id: KISA-PY-SEC-06
title_ko: Python 하드코드된 중요정보 - 비밀번호·DB 접속·서명키 리터럴
title_en: Hardcoded credentials in Python source
status: approved
source_layer: baseline
sources:
  - publisher: 한국인터넷진흥원
    document: Python 시큐어코딩 가이드
    version: 2023년 개정본
    item: 제3절 6. 하드코드된 중요정보
cwe: [CWE-798, CWE-259]
severity: critical
decision_default: block
domains: [kisa-secure-coding]
languages: [python]
scenarios: [web-app, data-pipeline, auth]
related_baseline: [MOIS-49-SEC-06, GOV-SECRET-APIKEY-001]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    # 값이 명백한 플레이스홀더면 실제 자격증명이 아니다. 형제 룰
    # GOV-SECRET-APIKEY-001 은 진작 이 가드를 갖고 있었는데 이 룰만 없어서,
    # `PASSWORD = "YOUR_PASSWORD_HERE"` 가 **치명·차단**으로 잡혔다(실측
    # 2026-08-08). 안내용 템플릿을 배포 차단하면 담당자는 도구를 끈다 —
    # 같은 일을 하는 형제 룰끼리 가드가 어긋난 자리를 맞춘다.
    # 2026-08-29: 픽스처 가드(dummy/fake/test/example…)도 형제 룰과 맞춘다 —
    # APIKEY-001 이 negative 로 확정한 `password = "dummy_password_1"` 을 이 룰이
    # 치명으로 되살렸다. 구분자 경계라 `latestbuild9x2` 는 삼키지 않는다.
    - "(?i)(?:password|passwd|pwd|비밀번호|암호)(?:\\*\\*)?\\s*=\\s*['\"](?![^'\"]*(?:YOUR[_-]|[_-]HERE|X{6,}|CHANGE[_-]?ME|PLACEHOLDER|<[A-Za-z]|\\*\\*\\*|예시|여기))(?!(?:[^'\"]*[_\\-.])?(?:test|dummy|fake|mock|sample|example|fixture|stub|changeme)(?:[_\\-.]|['\"]))[^'\"\\s$\\{]{4,}['\"]"
    - "(?i)(?:secret|secret_key|signing_key|jwt_secret)(?:\\*\\*)?\\s*=\\s*['\"](?![^'\"]*(?:YOUR[_-]|[_-]HERE|X{6,}|CHANGE[_-]?ME|PLACEHOLDER|<[A-Za-z]|\\*\\*\\*|예시|여기))(?!(?:[^'\"]*[_\\-.])?(?:test|dummy|fake|mock|sample|example|fixture|stub|changeme)(?:[_\\-.]|['\"]))[^'\"\\s$\\{]{8,}['\"]"
    - "(?i)(?:db_pass|db_password|database_password)(?:\\*\\*)?\\s*=\\s*['\"](?![^'\"]*(?:YOUR[_-]|[_-]HERE|X{6,}|CHANGE[_-]?ME|PLACEHOLDER|<[A-Za-z]|\\*\\*\\*|예시|여기))(?!(?:[^'\"]*[_\\-.])?(?:test|dummy|fake|mock|sample|example|fixture|stub|changeme)(?:[_\\-.]|['\"]))[^'\"\\s$\\{]{4,}['\"]"
    # 2026-12-10 — 비밀번호 자리가 보간(`{DB_PASS}`·`${pass}`·`%s`)·자리표시(`<password>`)·가림(`***`)이면 값이 아니다
    # (f-string·템플릿 리터럴이 치명·차단으로 올라왔다). 실제 값 4자 이상만.
    - "(?:postgres|mysql|mongodb)://[^:\\s/@\"'`]+:(?!\\$\\{|\\{|%s|<|\\*{3,})[^@\\s\"'`{}$<>]{4,}@"
  # 같은 코드를 다른 각도로 보는 룰과 한 묶음(GOV-SECRET-APIKEY-001, KISA-JS-SEC-06). 같은 줄에 함께 걸리면
  # 가장 확실한 엔진의 발견 하나만 남고 나머지는 also_matched 로 합쳐진다(개선요청 #34 C).
  dedup_group: hardcoded-credential
  category: secret-scanning
  why_it_matters: >-
    소스에 박힌 비밀번호·DB 접속정보·서명키는 git 이력·LLM 학습 데이터·CI
    로그 어디로든 새어 나갈 수 있습니다. 한국어 변수명(`비밀번호`, `암호`)
    역시 마찬가지로 흔히 노출됩니다.
  public_sector_impact:
    - 행정 시스템 계정 탈취
    - DB 무단 접근
    - 외부 API 토큰 비용 폭발
  safe_fix: |
    환경변수, OS keyring, 기관 secret manager(Vault, AWS Secrets Manager 등)를
    사용하세요. 한국어 변수명도 동일 원칙 적용.
    password = os.environ["DB_PASSWORD"]
    또는 pydantic-settings의 SecretStr 활용.
  references:
    - KISA Python 가이드 제3절 6
    - MOIS-49-SEC-06
    - CWE-798
    - NIST SSDF PW.4
  can_auto_fix: false
examples:
  language: python
  positive:
    - "password = \"hunter2plus9\""
    - "JWT_SECRET = \"H3xK9mQ2pR7sT1uV5wY8zC4d\""
    - "DB_PASSWORD = \"p9x2mQ7r\""
  negative:
    - "password = os.environ[\"DB_PASSWORD\"]"
    - "JWT_SECRET = os.getenv(\"JWT_SECRET\")"
---

## 무엇이 위험한가
git에 한 번 들어간 비밀은 *영원히* 노출된다고 봐야 합니다 (history rewrite는 협업에서 거의 불가능). 한국어 변수명으로 위장해도 마찬가지입니다.

## 안전한 패턴
```python
import os
password = os.environ["DB_PASSWORD"]
secret_key = os.environ["JWT_SECRET"]

# 또는 pydantic-settings
from pydantic import SecretStr
from pydantic_settings import BaseSettings
class Cfg(BaseSettings):
    db_password: SecretStr
```

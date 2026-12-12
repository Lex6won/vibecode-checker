---
id: KISA-PY-SEC-05
title_ko: Python 중요정보 평문 저장·전송 (DB 비밀번호 평문 저장 / 평문 소켓 전송)
title_en: Cleartext storage or transmission of sensitive information in Python
status: approved
source_layer: baseline
sources:
  - publisher: 한국인터넷진흥원
    document: Python 시큐어코딩 가이드
    version: 2023년 개정본
    item: 제2절 5. 암호화되지 않은 중요정보
  - publisher: 행정안전부
    document: 소프트웨어 개발보안 가이드
    version: 2021.12 (5차 개정)
    item: SW-38
cwe: [CWE-312, CWE-319]
severity: high
decision_default: warn
domains: [kisa-secure-coding]
languages: [python]
scenarios: [web-app, data-pipeline, auth]
related_baseline: [MOIS-49-SEC-05]
verified_at: 2026-12-12
review_due: 2027-06-12
detection:
  patterns:
    - "(?i)UPDATE\\s+\\w+\\s+SET\\s+PASSWORD\\s*=\\s*['\"]?%s['\"]?"
    - "(?i)INSERT\\s+INTO\\s+\\w+[^;]*\\(\\s*[^)]*password[^)]*\\)\\s*VALUES"
    - "s\\.sendall\\s*\\(\\s*(?:password|passwd|pwd|token|secret|api_key)[A-Za-z0-9_]*\\.encode"
    - "s\\.send\\s*\\(\\s*(?:password|passwd|pwd|token|secret|api_key)[A-Za-z0-9_]*\\.encode"
    # http:// 평문 호출 — 이 룰은 CWE-319 "민감정보 평문 전송"이다. 호스트를 보지
    # 않던 예전 패턴은 `http://10.0.0.5/api`·`http://localhost:3000` 까지 잡아
    # 망분리 기관의 내부 API 호출 전반에 경고를 뿌렸다(실측 2026-08-29). 두 갈래로
    # 나눈다: ① 공인망 http 는 페이로드 무관 ② 사설망·루프백은 민감 토큰이 같이
    # 있을 때만. `http://10.0.0.5.evil.com/` 은 경계 `[:/'"]` 요구로 ①에 걸린다.
    - "requests\\.(?:get|post|put|delete|patch)\\s*\\(\\s*['\"]http://(?!(?:localhost|127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|0\\.0\\.0\\.0|\\[::1\\])(?=[:/'\"]))"
    - "(?i)requests\\.(?:get|post|put|delete|patch)\\s*\\(\\s*['\"]http://[^\\n]*(?:password|passwd|pwd|token|secret|api_key|주민|rrn|비밀번호)"
    - "urllib\\.request\\.urlopen\\s*\\(\\s*['\"]http://(?!(?:localhost|127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|0\\.0\\.0\\.0|\\[::1\\])(?=[:/'\"]))"
    - "(?i)urllib\\.request\\.urlopen\\s*\\(\\s*['\"]http://[^\\n]*(?:password|passwd|pwd|token|secret|api_key|주민|rrn|비밀번호)"
  category: kisa-secure-coding
  why_it_matters: >-
    개인정보·인증정보·금융정보를 *평문*으로 DB에 저장하거나 네트워크로 전송하면
    DB 덤프 한 번, 패킷 캡처 한 번에 즉시 노출됩니다. KISA 가이드는 저장 시
    안전한 해시(KDF)·암호화, 전송 시 HTTPS/TLS·필드 단위 암호화를 요구합니다.
    공공기관에서는 개인정보보호법 *안전성 확보조치 기준*과 직결됩니다.
  public_sector_impact:
    - 개인정보·인증정보 평문 유출
    - 패킷 스니핑으로 비밀번호·토큰 탈취
    - 개인정보보호법 안전성 확보조치 위반
  safe_fix: |
    저장: 비밀번호는 bcrypt/argon2 KDF, 그 외 중요정보는 AES-256-GCM.
        from passlib.hash import bcrypt
        cur.execute("UPDATE USERS SET PASSWORD=%s WHERE USER_ID=%s",
                    (bcrypt.hash(password), user_id))
    전송: HTTPS/TLS 강제, 평문 소켓 전송 금지.
        requests.post("https://api.example.go.kr/...", json={"token": token})
    어떤 경우에도 비밀번호·토큰을 그대로 `s.send()`·`http://`로 흘려보내지 마세요.
  references:
    - KISA Python 가이드 제2절 5
    - MOIS-49-SEC-05
    - CWE-312
    - CWE-319
    - 개인정보의 안전성 확보조치 기준 (개인정보보호위원회 고시)
  can_auto_fix: false
examples:
  language: python
  positive:
    - "cur.execute('UPDATE USERS SET PASSWORD=%s WHERE USER_ID=%s', (password, user_id))"
    - "s.sendall(password.encode('utf-8'))"
    - "requests.post('http://api.example.com/login', data={'pw': pw})"
  negative:
    - "cur.execute('UPDATE USERS SET HASHED_PWD=%s WHERE USER_ID=%s', (hashed, user_id))"
    - "requests.post('https://api.example.go.kr/login', json={'token': token})"
    - "s.sendall(enc_payload.encode('utf-8'))"
---

## 무엇이 위험한가
공공기관에서 가장 흔한 1차 사고 원인입니다. DB에 비밀번호를 그대로 저장한 시스템이 유출되면, 다른 사이트에서 같은 비밀번호를 쓰는 모든 사용자가 즉시 위험에 빠집니다(자격증명 스터핑). 평문 HTTP/소켓 전송은 동일 네트워크의 누구나 캡처할 수 있고, 망분리 환경의 내부 패킷 캡처에도 그대로 노출됩니다.

## 안전한 패턴 (가이드 원문 인용)
```python
# 저장: KDF로 해싱 후 저장
from passlib.hash import bcrypt
hashed = bcrypt.hash(password)
cur.execute(
    "UPDATE USERS SET PASSWORD=%s WHERE USER_ID=%s",
    (hashed, user_id),
)

# 전송: HTTPS만 사용
import requests
requests.post(
    "https://api.example.go.kr/login",
    json={"user_id": uid, "token": token},
    timeout=5,
)

# 부득이 raw 소켓이면 TLS 래핑
import ssl, socket
ctx = ssl.create_default_context()
with socket.create_connection((HOST, PORT)) as raw, \
     ctx.wrap_socket(raw, server_hostname=HOST) as s:
    s.sendall(enc_payload)
```

## False positive 주의
- `UPDATE ... SET PASSWORD=%s` 패턴은 *인자화된 쿼리*도 매칭됩니다. KDF 해시 결과를 바인딩한다면 안전하지만 패턴은 그것을 구분하지 못합니다. 같은 라인 또는 직전 줄에 `bcrypt.hash` / `argon2.hash` / `hashlib.pbkdf2_hmac` 호출이 보이면 코드 리뷰로 확인하고 `# gvskb: ignore KISA-PY-SEC-05`로 억제하세요.
- 내부 폐쇄망 IPC에서 의도적으로 평문을 쓰는 경우(예: 같은 호스트 내 유닉스 도메인 소켓)는 별도 위협 모델 문서화 후 무시 주석으로 처리합니다.
- `http://localhost` / `http://127.0.0.1` 같은 루프백 URL도 현재 패턴에 잡힙니다. 개발용 코드라면 환경별 분기로 분리하세요.

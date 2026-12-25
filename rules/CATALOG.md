# 점검 카탈로그 — 어떤 룰을 어느 엔진이 어떻게 점검하나

> 이 파일은 `gvskb catalog --out rules/CATALOG.md` 가 룰 머리말과 엔진 등록부(`src/gvskb/engines.py`)에서 **생성**합니다. 손으로 고치지 마세요. 낡았는지는 `gvskb catalog --check` 와 시험이 잡습니다.
>
> 룰셋 2026.12.25

승인 룰 **292** = 탐지 172 + 참조 120 · 초안(판정에 안 쓰임) 6

## 1. 엔진 — 점검 방식

| 엔진 | 깊이 | 범위 | 계층 | 언어 | 발행 룰 | 실행 자리 | 코드 | 하는 일 |
|---|---|---|---|---|---|---|---|---|
| `regex` 정규식 패턴 | 패턴 | 코드 | 필수 | python, javascript, typescript, html, config | 129 | 어댑터(자기) | `scanners/regex_scanner.py` | 룰 머리말 `detection.patterns` 를 줄 단위로 맞춘다. 패턴이 있는 모든 룰의 기본 발행자. 값 검증기·제외 패턴·주석/문자열 맥락 감쇄를 함께 적용한다. |
| `python-ast` Python 구문 트리 | 구조 | 코드 | 필수 | python | 8 | 어댑터(자기) | `scanners/ast_scanner.py` | AST 로 문자열 조립·호출 인자를 해석한다(SQL 조립·eval 인자·프롬프트 결합). 정규식이 못 가르는 '형태만 같은 것'을 가른다. |
| `python-flow` Python 요청 값·개인정보 흐름 | 흐름 | 코드 | 필수 | python | 7 | `python-ast` 안 | `scanners/py_web_flows.py · scanners/pii_flows.py` | 웹 요청 값이 변수·같은 파일 함수를 거쳐 싱크(대리 요청·템플릿·파일 경로·리다이렉트)에 닿는 흐름, 개인정보 이름표 값이 저장·로그·외부 전송 싱크에 닿는 흐름. python-ast 어댑터 안에서 돈다. |
| `js-taint` JS/TS 줄 단위 오염 추적 | 흐름 | 코드 | 필수 | javascript, typescript, html | 3 | 어댑터(자기) | `scanners/js_taint.py · scanners/html_sink_context.py` | 요청 값을 줄 단위로 따라가 SQL·eval·DOM 싱크를 본다. HTML 의 인라인 <script> 도 같은 엔진이 본다. |
| `semgrep` Semgrep(보조) | 구조 | 코드 | 선택(semgrep 설치(WSL·Linux)) | javascript, typescript, python | 0 | 어댑터(자기) | `scanners/semgrep_scanner.py` | 외부 도구. 설치돼 있을 때만 보조 발견을 낸다(네이티브 Windows 미지원). 고정 룰 목록 없음. |
| `hidden-text` 숨은 문자 | 문자 | 코드 | 기본 | python, javascript, typescript, html, config | 2 | 어댑터(자기) | `scanners/hidden_text.py` | 보이지 않는 유니코드(제로폭·변형 선택자)와 양방향 제어 문자를 코드포인트 단위로 본다. 다른 엔진과 겹치는 룰이 없어 순서 무관. |
| `agent-surface` 에이전트·스틸러 행위 결합 판정 | 구조 | 코드 | 기본 | python, javascript, typescript, html, config | 3 | 어댑터(자기) | `scanners/agent_surface.py` | AI 코딩 CLI 권한 우회 호출, 자격증명 다건 수집 + 외부 전송, dead-drop·웹훅·DNS 명령 채널 — 신호 둘 이상이 결합할 때만. |
| `ts-structure` JS/TS 구조 해석 | 구조 | 코드 | 선택(pip install vibecode-checker[ts]) | javascript, typescript | 1 | 어댑터(자기) | `scanners/ts_structure.py` | 글자를 쪼개 가린 eval 처럼 정규식으로 안 보이는 구조를 tree-sitter 로 본다. |
| `js-flow` JS/TS 웹 요청 값 흐름 | 흐름 | 코드 | 선택(pip install vibecode-checker[ts]) | javascript, typescript | 9 | 어댑터(자기) | `scanners/js_web_flows.py · scanners/js_flow_scanner.py` | Express·Koa·Hono·Fastify·Next.js 의 요청 값을 변수·같은 파일 함수 2단계까지 따라간다(tree-sitter). |
| `trust-boundary` 신뢰 경계(검증 없는 출처 → 결정·실행) | 흐름 | 코드 | 기본 | python, javascript, typescript | 6 | 어댑터(자기) | `scanners/trust_boundary.py` | 서명 없는 JWT 디코드 결과로 인가, 서명 검증 없는 웹훅 본문 처리, 요청 헤더·매개변수 리터럴 비교로 인증 부여, LLM 응답의 실행·SQL·HTML 직접 사용, AI 도구 인자의 셸·파일 실행, 거부 없는 재귀 병합(프로토타입 오염). 출처의 신뢰 등급과 쓰임이 어긋날 때만(설계 20 WP2). 정규식·파서 어느 쪽에도 기대지 않아 순서 무관. |
| `autoexec-surface` 저장소를 열면 실행되는 설정 | 맥락 | 프로젝트 | 기본 | config | 6 | 수집기(자기) | `scanners/autoexec_surface.py` | .vscode/tasks.json·AI 도구 훅과 권한·MCP 설정·*.pth/sitecustomize — 파일 이름·위치와 구조를 함께 본다. 어떤 설정도 실행하지 않는다. |
| `ci-workflow` GitHub Actions 워크플로 | 맥락 | 프로젝트 | 기본 | config | 6 | `autoexec-surface` 안 | `scanners/ci_workflow.py` | PR 코드 실행·비밀값 덤프·스크립트 삽입·원격 실행·미고정 액션·권한. autoexec-surface 수집기 안에서 돈다. |
| `npm-surface` npm 설치 표면 | 맥락 | 프로젝트 | 기본 | config | 2 | `autoexec-surface` 안 | `scanners/npm_surface.py` | 설치 스크립트(preinstall/postinstall)·락파일 출처. autoexec-surface 수집기 안에서 돈다. |
| `runtime-version` 런타임 지원 종료 | 맥락 | 프로젝트 | 기본 | config | 2 | `autoexec-surface` 안 | `scanners/runtime_version.py` | Node·Python·Electron 지원 종료·구버전 선언(.nvmrc·engines·runtime.txt 등). autoexec-surface 수집기 안에서 돈다. |
| `ecosystem-surface` 플랫폼별 보안 설정 | 맥락 | 프로젝트 | 기본 | javascript, typescript, config | 8 | 수집기(자기) | `scanners/ecosystem_surface.py` | Electron·VS Code 확장·Chrome 확장·MCP 서버 — 해당 의존성이 있을 때만 켜진다. |
| `authz-posture` 인가 자세(진입점 ↔ 가드) | 맥락 | 프로젝트 | 기본 | python, javascript, typescript | 4 | 수집기(자기) | `scanners/authz_posture.py` | 라우트·Next.js 라우트 핸들러·서버 액션·NestJS·tRPC 진입점과 인증 가드(데코레이터·미들웨어·전역 훅)를 짝 맞춘다. 관리자 경로 보호 부재·인증 없는 상태 변경·소유 확인 없는 조회(IDOR)·공개 번들 비밀. |
| `secret-file` 비밀 키 파일 | 맥락 | 프로젝트 | 기본 | config | 1 | `scan_path` 안 | `scanner.py (scan_path)` | 파일 이름(.pem·.key·id_rsa…)과 내용을 함께 본다. |
| `pii-datafile` 개인정보 데이터 파일 집계 | 맥락 | 프로젝트 | 기본 | config | 1 | `scan_path` 안 | `scanner.py (scan_path)` | csv·tsv·txt·log·xlsx 에 주민번호·휴대전화·카드번호가 5건 이상이면 파일 단위 한 건. |
| `org-pii-patterns` 기관 개인정보 패턴 | 맥락 | 프로젝트 | 기본 | config | 1 | `scan_path` 안 | `scanner.py (scan_path)` | `--pii-patterns` 로 기관이 준 패턴 파일. 룰셋 지문 밖. |

깊이 — 패턴: 줄 단위 정규식 · 구조: 구문 트리·설정 구조 해석 · 흐름: 요청 값·개인정보 흐름 추적 · 문자: 코드포인트 · 맥락: 파일 이름·프로젝트 구성을 함께 봄. 범위 — 코드: 코드 조각으로 재현 가능 · 프로젝트: 파일 이름·구성 맥락이 필요. 계층 — 필수 엔진이 돌지 않으면 보고서가 '판정 불가'로 적습니다. 실행 자리 — 표의 순서가 곧 실행 순서입니다(`scanner.py` 는 등록부를 돌기만 합니다): 코드 범위 어댑터는 파일마다 위에서 아래로, 프로젝트 범위 수집기는 `scan_path` 가 순회를 마친 뒤 같은 순서로. 자기 어댑터·수집기가 없는 엔진은 적힌 엔진 안에서 함께 돕니다.

## 2. 탐지 룰 — 룰 ↔ 엔진 ↔ 검증

검증 열: `tests:` 선언 시험 파일 · 예시(+양성/−음성 수, `tests/test_rule_examples.py` 가 자동 시험) · 정답표 사례 수(`eval_corpus`).


### rules/agent-supply-chain/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `GOV-AGENT-C2-CHANNEL-001` | 코드가 숨은 채널로 명령·주소를 받아옵니다 (dead-drop·webhook·DNS·블록체인) | high | block | likely | python, javascript, typescript | `agent-surface` (구조) | 코드 | `test_round39_agent_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AGENT-CLI-ABUSE-001` | 코드가 로컬 AI 코딩 CLI 를 대화 없이·확인 생략으로 실행합니다 | high | block | likely | python, javascript, typescript | `agent-surface` (구조) | 코드 | `test_round39_agent_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AGENT-CONFIG-PERMISSION-001` | 저장소 설정이 AI 에이전트·IDE 의 사용자 확인(권한 승인)을 끄고 있습니다 | critical | block | confirmed |  | `autoexec-surface` (맥락) | 프로젝트 | `test_round37_autoexec_surface.py` · 예시 +2/−1 · 정답표 2 |
| `GOV-AGENT-CRED-EXFIL-001` | 코드가 여러 자격증명 자리를 읽어 외부로 전송합니다 (자격증명 탈취) | critical | block | likely | python, javascript, typescript | `agent-surface` (구조) | 코드 | `test_round39_agent_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AGENT-INSTRUCTION-ABUSE-001` | 에이전트 지시 파일에 위험 지시가 있고 권한 우회 설정과 결합됩니다 | high | block | likely |  | `autoexec-surface` (맥락) | 프로젝트 | `test_round39_instruction_abuse.py` `test_round37_autoexec_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AI-REMOTE-CODE-001` | AI 모델을 불러올 때 모델 저장소의 코드가 실행됩니다 (trust_remote_code · torch.hub) | high | warn | pattern-only | python, shell, data, config | `regex` (패턴) | 코드 | 예시 +6/−7 |
| `GOV-AUTOEXEC-AGENT-HOOK-001` | AI 코딩 에이전트 세션이 시작·동작할 때 자동 실행되는 훅이 저장소 설정에 들어 있습니다 | critical | block | confirmed |  | `autoexec-surface` (맥락) | 프로젝트 | `test_round37_autoexec_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AUTOEXEC-IDE-TASK-001` | 폴더를 열면 자동 실행되는 VS Code task 가 저장소에 들어 있습니다 | critical | block | confirmed |  | `autoexec-surface` (맥락) | 프로젝트 | `test_round37_autoexec_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-AUTOEXEC-PYTHON-STARTUP-001` | 파이썬 인터프리터가 기동할 때마다 실행되는 파일(.pth import · sitecustomize.py)이 있습니다 | critical | block | confirmed | python | `autoexec-surface` (맥락) | 프로젝트 | `test_round37_autoexec_surface.py` · 예시 +1/−1 · 정답표 2 |
| `GOV-BIDI-CONTROL-001` | 양방향 제어 문자가 소스에 있어 화면 표시와 실제 실행 순서가 다를 수 있습니다 | high | block | confirmed |  | `hidden-text` (문자) | 코드 | `test_round37_hidden_text.py` · 예시 +2/−2 · 정답표 1 |
| `GOV-HIDDEN-UNICODE-001` | 사람 눈에 보이지 않는 유니코드 문자가 코드·설정·지시 파일에 들어 있습니다 | critical | block | confirmed |  | `hidden-text` (문자) | 코드 | `test_round37_hidden_text.py` · 예시 +3/−4 · 정답표 1 |
| `GOV-MCP-CONFIG-001` | MCP 서버 설정이 임의 셸 명령·버전 미고정 패키지·확인 생략·평문 원격으로 기동됩니다 | high | block | confirmed |  | `autoexec-surface` (맥락) | 프로젝트 | `test_round37_autoexec_surface.py` · 예시 +2/−1 · 정답표 1 |

### rules/kisa-javascript/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `KISA-JS-API-01` | Node.js DNS lookup에 의존한 보안결정 - 호스트명 비교로 인가/접근통제 판단 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-API-02` | Node.js 취약한 API 사용 - eval/Function/vm.runInThisContext/setTimeout 문자열 인자/MD5·SHA1 해시 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +4/−3 · 정답표 3 |
| `KISA-JS-CODE-02` | Node.js 부적절한 자원 해제 - try 블록 내 close 호출 (finally 누락) | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-CODE-03` | Node.js 신뢰할 수 없는 데이터의 역직렬화 - node-serialize / funcster / unserialize / unsafe yaml.load | critical | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `KISA-JS-ENCAP-01` | Node.js 잘못된 세션에 의한 데이터 정보 노출 - 싱글톤/모듈 전역 상태에 요청 데이터 저장 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ENCAP-02` | JavaScript 제거되지 않고 남은 디버그 코드 - 운영 배포본의 console.log/debugger/source map 노출 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ENCAP-03` | JavaScript Public 메소드로부터 반환된 Private 배열 - 내부 mutable 객체 참조 직접 반환 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ENCAP-04` | JavaScript Private 배열에 Public 데이터 할당 - 사용자 입력을 검증 없이 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ERR-01` | Node.js 오류 메시지 정보노출 - err 객체/스택 트레이스를 그대로 응답에 노출 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ERR-02` | JavaScript 오류상황 대응 부재 - 비어있거나 무의미한 catch 블록으로 예외 삼킴 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-ERR-03` | Node.js 부적절한 예외 처리 - catch에서 swallowed exception / console.log만 수행 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−6 |
| `KISA-JS-INPUT-01` | JavaScript 원시 SQL 또는 template literal에 외부 입력값이 결합되어 SQL 삽입 위험 | critical | block |  | javascript, typescript | `regex`, `js-taint`, `js-flow` (패턴·흐름) | 코드 | 예시 +4/−3 · 정답표 11 |
| `KISA-JS-INPUT-02` | JavaScript 코드 삽입 위험 - eval, new Function, setTimeout/setInterval(문자열) | critical | block |  | javascript, typescript | `regex`, `js-taint`, `ts-structure` (패턴·흐름·구조) | 코드 | 예시 +3/−3 · 정답표 12 |
| `KISA-JS-INPUT-03` | JavaScript 경로 조작 - fs.readFile / path.join에 외부 입력 직접 결합 | high | block |  | javascript, typescript | `regex`, `js-flow` (패턴·흐름) | 코드 | 예시 +5/−2 · 정답표 8 |
| `KISA-JS-INPUT-04` | JavaScript XSS 위험 - innerHTML/outerHTML/document.write/dangerouslySetInnerHTML | high | block |  | javascript, typescript | `regex`, `js-taint` (패턴·흐름) | 코드 | 예시 +5/−5 · 정답표 5 |
| `KISA-JS-INPUT-05` | Node.js에서 운영체제 명령어 삽입 - child_process.exec/execSync/spawn shell:true | critical | block |  | javascript, typescript, data | `regex`, `js-flow` (패턴·흐름) | 코드 | 예시 +3/−2 · 정답표 12 |
| `KISA-JS-INPUT-06` | Node.js 위험한 형식 파일 업로드 - multer 화이트리스트·MIME 검증 누락 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +2/−1 |
| `KISA-JS-INPUT-07` | Node.js 신뢰되지 않은 URL로 자동 리다이렉트 (Open Redirect) | high | block |  | javascript, typescript | `regex`, `js-flow` (패턴·흐름) | 코드 | 예시 +3/−3 · 정답표 8 |
| `KISA-JS-INPUT-08` | Node.js 부적절한 XML 외부개체(XXE) 참조 - libxmljs noent:true / sax-parser 외부엔티티 활성 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `KISA-JS-INPUT-09` | Node.js XML 삽입 - xpath.select에 사용자 입력 문자열 결합 (XPath Injection) | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-INPUT-10` | Node.js LDAP 삽입 - ldapjs filter에 사용자 입력 직접 결합 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-INPUT-11` | Node.js CSRF 보호 누락 - SameSite=None / csurf 미사용 / app.disable('etag') | high | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +2/−2 |
| `KISA-JS-INPUT-12` | Node.js 서버사이드 요청 위조 (SSRF) - 사용자 입력 URL을 검증 없이 fetch/axios/request | high | block |  | javascript, typescript | `regex`, `js-flow` (패턴·흐름) | 코드 | 예시 +3/−3 · 정답표 9 |
| `KISA-JS-INPUT-13` | 반사형 XSS - Express 응답에 사용자 입력 직접 결합 (res.send/write/end) | high | warn |  | javascript, typescript | `regex`, `js-flow` (패턴·흐름) | 코드 | 예시 +3/−4 · 정답표 10 |
| `KISA-JS-SEC-01` | Node.js 적절한 인증 없는 중요 기능 허용 - 현재 패스워드 미확인 / 재인증 누락 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-SEC-02` | Node.js 부적절한 인가 - 권한 검증 없이 삭제/수정 작업 수행 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−5 |
| `KISA-JS-SEC-04` | JavaScript에서 취약한 암호화 알고리즘 사용 (MD5/SHA1/DES/RC4) | high | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−2 |
| `KISA-JS-SEC-05` | Node.js 암호화되지 않은 중요정보 - 평문 저장/전송 (DB INSERT, socket.emit, http URL) | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-SEC-06` | JavaScript 하드코드된 중요정보 - secret / API key 변수 리터럴 | critical | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−2 · 정답표 2 |
| `KISA-JS-SEC-07` | Node.js 충분하지 않은 키 길이 - RSA<2048 / ECC<224 / 약한 DH 그룹 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-SEC-08` | Node.js 적절하지 않은 난수 값 사용 - Math.random / Date.now seed / 고정 seed | high | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-SEC-09` | JavaScript 취약한 패스워드 처리 - 평문 비교 / 길이 검증 누락 / Math.random 토큰 | high | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +2/−2 |
| `KISA-JS-SEC-11` | Node.js 부적절한 인증서 유효성 검증 - rejectUnauthorized:false / NODE_TLS_REJECT_UNAUTHORIZED=0 | high | block |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `KISA-JS-SEC-12` | Node.js 영속 쿠키 / 안전하지 않은 쿠키 속성 - 과도한 만료 / secure·httpOnly 누락 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-JS-SEC-13` | 주석문 안에 비밀번호·계정·키가 적혀 있습니다 | high | block | likely | javascript, typescript | `regex` (패턴) | 코드 | 예시 +5/−10 |
| `KISA-JS-TIME-01` | Node.js 종료되지 않는 반복문 또는 재귀 함수 - 기본 케이스 누락으로 스택 오버플로 | medium | warn |  | javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−5 |

### rules/kisa-python/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `KISA-PY-API-01` | Python DNS lookup에 의존한 보안결정 - socket.gethostbyname 결과로 trust 판정 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-CODE-01` | Python Null(None) 역참조 - dict.get()/os.environ.get()/re.match() 결과를 None 검사 없이 사용 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-CODE-02` | Python 부적절한 자원 해제 - open/connect without with-block | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 |
| `KISA-PY-CODE-03` | Python에서 신뢰할 수 없는 데이터의 역직렬화 (pickle/marshal/shelve) | critical | block |  | python | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +4/−2 · 정답표 6 |
| `KISA-PY-ENCAP-01` | Python 잘못된 세션에 의한 데이터 노출 - 클래스 변수에 request 데이터 대입 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-ENCAP-02` | Python 제거되지 않은 디버그 코드 - pdb/breakpoint/IPython.embed 및 app.debug=True | high | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-ENCAP-03` | Python Public 메소드에서 Private 멤버를 그대로 반환 (return self.__x without copy) | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-ENCAP-04` | Python Private 배열에 Public 데이터 직접 대입 - self.__x = input without copy | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-ERR-01` | Python 오류 메시지 정보 노출 - 예외/traceback을 응답으로 반환 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 1 |
| `KISA-PY-ERR-02` | Python 오류상황 대응 부재 - except 블록을 pass/...로 비우는 패턴 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-ERR-03` | Python 부적절한 예외 처리 - bare except / 광범위 except Exception 단독 캐치 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `KISA-PY-INPUT-01` | Python 원시 SQL에 외부 입력값이 직접 결합되어 SQL 삽입 위험이 있습니다 | critical | block |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 2 |
| `KISA-PY-INPUT-02` | Python 코드 삽입 위험 - eval/exec/compile 사용 | critical | block |  | python | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +3/−3 · 정답표 4 |
| `KISA-PY-INPUT-03` | Python 경로 조작 - 외부 입력이 파일 경로에 직접 결합 | high | block |  | python | `regex`, `python-flow` (패턴·흐름) | 코드 | 예시 +8/−8 · 정답표 9 |
| `KISA-PY-INPUT-04` | Python XSS - Jinja2 \|safe / Markup / autoescape=False / mark_safe 사용 | high | block |  | python | `regex`, `python-flow` (패턴·흐름) | 코드 | 예시 +2/−2 · 정답표 6 |
| `KISA-PY-INPUT-05` | Python에서 운영체제 명령어 삽입 위험 - os.system/os.popen/shell=True | critical | block |  | python, data | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +3/−2 · 정답표 10 |
| `KISA-PY-INPUT-06` | Python 위험한 형식 파일 업로드 - 확장자·MIME 미검증 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +2/−1 |
| `KISA-PY-INPUT-07` | Python Open Redirect - 검증 없는 redirect/HttpResponseRedirect | high | warn |  | python | `regex`, `python-flow` (패턴·흐름) | 코드 | 예시 +3/−3 · 정답표 5 |
| `KISA-PY-INPUT-08` | Python XXE - 외부 엔티티 해석이 켜진 XML 파서 사용 (lxml/sax/xml.dom) | high | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `KISA-PY-INPUT-09` | Python XPath/XQuery 삽입 - 문자열 결합으로 만든 XPath 쿼리 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-INPUT-10` | Python LDAP 삽입 - 이스케이프 없는 사용자 입력의 LDAP 필터 결합 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-INPUT-11` | Python CSRF 보호 우회 - csrf_exempt / WTF_CSRF_ENABLED=False | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 1 |
| `KISA-PY-INPUT-12` | Python SSRF - 사용자 입력 URL을 검증 없이 requests/urllib에 전달 | high | block |  | python | `regex`, `python-flow` (패턴·흐름) | 코드 | 예시 +3/−3 · 정답표 6 |
| `KISA-PY-INPUT-13` | Python HTTP 응답분할 - 응답 헤더/쿠키에 사용자 입력을 CR/LF 필터링 없이 삽입 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +2/−3 |
| `KISA-PY-INPUT-14` | Python 정수형 오버플로우 - numpy 고정 비트(int8/16/32/64) dtype 연산 시 입력 범위 미검사 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +4/−5 |
| `KISA-PY-INPUT-15` | Python 보안 결정에 사용되는 부적절한 입력값 - 쿠키·히든필드·환경변수로 권한 판단 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +4/−3 |
| `KISA-PY-INPUT-16` | Python 포맷 스트링 삽입 - 사용자 입력을 str.format / % 포맷 문자열로 직접 사용 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-SEC-01` | Python 적절한 인증 없는 중요 기능 허용 - 패스워드 변경·재설정·관리자 액션의 재인증 누락 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +4/−3 |
| `KISA-PY-SEC-02` | Python 부적절한 인가 - 권한 확인 없이 .objects.delete()/update() 수행 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-SEC-03` | Python 중요한 자원에 대한 잘못된 권한 설정 - os.chmod 0o777/0o666 world-writable | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +5/−4 |
| `KISA-PY-SEC-04` | Python에서 취약한 암호화 알고리즘 사용 (MD5/SHA1/DES/RC4) | high | warn |  | python | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +3/−2 · 정답표 3 |
| `KISA-PY-SEC-05` | Python 중요정보 평문 저장·전송 (DB 비밀번호 평문 저장 / 평문 소켓 전송) | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-SEC-06` | Python 하드코드된 중요정보 - 비밀번호·DB 접속·서명키 리터럴 | critical | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−2 · 정답표 6 |
| `KISA-PY-SEC-07` | Python 충분하지 않은 키 길이 사용 (RSA<2048 / ECC<224 / AES<128) | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-SEC-08` | Python 보안 목적에 부적절한 난수 사용 (random / numpy.random / 고정 seed) | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 2 |
| `KISA-PY-SEC-09` | Python 취약한 패스워드 허용 - 복잡도·길이 검증 없는 회원가입/변경 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +5/−4 |
| `KISA-PY-SEC-10` | Python 부적절한 전자서명 확인 - 서명 검증 없이 다운로드/복호화한 코드 실행 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +3/−4 |
| `KISA-PY-SEC-11` | Python 부적절한 인증서 유효성 검증 (verify=False / CERT_NONE / check_hostname=False) | high | block |  | python | `regex` (패턴) | 코드 | 예시 +2/−4 · 정답표 2 |
| `KISA-PY-SEC-12` | Python 안전하지 않은 쿠키 설정 (httponly=False / secure=False / 과도한 max_age) | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-SEC-13` | Python 주석문 안에 포함된 시스템 주요정보 - 주석에 박힌 ID·패스워드·API 키 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +6/−7 |
| `KISA-PY-SEC-14` | Python 솔트 없이 일방향 해시 함수로 비밀번호 저장 | high | warn |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 1 |
| `KISA-PY-SEC-15` | Python 무결성 검사 없는 코드 다운로드 - 원격 코드 fetch 후 해시·서명 미검증 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +7/−4 |
| `KISA-PY-SEC-16` | Python 반복된 인증시도 제한 부재 - 로그인 함수에서 lockout/rate-limit 부재 | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `KISA-PY-TIME-01` | Python TOCTOU - 검사시점과 사용시점 분리 (os.access 후 open) | medium | warn |  | python | `regex` (패턴) | 코드 | 예시 +1/−2 |
| `KISA-PY-TIME-02` | Python 종료되지 않는 반복문/재귀 - 입력값 종료 조건 검증 누락 | medium | warn |  | python | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +2/−2 |

### rules/owasp-llm-2025/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `GOV-AI-GUARDRAIL-OFF-001` | AI 서비스의 안전 필터를 코드에서 끕니다 (BLOCK_NONE · safety_checker=None) | medium | warn | pattern-only | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +6/−7 |

### rules/platform-security/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `GOV-CHROME-EXT-HEADER-STRIP-001` | 브라우저 확장이 응답 보안 헤더를 제거하거나 원격 코드를 로드합니다 | critical | block | confirmed | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 |
| `GOV-CHROME-EXT-MESSAGE-001` | 브라우저 확장 메시지 핸들러가 발신자 검증 없이 민감 API 를 호출합니다 | high | block | likely | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 |
| `GOV-CHROME-EXT-PERMISSION-001` | 브라우저 확장 manifest 의 권한·연결·업데이트 설정이 넓습니다 | medium | warn | likely |  | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-DEPLOY-IMAGE-LATEST-001` | 컨테이너 이미지를 :latest 로 받습니다 — 구성요소 버전이 고정되지 않습니다 | low | warn | pattern-only | data | `regex` (패턴) | 코드 | 예시 +3/−5 |
| `GOV-ELECTRON-HARDENING-001` | Electron 배포 강화 설정이 빠져 있습니다 (fuses · 내비게이션/권한 핸들러) | medium | warn | likely | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 |
| `GOV-ELECTRON-IPC-BRIDGE-001` | Electron IPC 경계가 넓습니다 (범용 contextBridge · 발신자 미검증 ipcMain 핸들러 · 미검증 openExternal) | high | block | likely | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 |
| `GOV-ELECTRON-WEBPREFS-001` | Electron 렌더러에 Node 권한을 주는 webPreferences 가 켜져 있습니다 | critical | block | likely | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-MCP-SERVER-001` | MCP 서버 구현이 보안 지침을 벗어났습니다 (도구 인자 미검증 · 전송 바인딩/Origin · 토큰 전달 · 메타데이터 조회) | high | block | likely | python, javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-VSCODE-EXT-TRUST-001` | VS Code 확장이 신뢰 경계를 지키지 않습니다 (Workspace Trust · 설정값 실행 · webview CSP · 메시지 경계) | high | block | likely | javascript, typescript | `ecosystem-surface` (맥락) | 프로젝트 | `test_round40_ecosystem.py` · 예시 +1/−1 · 정답표 1 |

### rules/scanner-builtin/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `GOV-AGENT-EXCESSIVE-AUTHORITY-001` | AI 에이전트가 확인 없이 삭제·전송·DB변경을 수행할 수 있습니다 | critical | block |  | python, javascript, typescript | `regex`, `trust-boundary` (패턴·흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +6/−14 · 정답표 3 |
| `GOV-AI-PUBLIC-SHARE-001` | AI 데모 화면을 인증 없이 외부에 공개 (Gradio share·전체 바인드) | high | block | likely | python | `regex` (패턴) | 코드 | 예시 +3/−4 · 정답표 1 |
| `GOV-ARCHIVE-EXTRACT-001` | tar 압축을 검사 없이 전체 풀기 - 압축 속 경로로 임의 위치에 파일 쓰기 | medium | warn | likely | python | `regex` (패턴) | 코드 | 예시 +3/−4 · 정답표 2 |
| `GOV-AUTH-BYPASS-PARAM-001` | 요청 값으로 인증을 건너뛰는 숨은 매개변수(bypass·backdoor·skip_auth 등) | high | warn |  | python, javascript, typescript | `regex`, `trust-boundary` (패턴·흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +3/−3 · 정답표 3 |
| `GOV-AUTH-DEFAULT-CREDENTIALS-001` | 코드에 적힌 고정 계정으로 로그인 판정 - 누구나 아는 비밀번호로 관리자 접근 | high | block | likely | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +4/−5 · 정답표 2 |
| `GOV-AUTH-JWT-DECODE-001` | 서명을 검증하지 않은 JWT 디코드 결과로 권한을 판단합니다 | high | warn | likely | javascript, typescript | `trust-boundary` (흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +2/−3 · 정답표 2 |
| `GOV-AUTH-JWT-VERIFY-001` | JWT 서명 검증을 끄거나 none 알고리즘을 허용 - 토큰 위조로 인증 우회 | high | block | confirmed | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +6/−5 · 정답표 3 |
| `GOV-AUTHZ-ADMIN-POSTURE-001` | 관리자·민감 경로에 서버측 인증·인가 검사 근거가 없습니다 (미확인) | high | warn | likely | python, javascript, typescript | `authz-posture` (맥락) | 프로젝트 | `test_round42_authz_posture.py` · 예시 +1/−1 · 정답표 9 |
| `GOV-AUTHZ-CLIENT-GATE-001` | 공개 번들 환경변수의 비밀·PIN 또는 브라우저 저장소만으로 세운 관리자 관문 | high | warn | likely | javascript, typescript | `authz-posture` (맥락) | 프로젝트 | `test_round42_authz_posture.py` · 예시 +1/−1 · 정답표 3 |
| `GOV-AUTHZ-OBJECT-001` | 요청 식별자로 개인 자원을 바로 조회하며 소유 확인 근거가 없습니다 (사람 점검) | medium | warn | pattern-only | python, javascript, typescript | `authz-posture` (맥락) | 프로젝트 | `test_authz_structure_wp1.py` · 예시 +1/−1 · 정답표 2 |
| `GOV-AUTHZ-STATE-CHANGE-001` | 상태를 바꾸는 진입점에 인증 검사 근거가 없습니다 (미확인) | high | warn | likely | python, javascript, typescript | `authz-posture` (맥락) | 프로젝트 | `test_authz_structure_wp1.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-CERT-IN-SOURCE-001` | 인증서 파일이 소스에 함께 들어 있습니다 - 만료·교체 관리를 확인하세요 | low | warn | confirmed |  | `regex` (패턴) | 코드 | 예시 +1/−1 |
| `GOV-CMD-INJECTION-001` | 외부 입력이 운영체제 명령으로 실행될 수 있습니다 | critical | block |  | python, data | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 3 |
| `GOV-CODE-EXEC-001` | 문자열을 코드로 실행하는 위험한 함수가 사용되었습니다 | critical | block |  | python, data | `regex` (패턴) | 코드 | 예시 +3/−6 · 정답표 3 |
| `GOV-CORS-CREDENTIALS-001` | CORS 전체 허용(또는 요청 출처 그대로 허용) + 자격증명 허용 - 다른 사이트가 로그인 상태로 응답을 읽음 | high | block | likely | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +6/−5 · 정답표 5 |
| `GOV-DB-RLS-OFF-001` | 행 단위 보안(RLS) 해제 또는 전부 허용 정책 - 공개 키로 테이블 전체 접근 | high | block | likely | sql | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `GOV-DEBUG-ENDPOINT-001` | 운영 코드에 남은 개발·시험용 경로(/debug·/test·/console 등) | medium | warn |  | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +4/−4 |
| `GOV-DEBUG-ENV-EXPOSE-001` | 환경변수 전체를 응답으로 반환 - 비밀값 일괄 노출 | high | block | confirmed | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−3 · 정답표 1 |
| `GOV-EXTERNAL-PLAINTEXT-001` | 외부 서버와 암호화하지 않은 통신(http://·ws://) | medium | warn |  | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +2/−5 |
| `GOV-FLASK-DEBUG-001` | Flask 디버그 모드 활성화 - 운영 배포 시 RCE/정보 노출 | high | block |  | python | `regex` (패턴) | 코드 | 예시 +2/−2 · 정답표 2 |
| `GOV-HTML-DOM-XSS-001` | DOM 기반 XSS - 인라인 스크립트에서 location 값을 그대로 출력 | high | block |  | html | `regex` (패턴) | 코드 | 예시 +1/−1 |
| `GOV-HTML-MIXED-CONTENT-001` | HTTP 혼합 콘텐츠 - HTTPS 페이지에서 http:// 리소스 로드 | medium | warn |  | html | `regex` (패턴) | 코드 | 예시 +1/−2 · 정답표 1 |
| `GOV-INTERNAL-NET-001` | 내부망 IP 또는 사설망 주소가 코드에 포함되어 있습니다 | high | block |  |  | `regex` (패턴) | 코드 | 예시 +3/−3 |
| `GOV-JS-PROTOTYPE-POLLUTION-001` | 외부 키로 객체를 재귀 병합하면서 __proto__·constructor 를 거르지 않습니다 (프로토타입 오염) | high | warn | likely | javascript, typescript | `trust-boundary` (흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +2/−5 · 정답표 1 |
| `GOV-LLM-OUTPUT-HANDLING-001` | AI 응답이 검증 없이 실행되거나 화면에 표시될 수 있습니다 | high | block |  | python, javascript, typescript, java | `regex`, `trust-boundary` (패턴·흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +4/−6 · 정답표 3 |
| `GOV-LLM-PII-PROMPT-001` | 개인정보 또는 내부정보가 AI 프롬프트로 전송될 수 있습니다 | critical | block |  | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−8 · 정답표 1 |
| `GOV-LLM-PROMPT-INJECTION-001` | 신뢰할 수 없는 입력이 LLM 프롬프트에 그대로 결합됩니다 | high | warn |  | python, javascript, typescript | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +1/−2 · 정답표 1 |
| `GOV-NOSQL-INJECTION-001` | NoSQL 조회 조건에 요청 값을 그대로 사용 - 연산자 주입으로 인증 우회·전체 조회 | high | warn |  | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +3/−4 · 정답표 2 |
| `GOV-OBFUSCATED-EXEC-001` | 인코딩·압축으로 감춘 코드를 실행합니다(Python exec·eval + base64·zlib·marshal) | critical | block | confirmed | python | `regex` (패턴) | 코드 | 예시 +4/−3 |
| `GOV-OBFUSCATED-EXEC-002` | 인코딩으로 감춘 코드를 실행합니다(JS eval·Function + atob·Buffer·fromCharCode) | critical | block | confirmed | javascript, typescript | `regex` (패턴) | 코드 | 예시 +4/−3 |
| `GOV-PATH-BOUNDARY-001` | 경로 경계 검사 우회 - startsWith(루트) 접두어 비교에 구분자 없음 | medium | warn | pattern-only | javascript, typescript, python | `regex` (패턴) | 코드 | 예시 +5/−6 · 정답표 1 |
| `GOV-PII-ACCOUNT-001` | 계좌번호로 보이는 값이 코드에 포함되어 있습니다 | medium | warn | pattern-only |  | `regex` (패턴) | 코드 | 예시 +3/−6 · 정답표 1 |
| `GOV-PII-CARD-001` | 결제 카드번호로 보이는 값이 코드에 있습니다 | critical | block | likely |  | `regex` (패턴) | 코드 | 예시 +2/−5 |
| `GOV-PII-DATAFILE-001` | 개인정보가 담긴 데이터 파일입니다 - 주민번호·휴대전화·카드번호가 여러 건 든 CSV·엑셀·텍스트·로그는 반출·커밋 대상이 아닙니다 | high | block |  | text | `pii-datafile` (맥락) | 프로젝트 | `test_pii_datafile_r9.py` · 예시 +1/−1 |
| `GOV-PII-DRIVER-LICENSE-001` | 운전면허번호로 보이는 값이 코드에 포함되어 있습니다 | high | warn | likely |  | `regex` (패턴) | 코드 | 예시 +3/−6 · 정답표 1 |
| `GOV-PII-EMAIL-001` | 실제 이메일 주소로 보이는 값이 포함되어 있습니다 | medium | warn | pattern-only |  | `regex` (패턴) | 코드 | 예시 +3/−7 |
| `GOV-PII-EXFIL-001` | 암호화 의무 개인정보를 외부 서버로 보냅니다 - 주민번호·계좌·카드번호 등이 정화 없이 외부 주소로 전송됩니다 | high | warn |  | python, javascript, typescript | `python-flow`, `js-flow` (흐름) | 코드 | `test_p2_r12.py` · 예시 +2/−4 |
| `GOV-PII-FRN-001` | 외국인등록번호로 보이는 값이 코드에 포함되어 있습니다 | high | warn | likely |  | `regex` (패턴) | 코드 | 예시 +3/−6 · 정답표 2 |
| `GOV-PII-LOG-001` | 개인정보를 로그에 그대로 출력합니다 - 로그 파일·콘솔에 주민번호·연락처가 남습니다 | high | warn |  | python, javascript, typescript | `python-flow`, `js-flow` (흐름) | 코드 | `test_pii_flows_r8.py` `test_pii_flows_adv_r8.py` · 예시 +2/−2 · 정답표 1 |
| `GOV-PII-ORGPATTERN-001` | 기관이 정한 개인정보·식별자 패턴이 발견됐습니다 - 사번·민원번호 등 기관 패턴 파일(--pii-patterns)에 등록된 형식 | medium | warn |  | text, python, javascript, typescript | `org-pii-patterns` (맥락) | 프로젝트 | `test_pii_datafile_r9.py` · 예시 +1/−1 |
| `GOV-PII-PASSPORT-001` | 여권번호로 보이는 값이 코드에 포함되어 있습니다 | high | warn | likely |  | `regex` (패턴) | 코드 | 예시 +3/−6 · 정답표 2 |
| `GOV-PII-PHONE-001` | 휴대폰번호로 보이는 값이 코드에 포함되어 있습니다 | high | block | pattern-only |  | `regex` (패턴) | 코드 | 예시 +4/−7 · 정답표 1 |
| `GOV-PII-RRN-001` | 주민등록번호로 보이는 값이 코드에 포함되어 있습니다 | critical | block |  |  | `regex` (패턴) | 코드 | 예시 +3/−8 · 정답표 5 |
| `GOV-PII-STORE-001` | 개인정보를 평문으로 파일에 저장합니다 - 주민번호·계좌·비밀번호 등 암호화 대상이 그대로 기록됩니다 | high | warn |  | python, javascript, typescript | `python-flow`, `js-flow` (흐름) | 코드 | `test_pii_flows_r8.py` `test_pii_flows_adv_r8.py` · 예시 +2/−3 |
| `GOV-RESPONSE-SECRET-001` | 응답 본문에 비밀·로그인 링크 노출 - 비밀번호·API 키·개발용 로그인 URL 반환 | medium | warn | pattern-only | javascript, typescript, python | `regex` (패턴) | 코드 | 예시 +6/−6 · 정답표 2 |
| `GOV-REVERSE-SHELL-001` | 리버스 셸·원격 셸 연결 코드 | critical | block | confirmed | python, javascript, typescript, shell, powershell, data, config | `regex` (패턴) | 코드 | 예시 +4/−3 |
| `GOV-SECRET-APIKEY-001` | API 키 또는 비밀번호로 보이는 값이 코드에 포함되어 있습니다 | critical | block |  |  | `regex` (패턴) | 코드 | 예시 +14/−25 · 정답표 13 |
| `GOV-SECRET-CONFIG-001` | 설정 파일에 따옴표 없이 적힌 비밀번호·키·토큰 | critical | block |  | config, data | `regex` (패턴) | 코드 | 예시 +4/−4 |
| `GOV-SECRET-CONNSTR-001` | DB·서비스 접속 문자열 안의 비밀번호(URL 자격증명·ConnectionString) | critical | block |  |  | `regex` (패턴) | 코드 | 예시 +4/−8 |
| `GOV-SECRET-JWT-001` | JWT 토큰 하드코드 - 소스에 박힌 JSON Web Token | critical | block |  |  | `regex` (패턴) | 코드 | 예시 +1/−2 · 정답표 1 |
| `GOV-SECRET-KEYFILE-001` | 비밀 자재로 보이는 값이 파일에 그대로 저장되어 있습니다 | high | warn | likely |  | `secret-file` (맥락) | 프로젝트 | `test_round5_install_and_secrets.py` · 예시 +1/−1 |
| `GOV-SECRET-PRIVATEKEY-001` | 개인키 또는 인증서 비밀값이 코드에 포함되어 있습니다 | critical | block | confirmed |  | `regex` (패턴) | 코드 | 예시 +2/−2 |
| `GOV-SECRET-PROVIDER-TOKEN-001` | 서비스 공급자 토큰 형식의 값이 코드에 포함되어 있습니다 — 접두·길이가 그 공급자 발급 키와 같습니다 | critical | warn | likely |  | `regex` (패턴) | 코드 | 예시 +5/−7 · 정답표 14 |
| `GOV-SECRET-WEAK-KEY-001` | 서명·세션 비밀키가 짧은 고정 문자열 - 토큰·세션 위조 | high | block | likely | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +6/−8 · 정답표 2 |
| `GOV-SQL-DDL-DYNAMIC-001` | DDL·PRAGMA 문을 문자열로 조립합니다 - 값의 출처를 확인하세요 | medium | warn |  | python | `python-ast` (구조) | 코드 | `test_round2_fixes.py` · 예시 +2/−2 |
| `GOV-SQL-INJECTION-001` | SQL 문장을 문자열로 조립합니다 - 사용자 입력이 닿으면 위험합니다 | critical | block |  | python | `regex`, `python-ast` (패턴·구조) | 코드 | 예시 +3/−2 · 정답표 8 |
| `GOV-TEMPFILE-INSECURE-001` | 예측 가능한 임시 파일(mktemp·/tmp 고정 이름)에 업무자료를 씁니다 | medium | warn |  | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +2/−4 |
| `GOV-UPLOAD-FILENAME-001` | 올린 파일을 보낸 이름 그대로 저장 - 경로 조작·실행 파일 업로드 | high | warn | likely | python, javascript, typescript | `regex` (패턴) | 코드 | 예시 +4/−6 · 정답표 3 |
| `GOV-WEBHOOK-SIGNATURE-001` | 웹훅 진입점이 서명·비밀 검증 없이 요청 본문대로 상태를 바꿉니다 (미확인) | high | warn | likely | python, javascript, typescript | `trust-boundary` (흐름) | 코드 | `test_trust_boundary_wp2.py` · 예시 +2/−4 · 정답표 1 |

### rules/supply-chain/

| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |
|---|---|---|---|---|---|---|---|---|
| `GOV-CI-PERMISSIONS-001` | CI 워크플로의 토큰 권한이 과하거나 외부 PR 이 내부 러너에서 실행됩니다 | medium | warn | likely |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 |
| `GOV-CI-PWN-REQUEST-001` | CI 워크플로가 저장소 권한을 가진 채 외부 PR 의 코드를 체크아웃해 실행합니다 | critical | block | confirmed |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-CI-REMOTE-EXEC-001` | CI 가 원격 스크립트를 내려받아 검증 없이 바로 실행합니다 (curl \| sh) | high | block | confirmed |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-CI-SCRIPT-INJECTION-001` | CI 셸 스크립트에 PR 제목·본문·브랜치명 같은 사용자 제어 값이 그대로 삽입됩니다 | critical | block | confirmed |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-CI-SECRETS-DUMP-001` | CI 워크플로가 저장소 비밀값 전체를 한 번에 꺼냅니다 (toJSON(secrets)) | critical | block | confirmed |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-CI-UNPINNED-ACTION-001` | 서드파티 GitHub Action 을 commit SHA 가 아닌 태그·브랜치로 참조합니다 | medium | warn | likely |  | `ci-workflow` (맥락) | 프로젝트 | `test_round38_ci_workflow.py` · 예시 +1/−1 |
| `GOV-NPM-INSTALL-HOOK-001` | npm 설치 시점에 실행되는 스크립트(preinstall·postinstall)가 허용 목록 밖에 있습니다 | high | block | likely | javascript, typescript | `npm-surface` (맥락) | 프로젝트 | `test_round38_npm_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-NPM-LOCK-SOURCE-001` | npm 패키지를 공식 레지스트리 밖(비승인 호스트·git·URL·평문 HTTP)에서 받거나 무결성 값이 없습니다 | medium | warn | likely | javascript, typescript | `npm-surface` (맥락) | 프로젝트 | `test_round38_npm_surface.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-RUNTIME-EOL-001` | 프로젝트가 지원이 끝난(또는 임박한) 런타임 버전을 선언합니다 — Node.js·Python·Electron·Next.js | high | warn | likely |  | `runtime-version` (맥락) | 프로젝트 | `test_round38_runtime_version.py` · 예시 +1/−1 · 정답표 1 |
| `GOV-RUNTIME-OUTDATED-001` | 지원 중인 런타임·프레임워크이지만 알려진 보안 수정판보다 낮은 버전을 고정합니다 | high | warn | likely |  | `runtime-version` (맥락) | 프로젝트 | `test_round38_runtime_version.py` · 예시 +1/−1 |

## 3. 참조 룰 — 발견의 근거·출처로 인용되는 지식 룰

| 폴더 | 룰 수 | 출처 |
|---|---|---|
| `rules/intel/` | 1 | Aikido, OSV, Socket.dev |
| `rules/mois-49/` | 50 | 행정안전부 |
| `rules/nis-ai/` | 45 | 국가정보원 |
| `rules/owasp-agentic-2026/` | 10 | OWASP |
| `rules/owasp-aitg-v1/` | 4 | OWASP |
| `rules/owasp-llm-2025/` | 10 | OWASP |

## 4. 초안 — 사람이 승인하기 전에는 판정에 쓰이지 않음

- `rules/intel-proposed/` 6건

## 5. 외부 정보 — 소스 ↔ 보내는 것 ↔ 쓰는 판정

`gvskb update-intel` 이 받아 로컬 캐시에 두는 소스(캐시)와, 온라인 모드에서 검사 중 직접 묻는 끝점(실시간). 원칙 — 바깥으로 나가는 것은 패키지 이름·버전·생태계·CVE 만이며 소스코드·개인정보는 절대 나가지 않습니다. `GVSKB_MODE=offline` 이면 실시간 끝점은 부르지 않고 캐시만 봅니다. 쓰는 판정이 비어 있으면 '가져오기만 하는' 소스입니다.

| 소스 | 종류 | 계층 | 보내는 것 | 갱신 | 판정 변경 | 쓰는 판정(코드 자리) | 코드 |
|---|---|---|---|---|---|---|---|
| `cisa-kev` CISA 악용 확인 취약점(KEV) 목록 | 캐시 | 필수 | 없음(전체 JSON 내려받기) | 전체 스냅샷 | 바꿈 | check_package — 패키지 취약점 가운데 '실제 악용 중' 표시·차단 근거(tools/check_package.py)<br>gvskb intel promote — KEV 항목을 rules/intel-proposed 초안 룰로 제안(intel/promote.py)<br>deps 검사 신선도 — 필수 소스 3종 중 하나(intel/autopull.py ESSENTIAL_SOURCES) | `intel/sources/cisa_kev.py` |
| `endoflife` endoflife.date 지원 주기 | 캐시 | 보조 | 없음(제품 목록 전체 내려받기) | 전체 스냅샷 | 바꿈 | check_package·SBOM — 프레임워크·라이브러리 보안지원 종료(EOL) 표시(tools/eol.py) | `intel/sources/endoflife.py` |
| `epss-recent` FIRST EPSS 악용 가능성 점수 | 캐시 | 보조 | 없음(최근 1일 창 조회) | 창 누적(CVE 별 최신 점수 유지) | 참고만 | check_package — KEV 신호에 EPSS 점수를 덧붙여 조치 우선순위 설명(tools/check_package.py _enrich_with_epss_nvd) | `intel/sources/epss.py` |
| `knvd-security-notice` KISA KNVD 보안공지 RSS(knvd-security-notice) | 캐시 | 보조 | 없음(RSS 전체 내려받기) | 창 누적(링크 기준) | 참고만 | check_package — OSV 발견에 같은 CVE 의 한국어 공지 링크를 증적으로 첨부(intel/lookup.py knvd_notices_for) | `intel/sources/knvd.py` |
| `knvd-public-vuln` KISA KNVD 보안공지 RSS(knvd-public-vuln) | 캐시 | 보조 | 없음(RSS 전체 내려받기) | 창 누적(링크 기준) | 참고만 | check_package — OSV 발견에 같은 CVE 의 한국어 공지 링크를 증적으로 첨부(intel/lookup.py knvd_notices_for) | `intel/sources/knvd.py` |
| `nvd-recent` NIST NVD CVE(최근 변경분) | 캐시 | 보조 | 없음(최근 7일 변경 창 조회 — 이름·버전은 보내지 않음) | 창 누적(최신 변경 우선) | 참고만 | check_package — KEV 신호에 CVSS·설명 보강(tools/check_package.py _enrich_with_epss_nvd) | `intel/sources/nvd.py` |
| `osv-malicious` OSV.dev 악성 패키지 권고(MAL-) | 캐시 | 필수 | 없음(생태계별 전체 zip 내려받기) | 전체 스냅샷 | 바꿈 | check_package 오프라인·로컬 악성 대조 — 이름 색인(intel/name_index.py)·버전 범위 판정(tools/check_package.py)<br>관문 — 악성 패키지 차단 기준(gate.py 'malicious')<br>deps 검사 신선도 — 필수 소스(intel/autopull.py ESSENTIAL_SOURCES) | `intel/sources/osv.py` |
| `osv-vulns` OSV.dev 취약점 권고(버전 범위 포함) | 캐시 | 필수 | 없음(생태계별 전체 zip 내려받기) | 전체 스냅샷 | 바꿈 | check_package 오프라인·로컬 CVE 대조 — 설치 버전이 영향 범위에 드는지(tools/check_package.py _offline_vuln_hits)<br>SBOM 취약점 열(sbom.py)<br>deps 검사 신선도 — 필수 소스(intel/autopull.py ESSENTIAL_SOURCES) | `intel/sources/osv.py` |
| `osv-query` OSV.dev 취약점 질의 | 실시간 | 온라인 모드만 | 패키지 이름·버전·생태계 | 요청마다 | 바꿈 | check_package 온라인 취약점 대조(tools/check_package.py) | `tools/check_package.py` |
| `pypi-json` PyPI 패키지 메타데이터 | 실시간 | 온라인 모드만 | 패키지 이름(·버전) | 요청마다 | 바꿈 | check_package 신뢰 신호 — 등록일·배포자·저장소·다운로드(tools/package_metadata.py) | `tools/package_metadata.py` |
| `npm-registry` npm 레지스트리 메타데이터 | 실시간 | 온라인 모드만 | 패키지 이름 | 요청마다 | 바꿈 | check_package 신뢰 신호(tools/package_metadata.py)<br>벤더 번들 버전 식별(tools/vendor_bundle.py) | `tools/package_metadata.py · tools/vendor_bundle.py` |

## 6. 기준 ↔ 룰 — 어떤 기준의 어느 조항을 어느 룰이 보나

출처 등록부 `rules/SOURCES.yaml`(정본 이름) 기준으로 센다. 룰 머리말의 `sources:` 는 등록부와 글자 그대로 같아야 하고(`gvskb validate-rules` WARN `source-unregistered`, `scripts/normalize_sources.py --check`), 조항은 `item:` 에 적는다. **조항** = 그 기준의 조항 하나를 참조 룰 하나로 옮긴 폴더의 룰 수. **탐지 룰이 닿는 조항** = 조항 룰과 탐지 룰이 related_baseline 또는 CWE 로 이어진 것(보고서의 행안부 49 결과표와 같은 근거). 닿지 않는 조항은 보고서에 "자동 탐지 없음 — 사람 점검"으로 적힌다. **다시 볼 때** = 인용 룰 중 가장 이른 `review_due`. **최신판 확인** = 등록부 `checked_at`(공식 배포처에서 최신판을 확인한 날); 후속 판이 나온 기준은 '→ 후속 key' 로 적고 그 기준을 인용하는 룰에는 validate-rules 가 WARN `source-superseded` 를 낸다.

| 기준 | 판 | 종류 | 인용 룰 (탐지 / 참조) | 인용 조항 | 조항 | 탐지 룰이 닿는 조항 | 다시 볼 때 | 최신판 확인 |
|---|---|---|---|---|---|---|---|---|
| [개인정보보호위원회 「개인정보 보호법」](https://www.law.go.kr/lsLinkCommonInfo.do?lsJoLnkSeq=1006184231) |  | 법령 | 9 / 0 | 5 | — | — | 2027-02-28 | 2026-12-25 |
| 개인정보보호위원회 「개인정보의 안전성 확보조치 기준」 | 고시 제2026-9호 | 법령 | 9 / 0 | 8 | — | — | 2027-02-28 | 2026-12-12 |
| [한국인터넷진흥원 「암호 알고리즘 및 키 길이 이용 안내서」](https://seed.kisa.or.kr/kisa/reference/EgovGuide.do) | 2018.12 | 공공기준 | 1 / 0 | 0 | — | — | 2027-06-12 | 2026-12-12 |
| 한국인터넷진흥원 「JavaScript 시큐어코딩 가이드」 | 2023년 개정본 | 공공기준 | 40 / 0 | 38 | 36 | 36/36 | 2027-02-28 | 2026-12-12 |
| 한국인터넷진흥원 「Python 시큐어코딩 가이드」 | 2023년 개정본 | 공공기준 | 47 / 0 | 46 | 45 | 45/45 | 2027-06-04 | 2026-12-12 |
| [행정안전부 「행정기관 및 공공기관 정보시스템 구축·운영 지침」](https://www.law.go.kr/LSW/admRulLsInfoP.do?admRulId=33489&efYd=0) |  | 공공기준 | 2 / 0 | 0 | — | — | 2027-01-31 | 2026-12-25 |
| [행정안전부 「행정공공기관 웹사이트 구축운영 가이드」](https://www.mois.go.kr/frt/bbs/type001/commonSelectBoardArticle.do?bbsId=BBSMSTR_000000000045&nttId=83218) |  | 공공기준 | 1 / 0 | 0 | — | — | 2027-06-25 | 2026-12-25 |
| 행정안전부 「공공기관 개인정보 보호수준 평가 지표」 |  | 공공기준 | 1 / 0 | 1 | — | — | 2027-06-05 | 미확인 |
| [행정안전부 「소프트웨어 개발보안 가이드」](https://www.mois.go.kr/frt/bbs/type001/commonSelectBoardArticle.do?bbsId=BBSMSTR_000000000015&nttId=88956) | 2021.12 (5차 개정) | 공공기준 | 90 / 50 | 102 | 50 | 49/50 | 2027-01-31 | 2026-12-12 |
| [국가정보원 「국가·공공기관 AI보안 가이드북」](https://www.aikorea.go.kr/web/board/brdDetail.do?menu_cd=000011&num=144) | v2.0 (2025.12) | 공공기준 | 6 / 45 | 47 | 45 | 13/45 | 2026-12-31 | 2026-12-12 |
| 개인정보보호위원회 「생성형 AI 개발·활용을 위한 개인정보 처리 안내서」 | 2025.8 | 공공기준 | 1 / 0 | 0 | — | — | 2027-06-25 | 2026-12-12 |
| [CISA 「Secure by Design」](https://www.cisa.gov/sites/default/files/2023-10/Shifting-the-Balance-of-Cybersecurity-Risk-Principles-and-Approaches-for-Secure-by-Design-Software.pdf) |  | 국제기준 | 2 / 0 | 0 | — | — | 2027-06-25 | 2026-12-25 |
| MITRE 「CWE」 |  | 국제기준 | 3 / 0 | 3 | — | — | 2027-02-28 | 미확인 |
| [NIST 「SP 800-218 SSDF」](https://csrc.nist.gov/pubs/sp/800/218/final) |  | 국제기준 | 6 / 0 | 1 | — | — | 2027-04-15 | 2026-12-25 |
| [NIST 「SP 800-218A GenAI Profile」](https://csrc.nist.gov/pubs/sp/800/218/a/final) |  | 국제기준 | 1 / 0 | 0 | — | — | 2027-06-25 | 2026-12-25 |
| OWASP 「OWASP Top 10 for Agentic Applications 2026」 | 2026 | 국제기준 | 8 / 10 | 12 | 10 | 3/10 | 2027-04-24 | 2026-12-12 |
| OWASP 「OWASP AI Testing Guide」 | v1 | 국제기준 | 0 / 4 | 4 | 4 | 0/4 | 2027-06-12 | 2026-12-12 |
| OWASP 「OWASP API Security Top 10 2023」 |  | 국제기준 | 6 / 0 | 5 | — | — | 2027-05-21 | 미확인 |
| OWASP 「OWASP ASVS 5.0」 |  | 국제기준 | 11 / 0 | 5 | — | — | 2027-01-31 | 2026-12-12 |
| [OWASP 「OWASP Cheat Sheet Series」](https://cheatsheetseries.owasp.org/) |  | 국제기준 | 10 / 0 | 10 | — | — | 2027-04-24 | 2026-12-25 |
| OWASP 「Dependency confusion / substitution attacks」 |  | 국제기준 | 1 / 0 | 0 | — | — | 2027-04-24 | 미확인 |
| OWASP 「OWASP Top 10 for LLM Applications 2025」 | 2025 | 국제기준 | 0 / 0 | 0 | — | — | — | 2026-12-12 → 후속 `owasp-llm-top10-2026` |
| [OWASP 「OWASP Top 10 for LLM Applications 2026」](https://genai.owasp.org/top-10-for-llm-applications-2026/) | 2026 | 국제기준 | 3 / 10 | 11 | 10 | 6/10 | 2026-12-31 | 2026-12-25 |
| OWASP 「OWASP Top 10 2021」 |  | 국제기준 | 0 / 0 | 0 | — | — | — | 미확인 → 후속 `owasp-top10-2025` |
| [OWASP 「OWASP Top 10 2025」](https://owasp.org/Top10/2025/) |  | 국제기준 | 7 / 0 | 5 | — | — | 2027-05-21 | 2026-12-25 |
| OWASP 「OWASP Web Security Testing Guide」 |  | 국제기준 | 1 / 0 | 1 | — | — | 2027-05-21 | 미확인 |
| PCI Security Standards Council 「PCI DSS v4.0」 |  | 국제기준 | 1 / 0 | 1 | — | — | 2027-02-28 | 미확인 |
| Unicode Consortium 「UTS」 |  | 국제기준 | 2 / 0 | 1 | — | — | 2027-04-24 | 미확인 |
| CISA 「Known Exploited Vulnerabilities Catalog」 |  | 위협정보 | 0 / 0 | 0 | — | — | — | 미확인 |
| [OSV 「MAL- 시리즈 advisory」](https://osv.dev/vulnerability/MAL-2026-6435) |  | 위협정보 | 0 / 1 | 1 | — | — | 2027-06-25 | 2026-12-25 |

자동 탐지가 닿지 않는 조항(참조 룰로만 있음 — 보고서에서 사람 점검으로 넘김):

- 「소프트웨어 개발보안 가이드」 1곳: `MOIS-49-CODE-04`
- 「국가·공공기관 AI보안 가이드북」 32곳: `NIS-AI-M03`, `NIS-AI-M04`, `NIS-AI-M05`, `NIS-AI-M06`, `NIS-AI-M07`, `NIS-AI-M08`, `NIS-AI-M09`, `NIS-AI-M10`, `NIS-AI-M14`, `NIS-AI-M16`, `NIS-AI-M18`, `NIS-AI-M20`, `NIS-AI-M21`, `NIS-AI-M22`, `NIS-AI-M23`, `NIS-AI-M24`, `NIS-AI-M25`, `NIS-AI-M26`, `NIS-AI-M27`, `NIS-AI-M28`, `NIS-AI-M29`, `NIS-AI-M30`, `NIS-AI-T01`, `NIS-AI-T02`, `NIS-AI-T04`, `NIS-AI-T05`, `NIS-AI-T06`, `NIS-AI-T09`, `NIS-AI-T10`, `NIS-AI-T11`, `NIS-AI-T12`, `NIS-AI-T15`
- 「OWASP Top 10 for Agentic Applications 2026」 7곳: `OWASP-AGENTIC-2026-ASI03`, `OWASP-AGENTIC-2026-ASI04`, `OWASP-AGENTIC-2026-ASI06`, `OWASP-AGENTIC-2026-ASI07`, `OWASP-AGENTIC-2026-ASI08`, `OWASP-AGENTIC-2026-ASI09`, `OWASP-AGENTIC-2026-ASI10`
- 「OWASP AI Testing Guide」 4곳: `AITG-V1-APP`, `AITG-V1-DATA`, `AITG-V1-INFRA`, `AITG-V1-MODEL`
- 「OWASP Top 10 for LLM Applications 2026」 4곳: `OWASP-LLM-2025-04`, `OWASP-LLM-2025-08`, `OWASP-LLM-2025-09`, `OWASP-LLM-2025-10`

공식 문서·사고 사례·기관 내부 근거(기준이 아니라 룰의 계기·설명 근거):

| 발행처 | 문서 | 종류 | 인용 룰 | 인용 항목 |
|---|---|---|---|---|
| Anthropic | Claude Code 문서 | 공식문서 | 2 | Hooks / Settings<br>Settings / Permissions |
| Electron | Electron 문서 | 공식문서 | 4 | Electron Fuses<br>Electron Releases — supported versions<br>Security — Checklist<br>Security — Checklist (contextBridge · validate IPC sender · shell.openExternal) |
| Flask | Flask 문서 | 공식문서 | 1 | Flask Security Considerations |
| GitHub | GitHub 문서·공지 | 공식문서 | 6 | Securely using pull_request_target<br>Security hardening for GitHub Actions<br>Security hardening for GitHub Actions — Permissions / self-hosted runners<br>Security hardening for GitHub Actions — Understanding the risk of script injections<br>Security hardening for GitHub Actions — Using third-party actions<br>npm 12 disables dependency install scripts by default (2026-07) |
| GitHub Security Lab | Keeping your GitHub Actions and workflows secure | 공식문서 | 1 | Preventing pwn requests |
| gitleaks | gitleaks 기본 룰 설정 | 공식문서 | 1 | anthropic-api-key · anthropic-admin-api-key · aws-access-token · aws-amazon-bedrock-api-key-long-lived · gitlab-deploy-token · gitlab-runner-authentication-token · gitlab-ptt · gitlab-oauth-app-secret · gitlab-kubernetes-agent-token · gitlab-feed-token · gitlab-incoming-mail-token · gitlab-scim-token · gitlab-cicd-job-token · huggingface-access-token · huggingface-organization-api-token · perplexity-api-key · slack-webhook-url · slack-app-token · microsoft-teams-webhook · pypi-upload-token · notion-api-token · linear-api-key · postman-api-token · databricks-api-token · digitalocean-access-token · digitalocean-refresh-token · grafana-cloud-api-token · grafana-service-account-token · sentry-user-token · vault-service-token · vault-batch-token · shopify-access-token · shopify-custom-access-token · shopify-private-app-access-token · shopify-shared-secret · stripe-access-token · square-access-token · sendinblue-api-token · planetscale-api-token · planetscale-oauth-token · planetscale-password · doppler-api-token · dynatrace-api-token · age-secret-key · 1password-service-account-token · heroku-api-key-v2 · flyio-access-token · pulumi-api-token · rubygems-api-token · prefect-api-token · readme-api-token · alibaba-access-key-id · twilio-api-key · hashicorp-tf-api-token · openshift-user-token · sourcegraph-access-token |
| Google | Chrome Extensions 문서 | 공식문서 | 3 | Declare permissions<br>Manifest V3 (remotely hosted code policy)<br>Message passing (security considerations) |
| Gradio | Gradio 문서 | 공식문서 | 1 | Sharing Your App — Security and File Access |
| Model Context Protocol | MCP 명세·보안 지침 | 공식문서 | 2 | Security Best Practices |
| Microsoft | Visual Studio Code 문서 | 공식문서 | 3 | Workspace Trust<br>Workspace Trust (extension guide) |
| Next.js | Next.js 문서 | 공식문서 | 1 | Environment Variables — Bundling Environment Variables for the Browser (NEXT_PUBLIC_) |
| OpenJS Foundation | Node.js 릴리스·보안 공지 | 공식문서 | 2 | Node.js October 2026 Security Releases<br>Node.js Release Schedule |
| npm | npm Docs | 공식문서 | 2 | package-lock.json (resolved · integrity)<br>scripts (life cycle) |
| Python Packaging Authority | pip 문서 | 공식문서 | 1 | Secure installs |
| Python Software Foundation | Python 문서 | 공식문서 | 3 | Status of Python versions<br>site 모듈<br>tarfile — Extraction filters |
| Sigstore | Sigstore 문서 | 공식문서 | 1 | Sigstore overview |
| Supabase | Supabase 문서 | 공식문서 | 1 | Row Level Security |
| Vercel | Next.js security advisories | 공식문서 | 1 | CVE-2026-23869 · CVE-2026-23870 · CVE-2026-44576 |
| Aikido | Slopsquatting AI Package Hallucination Attacks | 사고·연구 | 1 | — |
| Cloud Security Alliance | prt-scan GitHub Actions supply chain campaign (2026) | 사고·연구 | 1 | label-gate bypass with write token |
| JFrog Security Research | Shai-Hulud npm worm (2026-08) | 사고·연구 | 2 | injected codeql_analysis.yml wrote toJSON(secrets) to an artifact<br>preinstall → bun bootstrap |
| Socket.dev | Slopsquatting blog series | 사고·연구 | 1 | — |
| StepSecurity | tj-actions/changed-files compromise (2025-03) | 사고·연구 | 1 | tags re-pointed to malicious commit |
| University of Cambridge | Trojan Source: Invisible Vulnerabilities | 사고·연구 | 1 | — |
| 경기도 보안 게이트 포털 | 체커 개선요청 | 기관내부 | 2 | — |
| 기관 보안성검토 결과 | AI활용 프로그램 개발 보안성검토 결과 | 기관내부 | 8 | 개발·시험용 코드, 디버깅 기능 및 불필요한 서비스 제거<br>생성문서·참고자료·일정정보 및 임시파일의 비인가 접근 및 정보유출 방지<br>악성기능 삽입 금지 · 비인가 외부 통신 금지(원격제어)<br>악성기능 삽입 금지 — 악성코드·백도어·보안기능 우회 기능의 생성·삽입·은닉 금지<br>악성기능 삽입 금지(보안기능 우회) · 접근권한 통제<br>외부 연계구간 암호화 통신(HTTPS) 적용<br>중요정보 외부 전송 금지 · 비인가 외부 통신 금지 |
| 기관 초안 | 바이브코딩 보안가이드북(안) | 기관내부 | 1 | 4.7 |

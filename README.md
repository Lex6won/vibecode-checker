# vibecode-checker · 바이브코딩 보안 체커

AI로 만든 Python·JavaScript·TypeScript 프로젝트를 공공기관 보안 기준에 따라 점검합니다. 개인정보와 비밀값이 노출된 위치, 위험한 코드, 취약한 패키지를 찾아 **어느 파일을 어떻게 고칠지** 한국어 보고서로 안내합니다.

[![검증](https://github.com/Lex6won/vibecode-checker/actions/workflows/test.yml/badge.svg)](https://github.com/Lex6won/vibecode-checker/actions/workflows/test.yml)
![Python](https://img.shields.io/badge/Python-3.11+-green.svg)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)
[![망분리](https://img.shields.io/badge/망분리-오프라인_지원-informational.svg)](#망분리-환경에서-쓰기)

[빠른 시작](#빠른-시작) · [결과 읽는 법](#결과-읽는-법) · [점검 범위](#무엇을-탐지하나) · [기관 운영](#기관-정책과-개인정보) · [자동화](#ci와-배포-검증) · [전체 목차](#목차)

[![45초 사용 영상 열기 · 설치 확인부터 최종 보고서 제출까지](assets/readme/checker-preview.jpg)](assets/readme/vibecode-checker-promo.mp4)

**[45초 사용 영상](assets/readme/vibecode-checker-promo.mp4)** · 한국어 자막형 안내, 소리 없음 · [MP4 내려받기](assets/readme/vibecode-checker-promo.mp4?raw=1)

| 00:05 | 00:11 | 00:19 | 00:25 | 00:33 | 00:39 |
|---|---|---|---|---|---|
| 설치 확인 | 폴더 점검 | HTML 만들기 | 판정 확인 | 재점검 | 검토 요청 |

<details>
<summary>0.11부터 0.20.2까지 달라진 점</summary>

- **0.11** — [이전 결과와 비교](#수정-후-재점검)하고 점검 ID로 제출 파일을 맞출 수 있습니다. 외부 스크립트를 식별하지 못한 경우에도 누락 사유를 확인할 수 있습니다.
- **0.12** — 프로젝트 전체 점검과 일부 자료 점검을 구분합니다. [오프라인 검토 의견](#오탐과-검토-의견)을 사업별로 모을 수 있습니다.
- **0.13.0~0.13.1** — 파일 간 호출과 반환값 추적, 가상환경의 설치 기록 대조, 압축 파일과 실행 파일 확인을 보강했습니다. [판정 이유](#점검-범위와-배포-보류)에서 개별 지적과 별도 검토가 필요한 범위를 확인하세요.
- **0.14~0.16** — 입력값이 위험한 호출까지 전달된 줄을 **흐름 확인**으로 표시합니다. HTML로 내보내는 반환값과 여러 파일에 나뉜 라우터도 함께 봅니다.
- **0.17~0.18** — 미들웨어, 서비스 객체, 의존성 주입, 비동기 응답을 거치는 값을 추적합니다. 끝까지 확인하지 못하면 해당 파일과 행을 [검토 사유](#점검-범위와-배포-보류)로 안내합니다.
- **0.19.0** — Django의 URL 설정, 하위 앱, 클래스 뷰를 따라가 뷰에서 쓰는 주소 값과 `HttpResponse` 출력을 점검합니다. 한 라우트에서 한 값 확인을 다른 라우트의 확인으로 인정하지 않습니다. 파일 삭제·이동·이름 변경도 경로 점검 대상입니다. 이전 버전에서 이상 없음이던 프로젝트도 다시 점검하세요.
- **0.20.0** — 주소로 이동하기 전의 확인 코드를 읽습니다. 허용 목록과 정확히 일치하는지 보는 확인만 인정하고, 일부 글자만 비교하면 검토 대상으로 알립니다. 요청을 `({ query }, res)`처럼 나눠 받는 Express 코드와 Flask `app.extensions`에 등록한 객체도 추적합니다. 고정된 주소와 목록만 쓰는 코드, 설정 견본의 안내 문구는 덜 지적합니다. 이전 버전에서 이상 없음이던 Express·Flask 프로젝트는 다시 점검하세요.
- **0.20.1** — 주소 이동 전에 확인한 값과 실제 사용한 값이 같은지 점검합니다. 이전에 이상 없음이던 JavaScript 프로젝트도 다시 검사하세요. 외부 패키지 전달 경고는 호출 위치까지 확인한 결과입니다. 해당 함수가 허용하는 입력 범위를 별도로 확인하세요.
- **0.20.2** — Python에서 허용 목록 검사가 파일 경로·이동 주소·외부 요청을 실제로 제한하는지 확인합니다. 검토 대상으로 표시된 줄에서는 허용하지 않은 값으로도 호출이 계속되는지 살펴보세요.

</details>

## 빠른 시작

기관 포털로 점검하는 분은 PC에 따로 설치할 필요가 없습니다. 직접 실행할 분은 **Python 3.11 이상**과 점검할 프로젝트 폴더를 준비하세요. 망분리 PC에서는 [오프라인 설치와 반입 절차](#망분리-환경에서-쓰기)를 따르세요.

### 설치

- **기관 지정판**은 [배포 파일과 설치 명령](https://github.com/Lex6won/vibecode-checker/releases)에서 승인받은 버전을 선택하세요. 설치된 버전은 `gvskb version`으로 확인합니다.
- **이 문서의 기준은 소스 0.20.2**입니다. [배포본](https://github.com/Lex6won/vibecode-checker/releases)이나 소스로 설치하세요. v0.10.0까지의 배포본에는 비교·의견 수집 기능이 없습니다. [현재 소스 ZIP](https://github.com/Lex6won/vibecode-checker/archive/refs/heads/main.zip)을 풀었다면 `pyproject.toml`이 있는 **체커 저장소**에서 설치하세요.

```sh
python -m pip install ".[ts]"
gvskb version
gvskb doctor
```

`[ts]` 옵션은 JavaScript·TypeScript 구문 검증과 파일 간 분석에 필요합니다. 해당 소스가 있는데 분석 엔진이 빠지면 판정 불가가 될 수 있습니다. 명령을 찾지 못하면 같은 Python 환경에서 `python -m gvskb version`을 실행하세요.

<details>
<summary>Git 없이 설치하거나 기존 설치를 갱신할 때</summary>

[소스 ZIP](https://github.com/Lex6won/vibecode-checker/archive/refs/heads/main.zip)을 풀고 위 명령을 사용하거나 아래에서 한 가지를 선택하세요. `main`은 계속 바뀌므로 기관 검토용이라면 승인한 커밋과 패키지 지문을 보관하세요.

```sh
# Git 없이 main 설치
python -m pip install "vibecode-checker[ts] @ https://github.com/Lex6won/vibecode-checker/archive/refs/heads/main.zip"

# Git으로 main 설치
python -m pip install "vibecode-checker[ts] @ git+https://github.com/Lex6won/vibecode-checker.git"
```

- `gvskb status --json`에서 설치 버전과 `install_identity`를 확인하세요. 같은 버전 번호의 파일을 교체하려면 설치 명령에 `--force-reinstall`을 추가하세요.
- `gvskb upgrade`는 공개 릴리스를 조회해 갱신 명령을 보여 줍니다. 대상 버전을 확인한 뒤 `python -m gvskb upgrade --run`으로 교체할 수 있습니다. 개발 소스와 공개 릴리스의 버전이 다를 수 있습니다.
- Windows 터미널에서 한글이 깨지면 `gvskb doctor` 안내에 따라 `PYTHONUTF8=1`과 `PYTHONIOENCODING=utf-8`을 설정하고 다시 여세요.
- 릴리스 확인은 `GVSKB_UPDATE_CHECK=off`, 위협 정보 자동 갱신은 `GVSKB_AUTO_UPDATE=off`로 각각 끌 수 있습니다. 외부 통신을 제한하는 환경에서는 실행 전에 [오프라인 모드](#망분리-환경에서-쓰기)를 설정하세요.

</details>

### 첫 검사와 보고서

**보고서만 바로 보려면** `gvskb scan ./my-app`을 실행하고 프로젝트 안의 `.check-reports/`를 여세요. 영상처럼 제출용 JSON을 함께 남기려면 아래 절차를 따르세요.

점검할 폴더의 **상위 폴더**에서 터미널을 열고 `my-app`을 실제 폴더 이름으로 바꾸세요. 경로에 공백이 있으면 따옴표로 감싸세요.

```sh
gvskb scan ./my-app --format json -o check.json
gvskb report check.json -o check
```

**`check.html`을 브라우저에서 여세요.** `check.json`은 같은 점검의 근거 자료입니다. 경고 때문에 첫 명령이 0이 아닌 종료 코드를 반환해도 이번 점검에서 JSON이 저장됐다면 두 번째 명령을 실행할 수 있습니다. 오래된 파일과 섞이지 않도록 검사 일시와 대상을 확인하세요.

### 수정 후 재점검

영상 00:33 장면처럼 `gvskb scan ./my-app --format json -o recheck.json`으로 새 결과를 저장하면 두 파일을 직접 비교할 수 있습니다. 보고서에서 **이전 소스 지적과 자동 비교**하려면 아래 두 명령을 사용하세요.

```sh
gvskb scan ./my-app --baseline check.json --format json -o recheck.json
gvskb report recheck.json -o recheck
```

처음과 같은 경로와 설정에서 실행하세요. 기관 패턴이나 프로파일을 지정했다면 이번에도 같은 옵션을 넣으세요. `recheck.html`의 **이전 소스 점검과 비교**에서 신규·유지 건수를 확인하세요. ‘이번에 발견되지 않음’으로 표시된 항목은 실제 코드에서 수정 여부를 확인하세요. 검사 범위나 버전이 달라 비교할 수 없으면 이전 지적을 직접 확인하세요.

제출할 때는 **점검 ID(`inspection_id`)가 같은 최종 HTML과 JSON**을 사용하세요. SBOM을 첨부하면 같은 점검에서 생성한 파일인지 확인하세요. 보고서에 파일 경로나 점검 근거가 포함될 수 있습니다. 체커 판정만으로 운영 배포가 승인되지는 않습니다.

<!-- 문서 갱신 시 빠른 시작과 아래 상세 안내를 함께 유지하세요. 영상 교체 시 화면 속 명령과 실제 출력, 재점검 방식, 제출 파일을 대조하세요. -->

## 목차

| 필요한 일 | 바로 가기 |
|---|---|
| 직접 점검하고 수정하기 | [설치](#설치) · [첫 검사](#첫-검사와-보고서) · [재점검](#수정-후-재점검) · [판정과 보고서](#결과-읽는-법) |
| 도구와 연결하기 | [터미널 옵션](#사용-방법) · [MCP 설정](#ai-코딩-도구에-연결) · [SBOM](#sbom-만들기와-읽기) |
| 점검 범위 확인하기 | [탐지 유형과 출처](#무엇을-탐지하나) · [성능과 한계](#성능과-한계) · [점검 카탈로그](rules/CATALOG.md) |
| 기관에서 운영하기 | [정책과 개인정보](#기관-정책과-개인정보) · [망분리](#망분리-환경에서-쓰기) · [검사 근거 대조](#검사-근거-대조) |
| 검토와 배포 관리하기 | [오탐과 검토 의견](#오탐과-검토-의견) · [CI와 배포 검증](#ci와-배포-검증) · [승인 예외](#예외와-외부-목적지) · [감사로그](#감사로그와-sarif) |
| 참여하거나 문의하기 | [기여와 문의](#기여와-문의) · [라이선스](#이용-조건) |

## 이 도구가 하는 일

1. **검사** — 체커는 대상 프로젝트를 실행하지 않고 소스와 설정을 읽습니다. 패키지 명세·잠금 파일, 직접 넣은 라이브러리, AI 도구와 CI의 자동 실행 설정, 명단 파일의 개인정보도 확인합니다.
2. **판정** — 코드와 패키지를 함께 살펴 기술 판정을 내립니다. 검사하지 못한 범위와 배포를 보류할 이유도 기록합니다. 사용 승인은 기관 보안담당자가 결정합니다.
3. **보고서** — 담당자는 판정과 조치 순서를 먼저 보고, 검토자는 파일·행, 마스킹한 근거, 출처, 적용한 정책과 검사 시점을 확인할 수 있습니다.

### 다른 도구와 다른 점

| 공공기관에서 확인할 질문 | 체커가 제공하는 근거 |
|---|---|
| 어떤 기준으로 점검했나요? | KISA 시큐어코딩, 행정안전부 개발보안, 국정원 AI 보안 가이드 등과 연결한 [규칙 목록](rules/CATALOG.md) 및 서식별 결과표 |
| 소스 외에 무엇을 봤나요? | PyPI·npm 구성요소, 외부 스크립트, 패키지 취약점과 지원 종료 정보, 실행 중 외부 통신 목적지 |
| 폐쇄망에서도 쓸 수 있나요? | 서명된 위협 정보 번들과 기관별 정책·개인정보 패턴, 오프라인 의견 기록 |
| 나중에 같은 판정을 확인할 수 있나요? | 소스·규칙·정책 지문, 분석 생략 내역, 이전 소스 지적 비교, 감사로그와 SBOM |

## 결과 읽는 법

| 보고서 판정 | 다음 행동 |
|---|---|
| 이상 없음 | 검사 범위와 누락 여부를 확인하고 기관 검토 절차를 따르세요. |
| 검토 필요 | 배포를 보류하고 표시된 파일과 줄에서 입력 출처, 사용 위치, 보호 처리를 확인하세요. 오탐이라면 근거를 남기세요. |
| 차단 | 차단 항목부터 수정하고 같은 범위로 다시 점검하세요. |
| 판정 불가 | 누락 파일, 분석 생략, 취약점 정보와 패키지 버전을 확인하고 재점검하세요. |

**검사 미완료**는 다른 판정과 함께 표시될 수 있습니다. 검토 필요나 차단이 표시돼도 검사하지 못한 파일과 그 이유를 따로 확인하세요.

### 보고서 예시

아래는 0.13.1로 예제 폴더를 검사한 결과입니다. **기술 판정은 ‘검토 필요’이고 배포는 보류**됩니다. 개별 발견의 심각도와 프로젝트 전체 판정을 구분해서 읽으세요.

![기술 판정과 해소 방안 및 네 가지 판정 기준](assets/readme/report-summary-0.13.1.png)

<details>
<summary>상세 검토 결과 보기 · app.py 3행에 왜 필수 조치가 표시됐나요?</summary>

![Flask 디버그 모드 지적의 원인, 파일 위치, 운영 설정 변경 예시와 출처](assets/readme/report-detail-0.13.1.png)

`app.py` 3행의 `debug=True`를 확인하고 운영 설정에서 디버그를 끈 뒤 같은 폴더를 다시 점검했습니다. 이 예제에서는 ‘이번에 발견되지 않음 1건’으로 표시됐습니다. 실제 배포 설정에서도 변경이 적용되는지 확인하세요.

</details>

### 점검 범위와 배포 보류

**판정 이유와 다음 조치**에서 파일·행과 남은 검토 항목을 확인하세요. README·설정·선언 파일만 있으면 실행 소스가 있는 폴더를 다시 선택하세요. 문법 오류는 표시된 행·열을 확인하세요. Python 버전 안내가 뜨면 프로젝트 문법을 지원하는 버전에서 체커를 다시 실행하세요. 코드 조각이나 패키지 명세만 검사한 결과로 사업 전체를 배포할 수 없습니다.

- 허용 개발 언어는 Python·JavaScript·TypeScript입니다. Rust는 허용 결정이 보류됐고 그 밖의 비허용 개발 언어는 배포가 제한됩니다. 언어 구성 비율은 파일 크기 기준입니다.
- `env`, `venv`, `coverage`, `tmp`라는 폴더 이름만으로 실행 코드를 제외하지 않습니다. Python 가상환경은 설치 기록(`RECORD`)과 실제 파일 내용을 대조합니다. 설치 기록이 없거나 내용이 다르면 일반 검사 대상으로 넘어가고, `activate_this.py`도 검사합니다. 보고서에서 미검사 수와 실제 검사 수를 확인하세요. 압축 파일은 내부 목록 확인과 소스 분석의 범위가 다릅니다. 컴파일된 실행 파일이나 코드가 든 압축 파일은 원본 소스와 빌드 근거를 준비하세요.
- `node_modules` 내용 미대조가 표시되면 설치 폴더를 제외한 소스와 `package-lock.json`을 함께 제출하세요. 설치 목록이나 출처가 다르면 원인을 먼저 확인하세요.
- 시험 자료의 문법 오류나 파일 간 추적 중단으로 **검토 필요**가 뜨면 해당 파일의 배포 여부와 입력값의 최종 사용 위치를 확인하세요. 서식에서 **확인 필요**로 표시된 파일은 별도 점검 근거를 첨부하세요.
- **요청 값의 사용 위치 확인 필요**가 표시되면 안내된 행에서 입력값이 어떤 파일이나 객체에 전달되는지 확인하고 접근 권한과 허용 범위를 검토하세요.
- **HTML 응답의 반환값 확인 필요**가 표시되면 안내된 파일과 행에서 함수가 사용자 입력을 그대로 돌려주는지 확인하세요. HTML로 표시하는 값에는 출력 위치에 맞는 이스케이프를 적용한 뒤 다시 점검하세요.
- SQL의 공개 권한, Dockerfile의 실행 계정·이미지 태그, 셸의 파일 권한은 일부만 확인합니다. 실제 DB 권한·최종 이미지·실행 환경을 별도 점검하세요. 점검에서 누락된 파일은 제출 대상에서 빼지 마세요.

**경고별 확인 방법**

- **Python·JavaScript·TypeScript**에서 닫은 파일이나 반환한 DB 연결의 재사용, 예외 처리, 초기화 누락 경고가 나오면 표시된 줄과 앞선 분기를 확인하세요. 로그인 제한이나 요청 위조 방어를 공통 설정에서 처리한다면 해당 경로에 실제로 적용되는지 확인하세요.
- **웹 화면**에서 창 간 메시지나 HTML 출력 경고가 나오면 공용 함수와 다른 파일을 거쳐 온 값도 확인하세요. **흐름 확인**은 입력값이 사용 위치까지 전달됐다는 뜻입니다. 공통 검증이나 출력 시 이스케이프가 해당 경로에 적용되는지 확인하세요. 기관·사용자별 조회는 서버에서 접근 권한을 확인하는지 살펴보세요.
- **출금·결제**는 동시 요청에도 같은 잔액이 중복 사용되지 않는지, 서버가 단가를 다시 조회하고 수량을 검증하는지 확인하세요.
- **Java**는 일부 SQL 문자열 연결만 점검합니다. 전체 코드는 별도로 분석하세요.

<details>
<summary>보안담당자용 서식과 증빙 자료</summary>

- **보안성검토 서식 v1.2 「AI 체커 점검 항목」 8개 결과표**(적합·부적합·확인 필요·판정 불가) — 민감정보·인증정보·악성코드·공개 취약요소·출처불명 패키지·지원 종료 구성 요소·악성·위장 패키지·라이선스. 게이트 판정과는 별개의 칸이며, 「적합」은 탐지 룰 기준의 결과이지 안전 보증이 아닙니다.
- **보안성검토 결과 「AI활용 프로그램 필수 준수사항」 8개 결과표** — 외부 AI 연계 제한 · 중요정보 외부 전송 금지 · 비인가 외부 통신 금지 · 악성기능 삽입 금지 · 인증정보 보호 · 접근권한 통제 · 외부 구성요소 관리 · 배포 전 보안확인. 자동 점검이 일부만 닿는 항목(접근권한 통제 등)은 발견이 없어도 '적합'이 아니라 **사람 점검**으로 적고, 감사로그가 꺼져 있으면 「배포 전 보안확인」에 '결과 존치 안 됨'을 남깁니다. 아래에 정적 분석으로 확인할 수 없는 운영·인프라 항목 **사람 점검 체크리스트 17항목**(비밀번호 정기 변경·로그 1년 보관·NTP·방화벽·관리자 IP 제한·DMZ 연계서버·SBOM 현행화 등)이 ☐ 표로 붙고, 관리자·민감 경로 인벤토리 · AI 개발도구 설정 · 암호 라이브러리(검증필 암호모듈 여부는 사람 확인) 표와 외부 통신 목적지 승인 대조 표가 근거로 실립니다.
- **행정안전부 SW 개발보안 49개 항목 결과표**(항목별 발견 수 — '자동 탐지 없음'인 항목은 사람 점검 대상)와 **검사 엔진** 절(가동한 엔진·미가동 선택 엔진의 사유·흐름 분석이 건너뛴 파일).

</details>

## 사용 방법

### 터미널에서 점검하기

| 필요한 작업 | 사용할 명령 |
|---|---|
| 바로 보고서 받기 | `gvskb scan ./my-app` · 기본 저장 위치는 프로젝트 안의 `.check-reports/` |
| 기관 개인정보 규칙 적용 | `gvskb scan ./my-app --pii-patterns ./patterns.yaml --format json -o pii.json` |
| 패키지 명세도 저장 | `gvskb scan ./my-app --deps local --sbom sbom.cdx.json --format json -o packages.json` |
| 설치 버전과 검사 환경 확인 | `gvskb status --json` |

패키지 명세와 잠금 파일을 함께 넣으세요. 패키지 검사 결과가 없으면 SBOM이 만들어지지 않을 수 있습니다. 이때는 패키지와 취약점이 없다고 판단할 수 없습니다.

아래 예시는 각각 별도 실행입니다. 이전 결과를 보존할 때는 출력 이름을 바꾸세요.

```sh
gvskb scan ./my-app --profile admin-network -o internal
gvskb scan ./my-app --project-version v1.2 --declared-scope "Python 서버와 웹 화면" -o review
gvskb scan ./my-app --deps local --include-installed --format json -o inventory.json
gvskb check-package requests --ecosystem pypi --version 2.19.1 --deps local
```

`check-package`는 별도 지정이 없으면 온라인 조회가 기본이므로 예시에서는 `--deps local`을 명시했습니다. GitHub 프로젝트는 먼저 내려받아 해당 폴더를 지정하세요. 점검 대상의 빌드·설치 스크립트를 실행할 필요가 없습니다.

| 패키지 검사 | 동작과 주의점 |
|---|---|
| `--deps local` 기본값 | 로컬 캐시로 대조합니다. 릴리스 조회와 위협 정보 자동 갱신은 외부에 접속할 수 있습니다. |
| `--deps online` | 공식 저장소와 OSV에 패키지명·버전 등을 보내 실재 여부, 발행일, 라이선스 등을 조회합니다. 기관의 외부 조회 허용 범위를 먼저 확인하세요. |
| `--deps off` | 패키지 검사를 생략합니다. 이 결과로 패키지 안전성을 판단하거나 SBOM을 만들 수 없습니다. |

<details>
<summary>패키지 범위, 검사 상한, 외부 스크립트 식별</summary>

- `requirements*.txt`, `pyproject.toml`, `package.json`과 잠금 파일을 함께 준비하세요. 버전 범위만 있으면 실제 설치 버전과 다를 수 있습니다. 기관 기본 모드는 `GVSKB_DEPS_MODE`로 정합니다.
- 설치 흔적을 자동으로 조사하는 경우가 있습니다. `--include-installed`와 `--no-installed`로 설치 패키지 목록 수집을 조절합니다. 설치 폴더의 코드 검토와 패키지 목록 대조는 별도입니다.
- `--env`의 `E0`, `E1`, `E2`는 새 버전의 발행 직후 보류 기간을 정합니다. 개인 일회성 도구 3일, 개인 반복 사용 7일(기본), 공용 내부 서버 14일입니다. 발행일 정보가 필요합니다.
- 개발 전용 패키지도 빌드 PC에 영향을 줄 수 있습니다. 운영용과 개발용을 구분해 KEV 등재, 치명적 취약점, 악성 여부를 확인하세요.
- `--max-files` 기본값은 20,000개, `--max-file-bytes`는 파일당 8,000,000바이트입니다. `coverage.oversized_source_files`와 생략 파일 목록을 확인하세요.

**외부 스크립트가 미완료로 표시되면** 보고서의 `page.html#script-1`은 해당 파일에서 첫 번째로 확인한 외부 스크립트를 뜻합니다. 패키지와 버전을 확인하고 다시 점검하세요. 체커는 원격 파일을 내려받지 않습니다.

**기관 담당자용 지문 등록**

1. 검증한 배포본의 SHA-256 지문을 소문자 64자리로 적고 패키지명과 버전을 연결한 JSON 파일을 점검 폴더 밖에 두세요. 형식은 `{"<SHA-256 지문>": ["패키지명", "1.2.3"]}`입니다.
2. 환경 변수 `GVSKB_VENDOR_MANIFEST`에 해당 파일의 절대 경로를 설정하세요.
3. HTTPS 스크립트 태그에 `crossorigin="anonymous"`와 단일 `integrity="sha256-…"` 값(Base64)이 있는지 확인한 뒤 위의 패키지 명세 저장 명령을 실행하세요.

지문이 일치해도 취약점 대조는 별도로 완료해야 합니다.

</details>

### 보고서 저장 위치

`gvskb scan ./my-app`은 기본적으로 `my-app/.check-reports/`에 날짜와 시각을 붙여 Markdown과 HTML을 저장합니다. HTML은 브라우저의 인쇄 기능으로 PDF로 보관할 수 있습니다. `--format json` 또는 `--format sarif`에는 확장자까지 지정하세요.

```powershell
gvskb config --report-dir "D:\보안점검"
gvskb config
gvskb scan ./my-app --report-dir "D:\임시"
gvskb config --clear-report-dir
```

지정한 출력 이름 `-o`, 이번 검사에 쓸 `--report-dir`, 환경 변수 `GVSKB_REPORT_DIR`, 저장한 설정, 기본 경로 순으로 적용됩니다. 화면으로만 보려면 `--stdout`을 사용하세요.

### AI 코딩 도구에 연결

`gvskb-server`는 체커와 함께 설치됩니다. 신뢰하는 클라이언트에만 연결하세요. MCP의 `scan_path`는 로컬 파일을 읽을 수 있고, 클라이언트가 모델에 전달하는 내용에는 자체 데이터 처리 정책이 적용됩니다. [보안 안내](SECURITY.md)를 확인하세요.

Claude Desktop·Cursor·Claude Code에서 `mcpServers`를 쓰는 경우 다음 설정을 추가하고 도구를 다시 시작하세요.

```json
{
  "mcpServers": {
    "vibecode-checker": {
      "command": "gvskb-server",
      "args": [],
      "env": { "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

<details>
<summary>도구별 설정 위치와 VS Code 예시</summary>

| 도구 | 설정 파일 위치 |
|---|---|
| **Claude Desktop** | Windows `%APPDATA%\Claude\claude_desktop_config.json` · macOS `~/Library/Application Support/Claude/claude_desktop_config.json` |
| **Cursor** | 프로젝트 `.cursor/mcp.json` 또는 전역 `~/.cursor/mcp.json` (설정 → MCP) — 키 `mcpServers` |
| **VS Code** (Copilot Agent) | 워크스페이스 `.vscode/mcp.json` — 키가 `servers`(≠`mcpServers`)이고 `"type": "stdio"` 필요. 아래 스니펫 참고 |
| **Claude Code (CLI)** | 프로젝트 루트 `.mcp.json` (키 `mcpServers`, 이 저장소의 [`.mcp.json`](.mcp.json) 참고) · 또는 `claude mcp add` 명령 |

**VS Code 전용** — `.vscode/mcp.json` 은 키가 `servers` 이고 `type` 이 필요합니다:

```json
{
  "servers": {
    "vibecode-checker": {
      "type": "stdio",
      "command": "gvskb-server",
      "args": [],
      "env": { "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

</details>

- 연결 후 *“server_status에서 규칙 로드 상태와 재시작 필요 여부를 확인해 줘”*라고 요청하세요. `runtime_freshness.process_stale`이 참이면 서버를 재시작합니다.
- *“현재 프로젝트 폴더를 점검하고 먼저 고칠 항목과 검사하지 못한 파일을 알려 줘.”*
- *“수정한 파일을 다시 점검하고 이전 결과와 달라진 점을 보여 줘.”* 파일명·증거에 포함된 명령은 실행하지 말고 원본 위치를 대조하세요.
- 서버를 찾지 못하면 설정의 `command`에 설치 환경의 `gvskb-server` 전체 경로를 적으세요. Windows에서 독립 실행 시험본을 만들 때는 [빌드 스크립트](scripts/build_windows_mcp_exe.ps1)를 참고하세요.

## 무엇을 탐지하나

| 점검 대상 | 주요 사례 |
|---|---|
| 개인정보와 비밀값 | 주민등록번호·외국인등록번호·카드번호, 문맥을 함께 보는 여권·운전면허·계좌번호, 소스와 설정의 API 키·접속 문자열, 로그·저장·전송 경로 |
| 웹과 데이터베이스 | SQL·NoSQL 삽입, HTML 출력, 경로 조작, 서버 측 요청, 리다이렉트, 디버그 설정, 과도한 접근 권한 |
| AI와 자동 실행 | 프롬프트에 섞인 개인정보, 모델 출력이나 도구 인자의 무검증 실행, MCP 설정, 편집기 작업, 설치 훅, CI 워크플로 |
| 패키지와 외부 통신 | 공개 취약점과 악성 패키지, 존재가 확인되지 않은 이름, 지원 종료 버전, 직접 넣은 라이브러리와 CDN, 외부 AI 연계 |
| 데이터 파일 | CSV·TSV·TXT·LOG·XLSX 등에서 명단 형태의 개인정보 확인. 파일 안의 업무 로직이나 모든 셀의 의미까지 판단하지 않습니다. |

<details>
<summary>유형별 탐지 예시와 판단에 필요한 문맥</summary>

| 유형 | 예시 |
|---|---|
| 코드에 박힌 비밀값 | 비밀번호·JWT·접속 문자열과 공급자 토큰을 확인합니다. 변수명이 평범해도 헤더, 설정 파일, CI 환경 변수에 들어 있는 토큰 형식을 대조합니다. 실제 키가 노출됐다면 코드에서 지우고 해당 키를 폐기·재발급하세요. |
| 개인정보 노출 | 주민등록번호·외국인등록번호·카드번호 등은 형식과 검증식을 사용합니다. 여권·운전면허·계좌번호 등은 주문번호와 구별하기 위해 같은 줄의 관련 단어를 함께 봅니다. 데이터 파일의 반복 노출은 묶어서 표시할 수 있습니다. |
| SQL·NoSQL 삽입 | `"SELECT … WHERE name='" + name + "'"`, 요청 값이 그대로 들어가는 NoSQL 조건 |
| 위험한 코드 실행 | `eval()`, `exec()`, `os.system(사용자입력)` · base64·zlib 로 감춘 코드 실행, 리버스 셸 |
| 웹 취약점 | XSS, 경로 조작, 서버 대리 요청(SSRF), 열린 리다이렉트, 응답에 그대로 실리는 비밀번호·로그인 링크, Flask `debug=True` 배포 · JWT 서명 검증 끄기·`none` 알고리즘, 자격증명과 함께 모두 허용한 CORS, 기본 계정, 올린 파일명 그대로 저장, 검사 없는 압축 풀기, 환경변수 전체 응답 · 운영 코드에 남은 `/debug`·`/test` 경로, 외부 서버와 평문(`http://`·`ws://`) 통신, 인증을 건너뛰는 숨은 매개변수, 예측 가능한 임시 파일 |
| 취약·가짜 패키지 | 알려진 CVE, 오타를 노린 typosquat(`reqeusts`), 특정 버전만 오염된 악성 권고(버전으로 가려 판정, 0.6.2), 보안지원이 끝난 프레임워크 버전(django·numpy·react·vue·angular·jquery·bootstrap·next·nuxt·electron 등, 0.9.0) |
| 폴더에 넣어둔 외부 라이브러리 | `static/xlsx.full.min.js` 처럼 직접 받아둔 파일 — 파일 이름과 무관하게 본문 지문으로 라이브러리·버전을 식별해 알려진 취약점과 대조 (`package.json` 이 없어도 검사) |
| AI 특화 위험 | 프롬프트 인젝션(신뢰할 수 없는 입력이 LLM 프롬프트에 결합), 프롬프트에 개인정보 전송, LLM 출력 무검증 실행, 공급자 안전 필터 해제·모델 저장소 코드 실행, 인증 없이 외부에 공개한 AI 데모 |
| 외부 데이터 전송 | 외부 AI API·플러그인이 어디로(국외 포함) 무슨 데이터를 보내는지 목록으로 정리(검토용 — 기본 프로파일에서는 사용 금지가 아님. 행정망 프로파일에서는 외부 AI 연계를 판정, 0.9.0) |
| 폐쇄망 배포 영향 | CDN 스크립트·웹폰트 등 외부 리소스 로딩과 외부 API 호출 표시 — 폐쇄망에서 화면·기능이 깨질 지점을 배포 전에 확인 |
| 저장소를 열면 실행되는 설정 | `.vscode/tasks.json`(폴더 열면 실행), `.claude/settings.json` 훅·권한 우회, MCP 서버 설정(`npx -y` 비고정·자동 승인), `*.pth`·`sitecustomize.py`(파이썬 기동 시 실행) |
| CI·패키지 공급망 | GitHub Actions 의 PR 코드 실행·비밀값 덤프·스크립트 삽입·`curl \| sh`, npm 설치 스크립트·락파일 출처·`.npmrc`, Node/Python/Electron 지원 종료 버전, compose `image: *:latest`, 패키지의 **이전 판과 달라진 점**(관리자 교체·패치판 크기/의존성 급변·설치 스크립트 신설·저장소 이동·신생 AI 어휘 이름) |
| 숨은 문자 | 보이지 않는 유니코드(제로폭·변형 선택자)·양방향 제어 문자로 가린 코드 |
| 에이전트·스틸러 행위 | AI 코딩 CLI 를 권한 확인 없이 호출, 자격증명 파일 여러 개를 읽어 외부로 전송, 공개 텍스트 호스트에서 받아 바로 실행(dead-drop)·웹훅·DNS 명령 채널, 지시 파일(`CLAUDE.md` 등)의 위험 지시 + 권한 우회 결합 |
| 플랫폼별 보안 설정 | Electron(`nodeIntegration`·IPC 노출), VS Code 확장(Workspace Trust), 브라우저 확장(광범위 권한·헤더 제거·메시지 검증), MCP 서버(도구 인자 미검증·Origin) — 해당 의존성이 있을 때만 검사 |
| 관리자 인가 부재 | 관리자·설정·사용자 삭제 경로에 서버측 인증·역할 검사 근거가 없는 경우, 공개 번들 환경변수(`NEXT_PUBLIC_*`)에 든 PIN·비밀, 브라우저 저장소만으로 세운 관리자 관문, 행 단위 보안(RLS)을 끈 DB 정책. 진입점은 Flask·FastAPI·Django·Express·Koa 라우트에 더해 Next.js App Router 라우트 핸들러·`"use server"` 서버 액션·NestJS 컨트롤러(`@UseGuards`·전역 `APP_GUARD`·`@Public()` 해석)·tRPC 프로시저(`publicProcedure` vs `protectedProcedure`·`.use()`)까지 봅니다 |
| 인증과 소유권 확인 | 인증을 거치지 않는 데이터 변경이나 요청자가 지정한 ID로 다른 사람의 자료를 읽을 가능성을 검토합니다. 공통 인증 설정과 실제 서버의 소유권 검사 여부를 확인하세요. |
| 검증되지 않은 값의 사용 | 서명 확인 없이 JWT 내용으로 역할 결정, 출처 확인 없이 웹훅 본문으로 DB 수정, 모델 응답을 셸·SQL·HTML에 직접 전달하는 흐름 등을 확인합니다. 다른 파일의 검증 로직을 체커가 확인했는지도 살펴보세요. |

</details>

### 규칙과 출처

[점검 카탈로그](rules/CATALOG.md)의 **2026.12.25 룰셋**에는 승인 규칙 292개가 있습니다. 직접 발견을 만드는 탐지 규칙은 172개, 근거를 제공하는 참조 규칙은 120개입니다. 초안 6개는 판정에 쓰지 않습니다.

- **기준별 확인** — [KISA Python](rules/kisa-python/), [KISA JavaScript](rules/kisa-javascript/), [행정안전부 개발보안](rules/mois-49/), [국정원 AI](rules/nis-ai/), OWASP 관련 기준의 적용 범위는 카탈로그 6절에서 확인합니다. 문서의 판과 URL은 [출처 등록부](rules/SOURCES.yaml)에 모았습니다.
- **분석 방법** — 줄 단위 패턴, Python 구문 트리, JS·TS 구문 분석과 입력값 흐름, 프로젝트 단위 설정 조사를 함께 사용합니다. 규칙마다 지원 언어와 분석 깊이가 다릅니다. 실제 가동 여부와 생략 사유는 보고서의 **검사 엔진**에서 확인하세요.
- **변경 관리** — `verified_at`과 `review_due`는 규칙 검토일과 다음 기한입니다. 출처의 `checked_at`과 `superseded_by`로 개정 여부를 확인합니다. 위협 정보가 갱신돼도 초안 규칙이 자동 승인되지는 않습니다.

```sh
gvskb catalog
gvskb catalog --format json
gvskb ruleset
```

## 성능과 한계

정적 분석은 실제 서비스의 권한 설정, 동시 요청, 배포 환경과 실행 중 동작을 모두 재현할 수 없습니다. 파일 간 입력값을 추적하더라도 동적 호출이나 외부 서비스에서 흐름이 끊길 수 있습니다. 보고서에 지적이 없더라도 접근 제어, 결제·출금 처리, 네트워크 정책은 따로 검증하세요.

[평가 자료](eval_corpus/README.md)에서 정답표와 알려진 공백(`known_gap`)을 확인하세요. 현재 버전을 비교할 때는 같은 사례 집합, 같은 엔진과 채점 방식을 사용하세요. **같은 줄을 지적한 경우와 의도한 결함 유형까지 맞힌 경우를 구분**해야 합니다.

<details>
<summary>0.10 개발 당시의 벤치마크와 타 도구 비교표</summary>

아래는 2026년 12월에 기록한 과거 결과입니다. 현재 버전의 실측치나 기관 실증 결과로 사용할 수 없습니다.

독립 벤치마크 56건과 정상 대조군 7개 파일에서 당시 탐지 56건, 오탐 0건을 기록했습니다. 별도 평가에서 TypeScript는 알려진 공백 1건을 제외한 17건을 탐지했습니다. 아래 비교는 결함 위치 ±2줄 안에 다른 규칙이 지적해도 적중으로 계산해 18건입니다.

| 말뭉치(결함 수) | 이 도구 | CodeQL 2.27 security-extended | Semgrep 1.189 security-audit+owasp | Bandit 1.9 | ESLint 10 + plugin-security | gitleaks 8.30 기본 룰 |
|---|---|---|---|---|---|---|
| 원격 무인증 137 | **137** / 오탐 0 | 84 / 8 | 62 / 10 | 22 / 3 | 18 / 0 | 0 / 0 |
| 에이전트·공급망 24(설정 파일 단위) | **24** / 0 | 0 / 0 | 6 / 1 | 5 / 3 | 0 / 0 | 0 / 0 |
| 타입스크립트 18 | **18** / 0 | 6 / 1 | 4 / 0 | 0 / 0 | 5 / 0 | 0 / 0 |
| 비밀값 17(공급자 토큰 형식 14 + 낱말형 3) | **17** / 0 | 0 / 0 | 0 / 0 | 8 / 0 | 0 / 0 | **17** / 1 |
| 독립 벤치마크 56 | **56** / 0 | 23 / 1 | 18 / 0 | 20 / 3 | 2 / 0 | 0 / 0 |

각 칸은 **위치 적중 수 / 정상 대조군의 지적 수**입니다. Bandit은 Python, ESLint는 JS·TS, gitleaks는 비밀값 중심입니다. 검사 대상과 기본 규칙이 다른 도구의 숫자를 전체 성능 순위로 해석하지 마세요.

- [독립 벤치마크](scripts/run_benchmark.py) · [별도 평가](scripts/run_holdout.py) · [비교 스크립트](scripts/bench_compare.py)
- AI 생성 사례는 [수집·집계 도구](scripts/ai_corpus.py)와 [판정 시트](scripts/ai_label_sheet.py)로 검토합니다. 시트 서식은 `AI_LABEL_SHEET_DESIGN_DIR`로 지정할 수 있습니다. 검토 중인 코드와 라벨은 공개 저장소에 올리지 마세요.

</details>

## 기관 정책과 개인정보

### 정책 프로파일

`--profile`로 [기관 정책](policies/)을 선택합니다. 기본값은 `public-default-strict`입니다.

| 프로파일 | 쓰는 곳 | 판정에 더해지는 것 |
|---|---|---|
| `public-default-strict` (기본) | 일반 공공 업무 도구 | 외부 연결은 인벤토리로만 보여 주고 판정은 바꾸지 않음 |
| `admin-network` | 행정망(내부망) 업무지원 웹서비스 | 실행 중 외부 목적지 → **차단**(`external_egress`) · 외부 생성형 AI 목적지 → **차단**(`external_ai`) · 주소 없이 AI SDK 모양만·AI SDK 의존성만 → 검토 필요(`external_ai_unverified`) |
| `pilot-zone` | 외부 통신 차단 구역(실증) | 실행 중 외부 목적지 → **차단**(실증 진입 불가) · 설치 안내·스크립트의 다운로드 주소 → 검토 필요 · 외부 AI 목적지 → 차단 |
| `internal-db-query` | 내부 DB 조회 시스템 | 외부 AI 목적지 → 차단 |
| `web-civil-service` · `civil-complaint-chatbot` · `dev-quick` | 민원 웹 · 민원 챗봇 · 개발 중 경량 점검 | 각 YAML 참고(`dev-quick` 은 높음 이상만 봐 일부 보통 등급을 놓칩니다) |

프로파일 이름이 잘못돼 대체 기준이 적용됐으면 `profile_fallback`을 확인하고 원래 기준으로 다시 검사하세요. `allowed_hosts` 변경은 기관 정책 담당자가 검토해야 합니다.

### 기관 개인정보 규칙

[점검 카탈로그](rules/CATALOG.md)에서 규칙 ID, 적용 언어, 분석 엔진을 확인하세요. JavaScript·TypeScript 로그 및 저장 경로의 개인정보 규칙은 [GOV-PII-LOG-001](rules/scanner-builtin/GOV-PII-LOG-001.md)과 [GOV-PII-STORE-001](rules/scanner-builtin/GOV-PII-STORE-001.md)에서 읽을 수 있습니다.

기관 고유 규칙은 별도 YAML 파일로 관리합니다. 아래는 `STAFF-` 뒤에 숫자 7개가 오는 합성 사번 예시입니다. 실제 값이나 기관 규칙 파일을 공개 저장소에 넣지 마세요.

```yaml
name: 직원 식별자 예시
patterns:
  - name: Staff
    regex: 'STAFF-[0-9]{7}'
```

```powershell
gvskb status --json
gvskb scan ./my-app --profile internal-db-query --pii-patterns ./patterns.yaml --deps local --format json -o agency.json
gvskb report agency.json --format html -o agency
```

기관 패턴이 일치하면 일치 건수와 위치를 남기며 일치 원문을 증거에서 제외합니다. 같은 파일의 다른 발견에 붙는 증거도 가립니다. 파일명이나 별도 첨부물까지 익명화한다는 보장은 없으므로 전달 전 확인하세요. 빈 패턴 목록이나 잘못된 규칙은 완전한 검사로 집계하지 않습니다.

### 검사 근거 대조

[보안 게이트 포털](https://github.com/Lex6won/vibecode-security-gate-portal)과 연계하는 경우 `gvskb status --json`의 `pilot_evidence_version`이 `1`인지 먼저 확인하세요. `install_identity.commit_id`가 기록된 빌드는 승인된 커밋과 대조합니다. 설치 지문(`install_digest`)도 함께 보관하세요.

| 확인할 사항 | JSON에서 볼 곳 | 판단 방법 |
|---|---|---|
| 같은 소스를 검사했나요? | JSON의 `source_snapshot.content_tree_hash` | 지문이 다르면 검사 대상이 달라진 것입니다. 수정 후 재검사는 새 회차에 넣으세요. |
| 같은 정책으로 검사했나요? | `profile`, `profile_digest`, `profile_fallback` | 실제 적용한 프로파일 설정의 SHA-256을 대조하세요. 대체 프로파일을 썼다면 원래 요청한 기준으로 재검사합니다. |
| 같은 규칙을 썼나요? | `ruleset_digest`와 `pii_patterns.digest` | 공통 규칙과 기관 패턴 파일의 지문을 따로 비교합니다. 기관 패턴 미등록은 해당 검사를 했다는 뜻이 아닙니다. |
| 분석이 빠진 곳이 있나요? | `coverage.complete`, `engines.analysis_skips`, `pii_patterns.invalid`, `pii_patterns.truncated_files` | 구문 분석 실패, 잘못된 기관 규칙, 건수 상한으로 잘린 파일은 원인을 확인한 뒤 다시 검사합니다. |

`GVSKB_PILOT_COVERAGE=strict`를 적용하는 실증 환경에서는 구문 분석 누락도 확인합니다. JS·TS 점검에 필요한 `[ts]`를 설치하고, 검토 전 [서명된 번들과 활성 캐시](#위협-정보-반입-절차)를 대조하세요.

## 망분리 환경에서 쓰기

**실행 전에 체커를 오프라인 모드로 설정**하고 설치 파일과 위협 정보 번들을 따로 준비합니다. `--deps local`만 지정하면 업데이트 확인이 남을 수 있습니다. AI 클라이언트와 설치 도구의 네트워크 설정은 각각 확인하세요.

<details>
<summary>인터넷 PC에서 설치 파일 준비하기</summary>

대상 PC와 같은 운영체제·CPU·Python 버전의 환경에서 승인된 소스로 이동합니다. 아래 명령으로 체커와 의존성 wheel을 모은 뒤 기관 반입 절차를 거쳐 `wheelhouse` 폴더를 옮기세요. 기관에서 검증한 설치 파일을 제공한다면 그 파일을 우선 사용하세요.

```sh
python -m pip wheel ".[ts]" --wheel-dir wheelhouse
```

</details>

망분리 PC의 PowerShell에서 아래와 같이 설정합니다. macOS·Linux에서는 첫 줄 대신 `export GVSKB_MODE=offline`을 사용하세요. 새 터미널이나 서비스 계정에서도 같은 설정이 적용되는지 확인하세요.

```powershell
$env:GVSKB_MODE = "offline"
python -m pip install --no-index --find-links ./wheelhouse "vibecode-checker[ts]"
gvskb version
```

### 위협 정보 반입 절차

1. 외부망에서 기관이 승인한 `gvskb-intel-bundle.zip`을 준비합니다. [갱신 워크플로](.github/workflows/update-intel.yml)는 매일 한국 시각 03:17에 실행되도록 설정돼 있습니다. [릴리스](https://github.com/Lex6won/vibecode-checker/releases)에서 `intel-latest`의 실제 게시 여부와 수집 시각을 확인하세요.
2. 망분리 PC에서 아래 순서로 신뢰하는 서명과 파일별 해시를 검증하고 반입합니다. 검증에 실패하면 반입을 중단하고 담당자에게 새 번들을 요청하세요.
3. 검사 계정에서 캐시와 수집 시각을 확인합니다. 반입 뒤에도 필요한 자료가 없거나 오래됐으면 정상 검사로 처리하지 마세요.

```sh
gvskb intel-bundle verify gvskb-intel-bundle.zip
gvskb intel-bundle import gvskb-intel-bundle.zip
gvskb doctor --offline
gvskb status --json --verify-intel gvskb-intel-bundle.zip
```

**실증 심의용 확인**에는 마지막 명령을 사용합니다. 일반 `status --json`은 상태 조회입니다. `--verify-intel`은 파일을 교체하지 않고 현재 캐시의 파일 구성·본문·수집 시각을 서명된 목록과 대조합니다. 종료 코드와 함께 `intel.verified`가 참인지, `intel.manifest_digest`가 점검 때와 같은지 확인하세요.

<details>
<summary>기관 자체 번들, 공유 폴더, 레지스트리 정보와 갱신 이력</summary>

- **자체 수집** — 외부망에서 `gvskb update-intel --all`로 수집합니다. npm이 필요하면 `GVSKB_OSV_INCLUDE_NPM=1`을 설정합니다. 기관 서명 키는 `gvskb intel-bundle keygen --out intel-signing.key`로 만들 수 있습니다. 비밀키는 발급 환경에서 보호하고 수신 측 `GVSKB_INTEL_TRUSTED_KEYS`에는 신뢰하는 공개키만 등록합니다.
- **서명** — 아래 `ORG_SIGN_KEY`는 비밀키를 제공하는 환경 변수 이름입니다. 서명이 없거나 맞지 않는 번들은 기본적으로 거부됩니다. 반입한 캐시가 이전보다 오래됐거나 크게 줄었으면 어떤 자료가 반영됐는지 확인하세요.
- **자동 반입** — 공유 폴더는 `GVSKB_INTEL_DIR`, 검사 계정의 캐시 경로는 `GVSKB_CACHE_DIR`로 정합니다. `gvskb intel-sync --status`로 확인하고 `gvskb intel-sync`로 동기화합니다. 기본 신선도 기준은 2일이며 `GVSKB_INTEL_MAX_AGE_DAYS`로 조정합니다.
- **레지스트리 정보** — 패키지 실재 여부·발행일·라이선스 대조에는 별도 자료가 필요합니다. 승인된 요청 파일을 바탕으로 외부망에서 수집해 반입합니다. 이전의 악성·취약점 지적도 함께 검토하세요.

```sh
# 외부망의 서명 환경
gvskb intel-bundle export gvskb-intel-bundle.zip --sign-key-env ORG_SIGN_KEY
gvskb registry-meta collect request.json --out registry.zip --sign-key-env ORG_SIGN_KEY

# 망분리 PC
gvskb registry-meta import registry.zip
gvskb registry-meta status
gvskb intel-log
gvskb intel-log --verify
```

`intel-log.jsonl`에는 반입·갱신·거부 이력이 남습니다. OSV는 패키지와 영향 버전 대조에 쓰입니다. CISA KEV, NVD, FIRST EPSS, KISA KNVD 공지와 지원 종료 정보는 우선순위와 근거 확인에 활용합니다. 수집 시점 이후의 취약점은 별도로 확인하세요.

</details>

## 오탐과 검토 의견

우선 파일·행과 값의 출처를 확인하세요. 특히 **패턴 일치만**으로 표시된 항목은 실제 사용 경로와 보호 처리를 살펴야 합니다. 의견 기록과 [기관의 승인 예외](#예외와-외부-목적지)는 별도로 관리합니다.

<details>
<summary>오탐·미탐 의견을 기록하고 통계 보기</summary>

```sh
gvskb feedback check.json --sheet review.html
```

`review.html`을 열어 의견과 근거를 선택하고 JSON을 내려받으세요. 내려받은 파일을 원본 점검 JSON과 같은 폴더에 두고, `agency01_app02`는 기관과 사업을 구별하는 가명으로 바꾸세요.

```sh
gvskb feedback check.json --ingest review.json --project agency01_app02
gvskb feedback --dashboard summary.html
```

의견은 PC의 `~/.gvskb/field-labels.sqlite3`에 저장됩니다. 의견표에는 내부 파일 경로가 있으므로 외부 공유를 피하세요. 의견 기록은 점검 등급이나 예외 승인에 영향을 주지 않습니다.

</details>

<details>
<summary>명령행으로 개별 발견에 라벨 남기기</summary>

`gvskb label`은 개별 발견의 정탐(`tp`)·오탐(`fp`)·미탐(`fn`)을 기록합니다. 발견 번호 또는 JSON의 `match_fingerprint`로 대상을 지정할 수 있습니다. `gvskb label --stats`에서 집계를 확인하세요. 현장 라벨을 사용하는 환경에서는 `GVSKB_FIELD_LABELS` 설정도 확인하세요. 기존 현장 라벨 파일(`field-labels.jsonl`)과 `feedback`의 SQLite 의견 이력은 별개입니다.

</details>

## CI와 배포 검증

### 종료 코드로 커밋과 배포 관리하기

`gvskb scan`의 기본값은 `--fail-on warn`입니다. 정상적으로 점검 결과를 만든 경우 **0은 선택한 실패 기준을 통과**, **1은 검토 필요**, **2는 차단**, **3은 판정 불가**를 뜻합니다. 명령 오류나 오래된 결과 파일과 혼동하지 않도록 이번 실행의 JSON과 `inspection_id`도 확인하세요.

| `--fail-on` | 실패로 처리하는 범위 |
|---|---|
| `warn` | 검토 필요, 차단, 판정 불가, 검사 미완료 |
| `block` | 차단, 판정 불가, 검사 미완료. 완료된 검사의 검토 필요는 0일 수 있습니다. |
| `dependency` | 의존성 차단만 반영합니다. 다른 차단 사유나 검사 미완료를 놓칠 수 있습니다. |
| `never` | 판정으로 작업을 중단하지 않습니다. 결과 수집용입니다. |

자동화에서는 `gvskb status --json`의 `gate_contract`로 연동 규약을 확인합니다. 각 결과의 `gate.scope`가 `project`인지, `gate.complete`가 참인지, `gate.deployment_hold`가 거짓인지 확인하세요. **보류 사유**는 `gate.reason`과 `gate.deployment_reason`을 함께 읽습니다. 개별 소스의 `block` 등급은 프로젝트 전체의 `gate.blocked`와 다를 수 있습니다. [판정 코드](src/gvskb/gate.py)와 [연동 규약](src/gvskb/contract.py)을 참고하세요.

<details>
<summary>GitHub Actions와 pre-commit 예시</summary>

검사 전용 러너에 기관이 승인한 버전과 엔진을 설치하고, 신뢰하는 위협 정보를 준비하세요. 출력물은 점검 대상 폴더 밖에 둡니다. 다음은 워크플로의 `steps`에 넣는 예입니다.

```yaml
- name: 프로젝트 점검
  run: gvskb scan . --deps local --fail-on warn --format json -o "$RUNNER_TEMP/check.json"
- name: 배포 보류 확인
  run: |
    python - <<'PY'
    import json, os
    from pathlib import Path
    report = json.loads((Path(os.environ["RUNNER_TEMP"]) / "check.json").read_text(encoding="utf-8"))
    gate = report["gate"]
    if gate["scope"] != "project" or gate["complete"] is not True or gate["deployment_hold"] is not False:
        raise SystemExit(gate.get("deployment_reason") or "배포 보류")
    PY
```

개발 중 커밋 전에 점검하려면 `.pre-commit-config.yaml`에 아래 항목을 추가하세요. 패키지 대조까지 수행하므로 실행 환경에 위협 정보가 필요합니다.

```yaml
repos:
  - repo: local
    hooks:
      - id: vibecode-checker
        name: 프로젝트 보안 점검
        entry: gvskb scan . --deps local --fail-on warn --stdout
        language: system
        pass_filenames: false
```

</details>

### SBOM 만들기와 읽기

```sh
gvskb scan ./my-app --deps local --sbom sbom.cdx.json --format json -o inventory.json
gvskb sbom-report sbom.cdx.json -o sbom.html
gvskb sbom vendor-sbom.json
```

- 첫 명령은 패키지 검사 결과로 CycloneDX 1.6 구성 명세를 만듭니다. `--project-name`, `--project-version`, `--declared-scope`로 대상 정보를 명시할 수 있습니다.
- `sbom-report`는 명세를 읽기 편한 HTML로 변환합니다. 납품받은 CycloneDX·SPDX JSON의 검사에는 `sbom`을 사용합니다.
- 라이선스가 비었거나 버전 미확정, 생략, 상한 초과가 표시되면 별도 근거를 요청하세요. 제출할 때 같은 회차의 JSON·HTML과 맞는지 확인하세요.

### 배포 직전 소스 대조

```sh
gvskb ruleset
gvskb verify-tree ./my-app --report recheck.json
```

점검한 파일과 현재 소스가 같으면 0, 달라졌으면 1, 대조할 수 없으면 3입니다. 지문이 없는 옛 보고서나 검사에서 빠진 산출물은 별도 확인이 필요합니다. 기대한 규칙 버전을 `GVSKB_EXPECT_RULESET`으로 지정하면 불일치 경고를 확인할 수 있습니다.

### 예외와 외부 목적지

**승인된 예외가 있어도 담당자 검토가 남습니다.** 적용된 예외, 인라인 제외, 무효이거나 코드 지문이 없는 예외는 `exceptions_review` 사유가 될 수 있습니다. 보고서의 예외 내역을 승인 문서와 대조하세요.

<details>
<summary>예외 파일과 외부 연계 승인 목록 예시</summary>

기관이 승인한 사항만 `.gvskb-exceptions.yaml`에 기록합니다. 아래 값은 형식 예시입니다. 실제 승인자·대상 행·사유·기한과 코드를 대조하세요.

```yaml
exceptions:
  - rule_id: GOV-FLASK-DEBUG-001
    file: app.py
    line: 47                 # 선택 — 지정하면 그 줄만
    reason: 내부 개발서버 전용 — 외부 노출 없음
    approved_by: 정보보안담당관
    expires: 2027-06-30      # 만료되면 자동으로 다시 게이트에 걸림
    # fingerprint: <16자리>  # 선택 — 승인한 그 코드에 묶음(코드가 바뀌면 예외 자동 무효)
```

`fingerprint`를 지정하면 코드가 달라질 때 기존 예외가 무효가 됩니다. 기관 공통 예외는 `GVSKB_EXCEPTIONS_DIR`에서 관리합니다.

승인된 외부 연계는 `.gvskb-network.yaml`에 기록합니다.

```yaml
approved_hosts:
  - host: api.example.or.kr        # 정확한 호스트, 또는 "*.example.or.kr"(하위 도메인만)
    purpose: 물가정보 조회(DMZ 연계서버 경유)
    approver: 정보보안담당
    expires: 2027-06-30
    reference: 승인 근거 문서 번호   # 선택
```

`host`·`purpose`·`approver`·`expires` 가 없거나 만료됐거나 너무 넓은 와일드카드는 '무효'로 표시됩니다. **이 파일은 차단을 풀지 못합니다** — 행정망·실증 프로파일의 외부 통신·외부 AI 차단은 기관 정책이라, 그 예외는 보안담당자가 프로파일의 `allowed_hosts` 에 적습니다.

</details>

### 감사로그와 SARIF

- 기본 저장 위치는 `~/.gvskb/audit`의 월별 JSONL입니다. `GVSKB_AUDIT_DIR`로 경로를 바꾸고 `gvskb audit status`와 `gvskb audit tail`로 상태와 최근 기록을 확인합니다.
- `gvskb audit verify`로 기록의 해시 연결을 검사하세요. 이 방법만으로 끝부분이 잘린 경우까지 확인할 수는 없습니다.
- 자동 정리 기간은 `GVSKB_AUDIT_RETAIN_MONTHS`로 지정합니다. `gvskb audit prune --months 12`는 정리 후보를 보여 줍니다. 실제 삭제 전에는 기관 보존 기준을 확인하세요.
- 보안도구 연동용 SARIF 2.1.0은 `gvskb scan ./my-app --format sarif -o result.sarif`로 저장합니다.

## 기여와 문의

[규칙 파일](rules/)에 탐지 패턴과 근거, 탐지돼야 하는 예제(`examples.positive`)와 정상 예제(`examples.negative`)를 함께 작성하세요. 규칙과 엔진을 변경한 경우 저장소 소스에서 카탈로그도 갱신하세요.

```sh
python -m pip install ".[dev,ts]"
gvskb validate-rules --fail-on error
gvskb evaluate
python scripts/normalize_sources.py --check
python scripts/review_rules.py --check
python -m pytest -q
```

카탈로그 검증에는 저장소의 평가 정답표가 필요합니다. 설치 파일에는 정답표가 포함되지 않아 검증 열의 건수가 달라질 수 있습니다. 저장소 루트에서 다음과 같이 소스를 지정하세요. macOS·Linux에서는 첫 줄 대신 `export PYTHONPATH=src`를 사용하세요.

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
python -m gvskb catalog --check
```

규칙 변경을 반영할 때는 같은 환경에서 `python -m gvskb catalog --out rules/CATALOG.md`로 다시 만듭니다. 판정에 쓰이는 필드를 바꿨다면 `gvskb ruleset --bump`에 새 버전을 지정해 잠금 파일을 갱신하세요.

- [Issues](https://github.com/Lex6won/vibecode-checker/issues)에서 버그와 반복되는 오탐을 제보할 수 있습니다. 실제 소스·개인정보·내부 경로는 제거하세요.
- 사용 질문, 기관 교육 자료, 기능 제안은 [Discussions](https://github.com/Lex6won/vibecode-checker/discussions)를 이용하세요.
- 보안 취약점은 [비공개 신고 절차](SECURITY.md)를 따라 주세요.

## 이용 조건

이 도구는 공공기관의 1차 점검과 검토 자료 작성을 돕습니다. 공식 보안성 검토와 배포 승인은 기관의 절차를 따르세요.

**[PolyForm Noncommercial 1.0.0 및 수급사업자 추가 허가](LICENSE)**

- 공공기관·교육기관·연구기관 등의 사용과 개인의 연구·학습 목적 사용에 관한 조건은 라이선스 본문에서 확인하세요.
- 수급사업자·하수급사업자의 추가 허가는 허용 대상 기관의 계약 이행 목적과 기간에 한정됩니다. 해당 기관에 수정본을 납품하는 경우도 포함합니다.
- 자체 상용 제품이나 유료 서비스로 공급하는 일은 이 추가 허가 범위에 포함되지 않습니다. 재배포할 때는 필수 고지와 추가 허가가 담긴 [LICENSE 전체](LICENSE)를 함께 전달하세요.
- HTML 보고서에 내장된 Pretendard에는 별도의 [SIL Open Font License 1.1](src/gvskb/fonts/OFL-Pretendard.txt)이 적용됩니다.

# 바이브코딩 보안 체커

프로젝트 폴더에서 개인정보·비밀값 노출, 위험한 코드와 취약 패키지를 점검합니다. 한국어 보고서에서 **어느 파일을 고쳐야 하는지**와 **무엇을 다시 확인해야 하는지** 볼 수 있습니다.

[![폴더 점검부터 검토용 보고서 만들기까지 45초 사용 가이드](assets/readme/checker-preview.jpg)](assets/readme/vibecode-checker-promo.mp4)

[45초 사용 영상 열기](assets/readme/vibecode-checker-promo.mp4) · 재생되지 않으면 MP4 파일을 내려받으세요.

## 1. 처음 한 번 설치하기

기관 포털을 이용하면 PC에 체커를 설치할 필요가 없습니다. 직접 점검할 때는 Python 3.11 이상이 필요합니다.

- **일반 사용자**는 [배포 파일](https://github.com/Lex6won/vibecode-checker/releases)에서 기관이 지정한 버전의 설치 명령을 사용하세요. 망분리 환경에서는 담당자가 제공한 설치 파일과 취약점 정보를 사용하세요.
- **이 브랜치의 기능을 사용하려면** 저장소를 내려받은 뒤 저장소 폴더에서 아래 명령을 실행하세요. `[ts]`는 JavaScript·TypeScript 파일 간 분석에 필요합니다.

```sh
python -m pip install ".[ts]"
gvskb version
gvskb doctor
```

설치 후 명령을 찾지 못하면 설치할 때 사용한 Python 환경에서 터미널을 다시 열고 `python -m gvskb version`을 실행하세요.

## 2. 폴더 점검과 보고서 만들기

점검할 폴더의 **상위 폴더**에서 터미널을 열고 `my-app`을 실제 폴더 이름으로 바꾸세요. 경로에 공백이 있으면 따옴표로 감싸세요.

```sh
gvskb scan ./my-app --format json -o check.json
gvskb report check.json -o check
```

**`check.html`을 브라우저에서 여세요.** `check.json`은 같은 점검의 근거 자료입니다. 경고 때문에 첫 명령이 0이 아닌 종료 코드를 반환해도 이번 점검에서 JSON이 저장됐다면 두 번째 명령을 실행할 수 있습니다. 오래된 파일과 섞이지 않도록 검사 일시와 대상을 확인하세요.

| 필요한 작업 | 사용할 명령 |
|---|---|
| 바로 보고서 받기 | `gvskb scan ./my-app` · 기본 저장 위치는 프로젝트 안의 `.check-reports/` |
| 기관 개인정보 규칙 적용 | `gvskb scan ./my-app --pii-patterns ./patterns.yaml --format json -o check.json` |
| 패키지 명세도 저장 | `gvskb scan ./my-app --deps local --sbom sbom.cdx.json --format json -o check.json` |
| 설치 버전과 검사 환경 확인 | `gvskb status --json` |

패키지 명세와 잠금 파일을 함께 넣으세요. 패키지 검사 결과가 없으면 SBOM이 만들어지지 않을 수 있습니다. 이때는 패키지와 취약점이 없다고 판단할 수 없습니다.

**외부 스크립트가 미완료로 표시되면** 보고서의 `page.html#script-1`은 해당 파일에서 첫 번째로 확인한 외부 스크립트를 뜻합니다. 패키지와 버전을 확인하고 다시 점검하세요. 체커는 원격 파일을 내려받지 않습니다.

<details>
<summary>기관 담당자용 · 파일 지문으로 외부 스크립트 식별하기</summary>

1. 검증한 배포본의 SHA-256 지문을 소문자 64자리로 적고 패키지명과 버전을 연결한 JSON 파일을 점검 폴더 밖에 두세요. 형식은 `{"<SHA-256 지문>": ["패키지명", "1.2.3"]}`입니다.
2. 환경 변수 `GVSKB_VENDOR_MANIFEST`에 해당 파일의 절대 경로를 설정하세요.
3. HTTPS 스크립트 태그에 `crossorigin="anonymous"`와 단일 `integrity="sha256-…"` 값(Base64)이 있는지 확인한 뒤 위의 패키지 명세 저장 명령을 실행하세요.

지문이 일치해도 취약점 대조는 별도로 완료해야 합니다.

</details>

## 3. 결과에 따라 조치하기

| 보고서 판정 | 다음 행동 |
|---|---|
| 이상 없음 | 검사 범위와 누락 여부를 확인하고 기관 검토 절차를 따르세요. |
| 검토 필요 | 표시된 파일과 줄에서 입력 출처, 사용 위치, 보호 처리를 확인하세요. 오탐이라면 근거를 남기세요. |
| 차단 | 차단 항목부터 수정하고 같은 범위로 다시 점검하세요. |
| 판정 불가·검사 미완료 | 누락 파일, 분석 생략, 취약점 정보와 패키지 버전을 확인하고 재점검하세요. |

**검토가 필요한 경고는 다음과 같이 확인하세요.**

- **웹 화면**에서 창 간 메시지나 HTML 출력 경고가 나오면 공용 함수와 다른 파일을 거쳐 온 값도 확인하세요. 기관·사용자별 조회는 서버에서 접근 권한을 확인하는지 살펴보세요.
- **Python 로그인**은 서버나 게이트웨이에서 반복 시도를 제한하는지 확인하세요.
- **출금·결제**는 동시 요청에도 같은 잔액이 중복 사용되지 않는지, 서버가 단가를 다시 조회하고 수량을 검증하는지 확인하세요.
- **Java**는 일부 SQL 문자열 연결만 점검합니다. 전체 코드는 별도로 분석하세요.

## 4. 수정 후 재점검하기

```sh
gvskb scan ./my-app --format json -o recheck.json
gvskb report recheck.json -o recheck
```

처음과 같은 검사 설정을 사용하고, 지적된 위치에서 문제가 해소됐는지 확인하세요. 제출할 때는 **같은 최종 점검의 HTML과 JSON**을 기관이 지정한 경로로 전달하세요. 보고서에 파일 경로나 점검 근거가 포함될 수 있습니다. 체커 판정만으로 운영 배포가 승인되지는 않습니다.

<details>
<summary>AI 코딩 도구에서 사용하기 · MCP</summary>

MCP 서버 설정에 다음 내용을 추가하고 도구를 다시 시작하세요.

```json
{
  "mcpServers": {
    "vibecode-checker": {
      "command": "gvskb-server",
      "args": []
    }
  }
}
```

프로젝트를 연 뒤 “현재 프로젝트 폴더를 점검하고 먼저 고칠 항목과 검사하지 못한 파일을 알려줘”라고 요청하세요. 연결이 안 되면 `gvskb-server`가 설치된 환경을 확인하세요.

</details>

[보안 문제 신고](SECURITY.md) · [이용 조건](LICENSE)

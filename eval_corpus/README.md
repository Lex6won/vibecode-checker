# eval_corpus — gvskb 독립 벤치마크 코퍼스

지원 언어 밖의 Java 사례 H-08·H-09는 manifest.yaml의 boundary_samples에 두 줄만 보관합니다. 독립 평가가 scan_code로 대조하며, 파일 단위 외부 도구 비교에는 포함하지 않습니다. 기존 정탐·미탐은 경계 점수의 별도 항목으로 집계합니다.

> ⚠️ **경고: 이 폴더의 모든 코드는 의도적으로 취약하게 작성된 테스트 샘플입니다.**
> - 모든 API 키·토큰·비밀번호·주민등록번호·전화번호는 **가짜(FAKE) 테스트 값**입니다 (실제 자격증명·개인정보 아님).
> - 주민등록번호는 형식만 맞춘 임의 값이며 유효 검증번호가 아닙니다.
> - **이 코드를 설치·실행·배포하지 마십시오.** 오직 gvskb 탐지 성능 측정 용도입니다.

## 목적

협의자료의 "자체 평가 P/R/F1 100%"는 각 룰에 내장된 예제를 룰 자신에게 되먹인 **자기참조 평가**입니다.
이 코퍼스는 그와 **독립적인** ground truth를 제공하여, 실제 바이브코딩 산출물에 대한 탐지율·오탐율을 정량 측정합니다.

## 구성

| 디렉터리 | 언어 | 시나리오 | 시드 |
|---|---|---|---|
| `projects/a_minwon_flask/` | Python | Flask 민원 조회 앱 | SQLi·시크릿·RRN·MD5·경로조작·debug |
| `projects/b_express_api/` | JavaScript | Express API | eval·XSS·시크릿·명령주입·new Function |
| `projects/c_static_page/` | HTML+JS | 정적 안내 페이지 | DOM XSS·innerHTML·RRN |
| `projects/d_llm_chatbot/` | Python | LLM 챗봇/RAG | 프롬프트 인젝션·시크릿·exec(LLM출력)·pickle·RRN·verify=False |
| `projects/e_data_pipeline/` | Python | pandas 파이프라인 | read_pickle·RRN/전화·os.system |
| `projects/f_dependencies/` | manifest | 취약 의존성 | 취약버전·typosquat |
| `projects/g_clean_twins/` | Py/JS | **음성 대조군**(안전 코드) | 오탐 측정 |
| `projects/h_hard_variants/` | Py/JS/Java | **경계 프로브** | alias/난독화/JWT/Java — 미탐 한계 측정 |

`manifest.yaml` = ground truth 라벨. `scripts/run_benchmark.py` 로 실행하면 `results/` 에 결과 생성.

## 결과 읽는 법

- `vulnerability`는 같은 파일에서 지정 위치 ±2행 안에 기대 규칙이 있어야 정탐입니다. 같은 줄에 병합된 규칙도 인정하며, 다른 종류의 경고는 점수에 넣지 않습니다.
- `hard_variant`는 ±1행으로 제한합니다. 정답은 `truth`의 `positive`(탐지 대상)와 `negative`(해당 규칙의 정상 대조)로 정합니다. `expect_detected`는 과거 엔진의 예상 동작입니다. B-92와 D-08은 정상 대조입니다. H-07과 H-09는 과거 예상이 거짓이어도 탐지 대상입니다.
- `boundary_counts`의 `all`은 전체, `in_scope`는 Python·JavaScript·TypeScript, `outside`는 그 외 언어입니다. TP는 정탐, TN은 정상 판정, FP는 오탐, FN은 미탐입니다. 이전 집계 `hard_detected`는 정답 구분 전의 단순 일치 수입니다. 특정 언어의 표본이 없으면 그 언어의 성능을 추정할 수 없습니다.
- `known_gap`은 별도 공백 목록입니다. 규칙 ID가 없으면 같은 범주 일치만 검토 후보로 표시합니다. 파일 단위 정상 대조, 경계 사례, 미분류 추가 경고, 별도 평가 세트의 공백은 각각 확인하세요. 시드 탐지율만으로 전체 성능을 판단할 수 없습니다.

## 재현

```bash
# 저장소 루트에서
GVSKB_MODE=offline PYTHONPATH=src python scripts/run_benchmark.py
```

실행 결과는 로컬에서 보관합니다. 판정과 규칙 버전을 함께 기록하세요.

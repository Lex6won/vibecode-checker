# m_secrets_2026 — 비밀값 말뭉치

공급자가 발급하는 토큰(접두·길이가 정해진 값)과 낱말형 비밀값이 코드·설정·CI 파일에 박힌 모양을 재현한 채점표다.
값은 전부 난수로 만든 **합성 문자열**이며 어디에도 등록된 적 없다. 도메인은 `.example` 합성이다.

- `t*` = 탐지 대상(Python 설정·`.env.production`·JSON·TypeScript 헤더 문자열·GitHub Actions env),
  `n*` = 같은 생태계의 정상 모양(자리표시자·환경변수 읽기·접두가 비슷한 식별자·해시·정규식·형식 설명 문서).
- 실행: `GVSKB_MODE=offline PYTHONPATH=src python scripts/run_holdout.py --corpus m_secrets_2026`
  → `eval_corpus/results/m_secrets_2026_results.md`
- 같은 말뭉치를 gitleaks 와 나란히 재려면 `python scripts/bench_compare.py all --tools gvskb,gitleaks --corpus m_secrets_2026`
  (gitleaks 는 저장소 밖 별도 폴더에 둔다 — 스크립트 머리말 참조).
- 룰 `GOV-SECRET-PROVIDER-TOKEN-001` 의 각 형식은 gitleaks 기본 룰 설정(v8.30.1)의 정규식과 대조했고, 룰 머리말 `sources` 에 그 룰 ID 를 적었다.

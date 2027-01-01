"""Source-only checks. These are manual review signals, never proof of exploitability."""
from pathlib import Path
import re

from .boundary_review import _signal
from .flow_skips import record

# Map the review reason to the guide independently from the actual weakness.
# Expired handles are CWE-672, not a native memory use-after-free.
CHECKS = {
    "INPUT-10": (90, "injection", "LDAP 검색 필터에 요청 값 사용", "LDAP 필터 전용 이스케이프를 적용하고 검색 범위를 제한하세요."),
    "INPUT-11": (352, "authz", "세션 기반 변경 요청의 위조 방어 확인", "공통 미들웨어와 라우트에서 CSRF 토큰 또는 출처 검증을 확인하세요."),
    "INPUT-15": (565, "authz", "쿠키 값으로 권한 분기", "서버가 확인한 사용자와 권한으로 접근을 결정하세요."),
    "INPUT-17": (134, "injection", "외부 입력을 서식 문자열로 사용", "서식은 고정하고 공개해도 되는 값만 인자로 전달하세요."),
    "SEC-05": (312, "privacy", "민감정보의 직접 저장 확인", "브라우저에 인증정보를 남기지 말고 DB 저장 전 보호 처리와 저장 범위를 확인하세요."),
    "SEC-08": (338, "crypto", "보안 토큰에 일반 난수 사용", "인증용 난수는 secrets 등 보안용 생성기로 만드세요."),
    "SEC-09": (521, "auth", "짧은 비밀번호를 허용할 가능성", "가입과 변경 시 서버에서 기관 비밀번호 정책을 적용하는지 확인하세요."),
    "SEC-13": (615, "secrets", "주석에 계정과 비밀번호로 보이는 값", "실제 계정 여부를 확인하고 노출된 인증정보는 교체한 뒤 주석과 기록을 정리하세요."),
    "SEC-14": (759, "crypto", "비밀번호에 일반 해시를 직접 사용", "사용자별 솔트가 적용되는 검증된 비밀번호 저장 함수를 사용하세요."),
    "SEC-15": (494, "supply-chain", "내려받은 파일을 코드로 불러옴", "신뢰할 수 있는 별도 기록의 지문 또는 서명을 검증한 뒤 실행하세요."),
    "SEC-16": (307, "rate-limit", "로그인 반복 시도 제한 확인", "서버나 게이트웨이에서 계정과 접속지별 시도 횟수를 제한하는지 확인하세요."),
    "TIME-01": (367, "race", "파일 존재 확인 후 같은 경로 사용", "파일 교체 가능성을 확인하고 직접 열어 오류를 처리하세요."),
    "TIME-02": (674, "availability", "종료 조건이 보이지 않는 직접 재귀", "종료 조건과 최대 깊이를 확인하세요."),
    "ERR-02": (390, "error", "처리 없이 예외를 무시함", "실패 시 안전하게 중단하거나 복구하고 필요한 진단 기록을 남기세요."),
    "ERR-03": (754, "error", "예외를 일반 오류로 바꿔 전달", "예외 종류를 좁히고 원인을 내부에 보존하세요. 사용자 응답에는 상세 정보를 빼세요."),
    "CODE-01": (476, "code-quality", "검색 실패 가능성이 있는 결과를 바로 사용", "결과가 없는 경우를 먼저 처리하세요."),
    "CODE-02": (772, "resource", "함수가 연 파일의 정리 경로 확인", "파일을 직접 열었다면 실패 경로에서도 닫히도록 finally 등을 사용하세요."),
    "CODE-03": (672, "resource", "닫거나 반환한 자원을 다시 사용", "마지막 사용 뒤에 자원을 반환하고 필요하면 새로 얻으세요."),
    "CODE-04": (457, "code-quality", "초기화가 누락될 수 있는 변수", "모든 분기에서 값을 할당하거나 먼저 초기값을 지정하세요."),
    "ENCAP-01": (488, "privacy", "요청 정보를 전역 변수로 공유", "서로 다른 사용자에게 정보가 섞이지 않도록 요청이나 세션 단위로 분리하세요."),
    "API-01": (350, "authz", "역방향 DNS 결과에 따른 접근 분기", "호스트 이름만으로 접근을 허용하지 말고 인증과 권한을 검증하세요."),
    "API-02": (676, "code-quality", "모호한 Buffer 생성자 사용", "자료 종류에 따라 Buffer.from 또는 초기화된 Buffer.alloc을 사용하세요."),
}
EXTRA_CHECKS = {
    "EXTERNAL-ARG": (20, "input_validation", "요청값이 외부 패키지 호출에 전달됨", "외부 함수가 처리하는 입력 형식과 허용 범위를 확인하세요. 라이브러리 내부 동작은 확인되지 않았습니다."),
    "ASYNC-HTML": (79, "input_validation", "비동기 반환값을 HTML에 삽입", "응답 형식과 출력 위치를 확인하고 표시할 값에 HTML 이스케이프를 적용하세요."),
    "JWT-ALGORITHM": (347,"authentication","토큰 서명 검증에 허용 알고리즘 확인","키 유형과 발급자가 허용한 서명 알고리즘을 명시했는지 확인하세요."),
    "CREDENTIAL-URL": (598,"privacy","주소의 질의 값이 비밀번호 변경에 사용됨","URL 기록에 비밀번호가 남지 않도록 보호된 요청 본문으로 전달하세요."),
    "ADMIN-SCOPE": (862,"authz","관리 경로의 자료 처리 전 권한 확인","상위 라우터나 공통 미들웨어에서 관리자 역할과 기관 범위를 검사하는지 확인하세요."),
    "SESSION-COOKIE": (565,"authentication","사용자 정보를 직렬화해 세션 쿠키에 직접 저장","서버가 발급한 세션 식별자나 서명과 만료가 검증되는 쿠키를 사용하세요."),
    "KEY-ISSUE": (770,"rate-limit","인증 키를 생성해 응답하는 경로","인증 후 사용자별 발급 횟수와 재발급 시 이전 키 폐기를 확인하세요."),
    "RECORD-SCOPE": (639,"authz","요청 식별자로 개별 자료 조회","현재 사용자와 소속 기관이 볼 수 있는 자료로 조회 범위를 제한했는지 확인하세요."),
    "PLAIN-PASSWORD": (256,"crypto","비밀번호 입력을 저장 함수에 직접 전달","저장 전 비밀번호 전용 단방향 해시 처리를 확인하세요. ORM 공통 처리도 확인하세요."),
    "VIEW-OPTIONS": (73,"input_validation","요청값이 화면 렌더링 설정에 전달됨","레이아웃과 파일명은 고정하고 화면에 표시할 필드만 전달하세요."),
    "BROWSER-TOKEN": (922,"privacy","브라우저 저장소에 인증정보 저장 가능성","스크립트가 인증 토큰을 읽을 수 있는지 확인하고 접근을 제한하세요."),
    "PARTIAL-URL": (601,"input_validation","주소 일부의 포함 여부로 비교","이동 경로를 결정하는 비교라면 파싱한 출처와 허용 목록을 정확히 비교하세요."),
    "ARCHIVE-OUTPUT": (22,"input_validation","압축 파일의 전체 항목을 풀기 전 경로 확인","항목의 최종 경로와 링크를 확인하고 지정 폴더 밖의 파일 생성을 제한하세요."),
    "WEAK-TOKEN":(330,"crypto","인증용 값에 예측 가능한 난수 사용","인증 코드와 토큰은 보안 난수 생성기로 발급하세요."),
    "ACCOUNT-OUTPUT":(201,"input_validation","인증에 사용한 레코드를 그대로 반환","비밀번호 해시 등 인증정보를 제외하고 필요한 필드만 반환하는지 확인하세요."),
    "SESSION-ID":(384,"misconfig","로그인 후 세션 식별자 갱신 확인","인증 성공 시 기존 세션을 폐기하고 세션 식별자를 새로 발급하는지 확인하세요."),
    "REDIRECT":(601,"input_validation","요청한 주소로 이동","이동 전에 URL을 파싱하고 허용한 출처와 정확히 일치하는지 확인하세요."),
    "TRUST-CONFIG":(942,"misconfig","요청 출처 또는 서버 정보 공개 범위 확인","운영 환경에 필요한 출처와 경로만 허용하는지 확인하세요."),
    "XML-INPUT-13":(611,"input_validation","업로드·요청 XML에서 외부 개체 처리 설정 확인","외부 개체와 DTD 로딩을 비활성화하세요."),
    "DESERIALIZE-CODE-03":(502,"input_validation","요청 데이터를 객체로 복원","허용한 자료 구조만 읽고 실행 기능이 없는 파서를 사용하세요."),
    "MATH-CODE":(94,"input_validation","요청 데이터를 수식으로 평가","허용한 연산과 입력만 처리하고 실행 범위를 제한하세요."),
    "TEMPLATE-INPUT-04":(79,"input_validation","템플릿 자동 이스케이프 비활성화","자동 이스케이프를 켜고 HTML 출력 위치를 확인하세요."),
    "COOKIE":(614,"misconfig","쿠키의 보안 전송 옵션 비활성화","운영 환경의 HTTPS 전용 쿠키 설정을 확인하세요."),
    "KEY":(321,"crypto","설정에 키 문자열이 포함됨","키 관리 저장소를 이용하고 노출 여부를 확인하세요."),

    "SCALAR-QUERY": (943,"input_validation","조회 조건에 요청 필드의 자료형 확인 필요","문자열이나 숫자 등 허용한 자료형만 사용하세요."),
    "QUERY": (943, "input_validation", "요청 객체가 조회 조건에 포함됨", "허용 필드와 값의 자료형을 제한하고 연산자 전달 여부를 확인하세요."),
    "OUTBOUND": (918, "input_validation", "요청값이 서버 통신 대상에 포함됨", "목적지와 리디렉션 경로를 허용 목록으로 제한하는지 확인하세요."),
    "COMMAND": (78, "input_validation", "요청값이 시스템 명령에 포함됨", "명령 실행을 피하고 입력값과 옵션을 허용 목록으로 제한하세요."),
    "PATH": (22, "input_validation", "요청값이 파일 경로에 포함됨", "정규화한 최종 경로가 허용 폴더 안에 있는지 확인하세요."),
    "CONTEXT": (79, "input_validation", "동적 URL 또는 이벤트 속성에 값 삽입", "HTML 문자 변환만으로는 부족합니다. URL 방식·목적지를 검증하고 인라인 이벤트를 분리하세요."),
    "FIELDS": (915, "input_validation", "요청에 포함된 필드 이름을 그대로 적용", "사용자가 수정 가능한 필드만 골라 명시적으로 대입하세요."),
}
PREFIX = "GOV-SOURCE-"
# Applied to tokenizer/parser comment nodes only. No matched text goes to the report.
_ACCOUNT = re.compile(
    r"(?:계정|로그인|credentials?|account|login|user(?:name)?)\s*[:=]\s*[\w.@-]{2,80}\s*[/|:]\s*"
    r"(?=[^\s]{6,128}(?:\s|$))(?=[^\s]{0,127}\d)(?=[^\s]{0,127}[a-zA-Z])[^\s]+", re.I)


def credential_comment(value):
    return bool(_ACCOUNT.search(value[:4096]) or re.search(
        r"(?:username|user|login|account|계정|아이디)\s*[:=]\s*[^\s,;]{2,80}[ ,;|/]+(?:pass(?:word|wd)?|pwd|pw|비밀번호|암호)\s*[:=]\s*[\"\']?(?=[^\s]{0,80}\d)[\w!@#$%.-]{6,80}", value[:4096], re.I))


def signal(path, line, key, engine):
    cwe, category, title, fix = (CHECKS if key in CHECKS else EXTRA_CHECKS)[key]
    row = _signal(path, line, PREFIX + key, category, title,
                  title + ". 해당 위치의 실행 조건과 공통 보호 처리를 함께 확인하세요.", fix, engine=engine)
    row.cwe = [f"CWE-{cwe}"]
    return row


def review_source(code, filename):
    suffix = Path(filename).suffix.lower()
    if suffix in {".py", ".pyw"}:
        from .python_source_review import review
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}:
        from .js_source_review import review
    else:
        return
    try:
        yield from review(code, filename)
    except (RecursionError, TypeError, AttributeError, IndexError, RuntimeError, ValueError, SyntaxError):
        record("source-review", "error", filename)

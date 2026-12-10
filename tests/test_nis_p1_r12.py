"""0.9 P1 — 보안성검토 결과(AI활용 프로그램 개발) 대비 보완: 필수 준수사항 8개 결과표 · 사람 점검 체크리스트 · 「보지 않는 것」 이름 ·
외부 AI 연계 판정(행정망 프로파일) · 설정 파일·접속 문자열 비밀값.

각 시험은 실측 탐침(2026-12-10)에서 나온 경계를 고정한다 — 특히 **자체 구축 AI(내부 base_url)를 외부로 막지 않는 것**과
**SDK 모양만으로 외부라고 단정하지 않는 것**, **기본 프로파일의 판정 기준은 바뀌지 않는 것**.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from gvskb import contract
from gvskb.gate import attach_gate, gate_status
from gvskb.nis_items import HUMAN, ITEMS, NG, OK, REVIEW, UNDETERMINED, nis_items_table
from gvskb.profiles import list_profiles, load_profile
from gvskb.scanner import scan_code
from gvskb.scanner import scan_path as _scan_path
from gvskb.scanners.external_surface import extract_api_connections


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVSKB_MODE", "offline")


def scan_path(path, **kw):
    """CLI·MCP 와 같은 흐름 — 저장 직전 attach_gate 가 게이트·서식 결과표·필수 준수사항 결과표를 붙인다."""
    return attach_gate(_scan_path(path, **kw))


def _proj(tmp_path: Path, files: dict[str, str]) -> Path:
    d = tmp_path / "p"
    for rel, code in files.items():
        f = d / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(code, encoding="utf-8")
    return d


def _row(report, key: str) -> dict:
    return next(r for r in report.nis_items["items"] if r["key"] == key)


# ---------------------------------------------------------------------------
# 1. 외부 연결 엔진 — 주소 리터럴 vs SDK 추정 vs 내부 base_url
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code,expect", [
    ('r = requests.post("https://api.openai.com/v1/chat/completions", json=d)\n', [("api.openai.com", False, False)]),
    ('c = OpenAI()\nr = c.chat.completions.create(model="m", messages=x)\n', [("api.openai.com", True, False)]),
    ('c = OpenAI(base_url="http://10.0.0.5:8000/v1")\nr = c.chat.completions.create(model="m", messages=x)\n', [("api.openai.com", True, True)]),
    ('c = OpenAI(base_url="http://localhost:11434/v1")\nr = c.chat.completions.create(model="m", messages=x)\n', [("api.openai.com", True, True)]),
    ('c = OpenAI(base_url="http://llm-gw:8000/v1")\nr = c.chat.completions.create(model="m", messages=x)\n', [("api.openai.com", True, True)]),
    ('c = OpenAI(base_url=os.environ["LLM_URL"])\nr = c.chat.completions.create(model="m", messages=x)\n', [("api.openai.com", True, False)]),
])
def test_surface_marks_inferred_and_internal_base(code: str, expect: list) -> None:
    got = [(c.target, c.inferred, c.internal_base_url) for c in extract_api_connections(code, "app.py")]
    assert got == expect


def test_cohere_pattern_needs_module_prefix() -> None:
    # `genai.Client(api_key=…)` 가 Cohere 로 적히던 오분류(실측 T5) — cohere 모듈 접두가 있어야 Cohere 다.
    targets = {c.target for c in extract_api_connections('from google import genai\nc = genai.Client(api_key=k)\n', "g.py")}
    assert "api.cohere.ai" not in targets and "generativelanguage.googleapis.com" in targets
    real = extract_api_connections("import cohere\nco = cohere.ClientV2(api_key=k)\nr = co.chat(model='c', messages=m)\n", "c.py")
    assert [(c.target, c.sdk_default_endpoint) for c in real] == [("api.cohere.ai", True)]


def test_openai_sdk_never_sdk_default() -> None:
    # OpenAI SDK 는 OPENAI_BASE_URL 환경변수로 주소를 바꾸는 일이 흔해 기본 목적지로 단정하지 않는다.
    conns = extract_api_connections("from openai import OpenAI\nc = OpenAI()\nr = c.chat.completions.create(model='m', messages=x)\n", "o.py")
    assert conns[0].inferred and not conns[0].sdk_default_endpoint


def test_external_base_url_in_ai_sdk_file_is_ai() -> None:
    code = 'c = OpenAI(base_url="https://api.together.xyz/v1")\nr = c.chat.completions.create(model="m", messages=x)\n'
    conns = {c.target: c for c in extract_api_connections(code, "app.py")}
    assert conns["api.together.xyz"].category == "ai" and conns["api.together.xyz"].inferred is False
    # AI SDK 가 없는 파일의 base_url 은 AI 로 분류하지 않는다.
    plain = extract_api_connections('BASE_URL = "https://api.weather.example.com/v2"\nr = requests.get(BASE_URL)\n', "w.py")
    assert plain[0].category != "ai"


# ---------------------------------------------------------------------------
# 2. 게이트 — 행정망 프로파일의 외부 AI 판정, 기본 프로파일 무변화
# ---------------------------------------------------------------------------

AI_CASES = [
    ("literal", {"app.py": 'import requests\nr = requests.post("https://api.openai.com/v1/chat/completions", json={})\n'}, True, False),
    # Google GenAI SDK 는 주소 변경 설정이 없으면 항상 Google 로 간다 — SDK 기본 목적지로 외부(실측 T5 Gemini 챗봇).
    ("gemini_sdk", {"app.py": 'import google.generativeai as genai\nm = genai.GenerativeModel("gemini-pro")\nr = m.generate_content("hi")\n'}, True, False),
    ("gemini_new_sdk", {"app.py": 'from google import genai\nc = genai.Client(api_key=k)\nr = c.models.generate_content(model="g", contents="x")\n'}, True, False),
    # 주소를 바꾸는 설정이 있으면 단정하지 않는다.
    ("gemini_http_options", {"app.py": 'from google import genai\nc = genai.Client(api_key=k, http_options={"base_url": u})\nr = c.models.generate_content(model="g", contents="x")\n'}, False, True),
    # 사용자 함수 이름 generate_content 는 Gemini 가 아니다.
    ("user_fn_generate_content", {"app.py": "def generate_content(page):\n    return page\nx = generate_content(1)\n"}, False, False),
    ("internal_base", {"app.py": 'from openai import OpenAI\nc = OpenAI(base_url="http://10.0.0.5:8000/v1", api_key="local")\nr = c.chat.completions.create(model="q", messages=[])\n'}, False, False),
    ("service_base", {"app.py": 'from openai import OpenAI\nc = OpenAI(base_url="http://llm-gw:8000/v1")\nr = c.chat.completions.create(model="q", messages=[])\n'}, False, False),
    ("env_base", {"app.py": 'import os\nfrom openai import OpenAI\nc = OpenAI(base_url=os.environ["LLM_URL"])\nr = c.chat.completions.create(model="q", messages=[])\n'}, False, True),
    ("external_base", {"app.py": 'from openai import OpenAI\nc = OpenAI(base_url="https://api.together.xyz/v1")\nr = c.chat.completions.create(model="q", messages=[])\n'}, True, True),
    ("ollama_local", {"app.py": 'import requests\nr = requests.post("http://localhost:11434/api/generate", json={})\n'}, False, False),
    ("sdk_dependency_only", {"requirements.txt": "openai==1.40.0\n", "app.py": "x = 1\n"}, False, True),
    ("comment_only", {"app.py": "# see https://api.openai.com/docs\nx = 1\n"}, False, False),
    ("test_file", {"tests/test_ai.py": 'import requests\nr = requests.post("https://api.anthropic.com/v1/messages", json={})\n'}, False, False),
    ("doc_only", {"README.md": "호출 예: curl https://api.openai.com/v1/models\n", "app.py": "x = 1\n"}, False, False),
    ("none", {"app.py": "def add(a, b):\n    return a + b\n"}, False, False),
]


@pytest.mark.parametrize("name,files,exp_block,exp_cond", AI_CASES, ids=[c[0] for c in AI_CASES])
def test_admin_network_external_ai(tmp_path: Path, name: str, files: dict, exp_block: bool, exp_cond: bool) -> None:
    d = _proj(tmp_path, files)
    g = gate_status(scan_path(d, profile="admin-network"))
    assert any("external_ai" in r["criteria"] for r in g["block_reasons"]) is exp_block
    assert ("external_ai_unverified" in g["conditional_criteria"]) is exp_cond
    # 주소가 없는 추정·자체 구축 AI 를 '외부 통신'으로 다시 막지 않는다(실측: 내부 base_url 이 실증 진입 불가였다).
    assert any("external_egress" in r["criteria"] for r in g["block_reasons"]) is exp_block
    # 기본 프로파일의 판정 기준은 바뀌지 않는다.
    gd = gate_status(scan_path(d))
    assert not any("external_ai" in r["criteria"] for r in gd["block_reasons"])
    assert "external_ai_unverified" not in gd["conditional_criteria"]
    assert gd.get("external_ai") is None


def test_external_ai_allowed_hosts_exempt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb import gate as gate_mod
    from gvskb.profiles import ProfileSpec

    d = _proj(tmp_path, {"app.py": 'import requests\nr = requests.post("https://ai.agency.example.kr/v1/chat", json={})\n'
                                   'r2 = requests.post("https://api.openai.com/v1/chat/completions", json={})\n'})
    real = load_profile("admin-network")
    spec = ProfileSpec(**{**real.model_dump(), "ai_policy": {"external_ai": "deny", "allowed_hosts": ["api.openai.com"]},
                          "network_policy": {**real.network_policy, "allowed_hosts": ["api.openai.com", "ai.agency.example.kr"]}})
    monkeypatch.setattr("gvskb.profiles.load_profile", lambda pid: spec)
    g = gate_mod.gate_status(scan_path(d, profile="admin-network"))
    assert not any("external_ai" in r["criteria"] for r in g["block_reasons"])


def test_external_ai_reason_and_report_table(tmp_path: Path) -> None:
    from gvskb.report import render_markdown

    d = _proj(tmp_path, {"app.py": 'import requests\nr = requests.post("https://api.anthropic.com/v1/messages", json={})\n'})
    rep = scan_path(d, profile="admin-network")
    g = gate_status(rep)
    assert g["verdict"] == "blocked" and "외부 생성형 AI 연계" in g["reason"]
    assert g["external_ai"]["external"][0]["target"] == "api.anthropic.com"
    md = render_markdown(rep)
    assert "외부 통신 목적지(실증·행정망 프로파일)" in md and "`api.anthropic.com`" in md


def test_profiles_ai_policy() -> None:
    assert "admin-network" in list_profiles()
    for pid in ("admin-network", "pilot-zone", "internal-db-query"):
        assert load_profile(pid).ai_policy.get("external_ai") == "deny", pid
    for pid in ("public-default-strict", "web-civil-service", "civil-complaint-chatbot", "dev-quick"):
        assert load_profile(pid).ai_policy.get("external_ai") != "deny", pid
    assert load_profile("admin-network").network_policy.get("external_destinations") == "deny"


def test_contract_has_new_criteria_and_fields() -> None:
    assert contract.CONTRACT_VERSION == "1.2.0"
    assert "external_ai" in contract.BLOCK_CRITERIA
    assert "external_ai_unverified" in contract.CONDITIONAL_CRITERIA
    assert "nis_items" in contract.REPORT_FIELDS and "form_v12" in contract.REPORT_FIELDS


# ---------------------------------------------------------------------------
# 3. 결과표 — 8칸 · 값 · 근거
# ---------------------------------------------------------------------------

def test_table_shape(tmp_path: Path) -> None:
    rep = scan_path(_proj(tmp_path, {"app.py": "def add(a, b):\n    return a + b\n"}))
    t = rep.nis_items
    assert [r["key"] for r in t["items"]] == [k for k, _ in ITEMS]
    assert all(r["result"] in (OK, NG, REVIEW, UNDETERMINED, HUMAN) for r in t["items"])
    assert t["overall"] in (OK, NG, REVIEW, UNDETERMINED, HUMAN)
    assert _row(rep, "access_control")["result"] == HUMAN, "인가 발견이 없어도 권한 설계는 사람 점검 — '적합'이 아니다"
    assert _row(rep, "external_ai")["result"] == OK and _row(rep, "unauthorized_egress")["result"] == OK
    assert len(t["checklist"]) >= 15


def test_external_ai_row_by_profile(tmp_path: Path) -> None:
    d = _proj(tmp_path, {"app.py": 'import requests\nr = requests.post("https://api.openai.com/v1/chat/completions", json={})\n'})
    assert _row(scan_path(d), "external_ai")["result"] == REVIEW, "기본 프로파일은 '행정망이면 금지' 확인 필요"
    assert _row(scan_path(d, profile="admin-network"), "external_ai")["result"] == NG


def test_self_hosted_ai_is_ok_and_not_egress(tmp_path: Path) -> None:
    d = _proj(tmp_path, {"app.py": 'from openai import OpenAI\nc = OpenAI(base_url="http://10.0.0.5:8000/v1")\n'
                                   'r = c.chat.completions.create(model="q", messages=[])\n'})
    rep = scan_path(d)
    assert _row(rep, "external_ai")["result"] == OK and "자체 구축 AI" in _row(rep, "external_ai")["basis"]
    assert _row(rep, "unauthorized_egress")["result"] == OK


def test_egress_row_review_for_cdn_and_ng_under_deny(tmp_path: Path) -> None:
    d = _proj(tmp_path, {"templates/index.html": '<link href="https://fonts.googleapis.com/css2?family=Noto" rel="stylesheet">\n'})
    assert _row(scan_path(d), "unauthorized_egress")["result"] == REVIEW
    assert _row(scan_path(d, profile="admin-network"), "unauthorized_egress")["result"] == NG


def test_sensitive_and_credential_rows(tmp_path: Path) -> None:
    d = _proj(tmp_path, {"app.py": 'import openai\nrrn = request.form["rrn"]\n'
                                   'openai.chat.completions.create(model="m", messages=[{"role": "user", "content": f"주민번호 {rrn}"}])\n',
                         "settings.yaml": "db_url: postgresql://svc:S3cr3tPassw0rd@10.1.2.3/main\n"})
    rep = scan_path(d)
    assert _row(rep, "credential")["result"] == NG and "GOV-SECRET-CONNSTR-001" in _row(rep, "credential")["rules"]


def test_components_row_groups_same_basis(tmp_path: Path) -> None:
    rep = scan_path(_proj(tmp_path, {"app.py": "x = 1\n"}))
    basis = _row(rep, "components")["basis"]
    assert basis.count("의존성 목록(매니페스트·락파일)을 찾지 못함") == 1, basis


def test_predeploy_row_audit_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = _proj(tmp_path, {"app.py": "def add(a, b):\n    return a + b\n", "requirements.txt": ""})
    monkeypatch.setenv("GVSKB_AUDIT_DIR", "off")
    rep = scan_path(d)
    if rep.gate["verdict"] == "approved":
        assert _row(rep, "predeploy")["result"] == REVIEW and "감사로그" in _row(rep, "predeploy")["basis"]
    monkeypatch.setenv("GVSKB_AUDIT_DIR", str(tmp_path / "audit"))
    rep2 = scan_path(d)
    assert "감사로그" not in _row(rep2, "predeploy")["basis"]


def test_undetermined_when_no_files(tmp_path: Path) -> None:
    d = tmp_path / "empty"
    d.mkdir()
    t = nis_items_table(scan_path(d))
    by = {r["key"]: r["result"] for r in t["items"]}
    assert by["external_ai"] == UNDETERMINED and by["credential"] == UNDETERMINED and by["access_control"] == UNDETERMINED


def test_report_renders_table_and_checklist(tmp_path: Path) -> None:
    from gvskb.report import render_html, render_markdown

    rep = scan_path(_proj(tmp_path, {"app.py": "x = 1\n"}))
    md = render_markdown(rep)
    assert "## 보안성검토 결과 대응 — AI활용 프로그램 필수 준수사항" in md
    assert "### 사람 점검 체크리스트(자동 점검 밖)" in md and "| ☐ |" in md and "NTP" in md
    html = render_html(rep)
    assert "AI활용 프로그램 필수 준수사항" in html and "사람 점검 체크리스트" in html


def test_not_covered_names_infra_items() -> None:
    from gvskb.report import _SCOPE_NOT_COVERED

    joined = " ".join(_SCOPE_NOT_COVERED)
    for must in ("방화벽", "관리자 IP", "NTP", "1년", "DMZ", "호출 주기", "KCMVP", "개인정보파일", "인프라"):
        assert must in joined, must


# ---------------------------------------------------------------------------
# 4. 설정 파일·접속 문자열 비밀값(실측 탐침 20건 + 적대적 21건 중 대표)
# ---------------------------------------------------------------------------

SECRET_CASES = [
    ("settings.yaml", "db_url: postgresql://svc_user:S3cr3tPassw0rd@10.1.2.3:5432/main\n", True),
    ("appsettings.json", '{"ConnectionStrings": {"Default": "Server=10.0.0.5;Database=app;User Id=sa;Password=Str0ng!Pass99;"}}\n', True),
    ("config.ini", "[db]\nhost=10.0.0.5\npassword = Ini$ecret77\n", True),
    ("web.config", '<add name="d" connectionString="Data Source=10.0.0.5;User ID=sa;Password=XmlP@ss123!" />\n', True),
    ("db.py", 'engine = create_engine("postgresql+psycopg2://app:Rk8mQ2zvX9@10.2.3.4/app")\n', True),
    ("Db.cs", 'var cs = "Server=10.0.0.5;Database=app;User Id=sa;Password=Csh@rpPass1;";\n', True),
    ("ko.json", '{"login": {"password": "비밀번호를 입력하세요"}}\n', False),
    ("config.yaml", "db:\n  password: vault:secret/data/db#password\n", False),
    ("db.py", 'engine = create_engine(f"mysql://{DB_USER}:{DB_PASS}@{DB_HOST}/app")\n', False),
    ("db.js", "const url = `mongodb://${user}:${pass}@${host}/db`;\n", False),
    ("README.md", "MONGO_URI=mongodb+srv://<username>:<password>@cluster0.mongodb.net/\n", False),
    ("README.md", "DATABASE_URL=postgresql://user:password@localhost:5432/mydb\n", False),
    ("README.md", "Server=myServerAddress;Database=myDataBase;User Id=myUsername;Password=myPassword;\n", False),
    ("Db.cs", 'var cs = "Server=" + host + ";Database=app;Password=" + pwd + ";";\n', False),
    ("Db.cs", 'var cs = string.Format("Server={0};Password={1};", h, p);\n', False),
    ("settings.yaml", "redis_url: redis://:****@cache:6379/0\n", False),
    ("docker-compose.yml", "      - DATABASE_URL=mysql://root:root@db/app\n", False),
    ("application.properties", "spring.datasource.password=${DB_PASS}\n", False),
    ("config.ini", "[auth]\npassword = ${DB_PASSWORD}\n", False),
]


@pytest.mark.parametrize("fn,code,expect", SECRET_CASES, ids=[f"{i}-{c[0]}" for i, c in enumerate(SECRET_CASES)])
def test_config_and_connection_string_secrets(fn: str, code: str, expect: bool) -> None:
    hits = [f for f in scan_code(code, filename=fn).findings if f.category == "secret-scanning"]
    assert bool(hits) is expect, [(f.rule_id, f.location.line) for f in hits]


def test_spaced_equals_not_applied_to_code_files() -> None:
    # CONFIG-001 의 ⓔ(소문자 키 + 공백 `=`)는 config·data 언어에서만 — 코드의 대입문을 먹지 않는다.
    for fn, code in (("app.py", "password = get_password()\n"), ("app.py", "password = request.form\n"),
                     ("app.js", "password = form.value\n")):
        hits = [f for f in scan_code(code, filename=fn).findings if f.rule_id == "GOV-SECRET-CONFIG-001"]
        assert not hits, (fn, code)

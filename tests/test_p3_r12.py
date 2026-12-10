"""0.9 P3 — 보안성검토 결과 대비 보완 3단계: 라이브러리 지원 종료(endoflife.date) · 임시파일 룰 · 관리자 경로·AI 개발도구·암호 라이브러리 표.

지원 종료는 필수 위협정보가 아니다 — 캐시가 없으면 아무것도 붙이지 않고(모름), 서식 칸도 '판정하지 않았다'고 적는다. 대응표에 없는
패키지·모르는 주기도 침묵한다. 표 세 개는 새 탐지 없이 이미 있는 인벤토리를 결과표 절에 보이게 묶은 것이다.
"""
from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from gvskb.gate import attach_gate
from gvskb.intel.cache import IntelCache
from gvskb.scanner import scan_code
from gvskb.scanner import scan_path as _scan_path
from gvskb.tools.eol import attach_eol, eol_for

T = date(2026, 12, 10)
ITEMS = [
    {"product": "django", "cycle": "3.2", "eol": "2024-04-01", "latest": "3.2.25"},
    {"product": "django", "cycle": "4.2", "eol": "2026-04-01", "latest": "4.2.20"},
    {"product": "django", "cycle": "5.2", "eol": "2028-04-01", "latest": "5.2.3"},
    {"product": "react", "cycle": "16", "eol": True, "latest": "16.14.0"},
    {"product": "react", "cycle": "18", "eol": False, "latest": "18.3.1"},
    {"product": "angularjs", "cycle": "1.8", "eol": "2021-12-31", "latest": "1.8.3"},
]


@pytest.fixture
def eol_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> IntelCache:
    d = tmp_path / "intel"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(d))
    monkeypatch.setenv("GVSKB_MODE", "offline")
    cache = IntelCache(d)
    cache.save("endoflife", "https://endoflife.date/api/", ITEMS)
    return cache


@pytest.mark.parametrize("name,eco,ver,status", [
    ("Django", "pypi", "3.2.18", "ended"), ("django", "pypi", "4.2.7", "ended"), ("django", "pypi", "5.2.1", "supported"),
    ("django", "pypi", ">=5.2", "supported"), ("react", "npm", "^16.14.0", "ended"), ("react-dom", "npm", "18.2.0", "supported"),
    ("angular", "npm", "1.8.2", "ended"),
])
def test_eol_for_status(eol_cache: IntelCache, name: str, eco: str, ver: str, status: str) -> None:
    assert eol_for(name, eco, ver, eol_cache.load("endoflife"), today=T)["status"] == status


@pytest.mark.parametrize("name,eco,ver", [("flask", "pypi", "1.0"), ("django", "pypi", "9.9"), ("django", "pypi", None),
                                         ("react", "pypi", "16.0"), ("django", "pypi", "latest")])
def test_eol_for_silent_when_unknown(eol_cache: IntelCache, name: str, eco: str, ver) -> None:
    assert eol_for(name, eco, ver, eol_cache.load("endoflife"), today=T) is None


def test_eol_soon_window(eol_cache: IntelCache) -> None:
    assert eol_for("django", "pypi", "5.2", eol_cache.load("endoflife"), today=date(2027, 12, 1))["status"] == "soon"


def test_attach_eol_without_cache_is_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(tmp_path / "empty"))
    checks = [{"name": "django", "version": "3.2.18"}]
    assert attach_eol(checks, "pypi") == 0 and "eol" not in checks[0]


def _audited(tmp_path: Path, files: dict[str, str]):
    from gvskb.deps_check import run_dependency_audit

    d = tmp_path / "p"
    for rel, code in files.items():
        f = d / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(code, encoding="utf-8")
    rep = _scan_path(d)
    audit = run_dependency_audit(d, rep, mode="local", refresh=False)
    if audit:
        rep.dependency_audit = audit
    return attach_gate(rep)


def test_end_to_end_eol_component(eol_cache: IntelCache, tmp_path: Path) -> None:
    rep = _audited(tmp_path, {"requirements.txt": "django==3.2.18\nrequests==2.32.3\n", "app.py": "x = 1\n"})
    row = next(r for r in rep.form_v12["items"] if r["key"] == "eol")
    assert row["result"] == "부적합" and "django 3.2" in row["basis"]
    assert "eol_component" in rep.gate["conditional_criteria"]
    assert rep.gate["eol_components"][0]["name"] == "django"
    comp_row = next(r for r in rep.nis_items["items"] if r["key"] == "components")
    assert comp_row["result"] == "부적합"


def test_supported_framework_no_criterion(eol_cache: IntelCache, tmp_path: Path) -> None:
    rep = _audited(tmp_path, {"requirements.txt": "django==5.2.1\n", "app.py": "x = 1\n"})
    assert "eol_component" not in rep.gate["conditional_criteria"]


def test_dev_scope_eol_not_gated(eol_cache: IntelCache, tmp_path: Path) -> None:
    pkg = '{"name": "a", "version": "1.0.0", "devDependencies": {"react": "16.14.0"}}\n'
    rep = _audited(tmp_path, {"package.json": pkg, "index.js": "const x = 1;\n"})
    assert "eol_component" not in rep.gate["conditional_criteria"]


def test_contract_has_eol_component() -> None:
    from gvskb import contract

    assert "eol_component" in contract.CONDITIONAL_CRITERIA


# ---------------------------------------------------------------------------
# 임시파일 룰
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fn,code,expect", [
    ("a.py", "path = tempfile.mktemp(suffix='.xlsx')\n", True),
    ("a.py", "with open('/tmp/report.xlsx', 'wb') as f:\n    pass\n", True),
    ("a.js", "fs.writeFileSync('/tmp/out.csv', data)\n", True),
    ("a.py", "with tempfile.NamedTemporaryFile() as f:\n    pass\n", False),
    ("a.py", "with open(f'/tmp/{uuid.uuid4()}.xlsx', 'wb') as f:\n    pass\n", False),
    ("a.py", "with open('/tmp/report.xlsx', 'rb') as f:\n    pass\n", False),
    ("a.js", "fs.writeFileSync(`/tmp/${id}.csv`, data)\n", False),
    ("a.js", "fs.writeFileSync(path.join(os.tmpdir(), 'x'), d)\n", False),
])
def test_tempfile_rule(fn: str, code: str, expect: bool) -> None:
    rid = "GOV-TEMPFILE-INSECURE-001"
    hits = [f for f in scan_code(code, filename=fn).findings if rid in {f.rule_id, *(f.also_matched or [])}]
    assert bool(hits) is expect


# ---------------------------------------------------------------------------
# 관리자 경로 · AI 개발도구 · 암호 라이브러리 표
# ---------------------------------------------------------------------------

def test_inventories_in_table_and_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb.report import render_html, render_markdown

    monkeypatch.setenv("GVSKB_MODE", "offline")
    d = tmp_path / "p"
    (d / "app").mkdir(parents=True)
    (d / ".mcp.json").write_text('{"mcpServers": {"x": {"command": "npx", "args": ["-y", "some-mcp"]}}}\n', encoding="utf-8")
    (d / "app" / "admin.py").write_text('from flask import Flask\napp = Flask(__name__)\n@app.route("/admin/users/delete", methods=["POST"])\n'
                                         'def d():\n    return "ok"\n', encoding="utf-8")
    (d / "requirements.txt").write_text("cryptography==43.0.1\nbcrypt==4.2.0\n", encoding="utf-8")
    rep = attach_gate(_scan_path(d))
    t = rep.nis_items
    assert any(a["path"] == "app/admin.py" for a in t["admin_routes"])
    assert any(a["path"] == ".mcp.json" for a in t["ai_dev_tools"])
    assert {c["name"] for c in t["crypto_libraries"]} >= {"cryptography", "bcrypt"}
    md = render_markdown(rep)
    for h in ("### 관리자·민감 경로 인벤토리", "### AI 개발도구 설정", "검증필 암호모듈(KCMVP) 여부는 사람 확인"):
        assert h in md, h
    html = render_html(rep)
    assert "관리자·민감 경로 인벤토리" in html and "AI 개발도구 설정" in html


def test_kr_crypto_candidates_token_based() -> None:
    from gvskb.nis_items import _inventories
    from gvskb.schema import ScanReport

    names = ["seedrandom", "leaflet", "ariadne", "hightlight", "seed-crypto", "kisa-aria-cipher", "lea-enc", "magiccrypto-sdk", "crypto-js"]
    rep = ScanReport.model_validate({"target": ".", "scanned_files": [], "skipped_files": [], "findings": [],
                                     "summary": {"finding_count": 0, "blocked": False, "by_severity": {}, "by_decision": {}},
                                     "external_surface": [{"kind": "package", "target": n, "category": "library"} for n in names]})
    got = {c["name"] for c in _inventories(rep)["crypto_libraries"]}
    assert got == {"seed-crypto", "kisa-aria-cipher", "lea-enc", "magiccrypto-sdk", "crypto-js"}

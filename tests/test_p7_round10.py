"""10회차(P7) — 개발 전용 의존성 분리 · 예외 처리 룰 요약 표 · 현장 라벨 → 게이트 라벨 · openpyxl 싱크.

- devDependencies·dev:true·pyproject dev 그룹·requirements-dev.txt 의 KEV·CRITICAL 은 배포 차단이 아니라 조건부 `dev_dependency_risk`
  (빌드 PC 위험). 악성·레지스트리 거부·미존재는 scope 와 무관하게 차단(정탐 유지).
- KISA-*-ERR-* 는 3건부터 위치 카드 대신 요약 표. 발견 수·게이트는 그대로.
- `gvskb label --gate-labels <json>` 은 현장 판정을 정밀도 게이트 라벨 형식으로도 남긴다(저장소 밖).
- openpyxl `ws.append([...])`·`ws.cell(value=...)` 은 개인정보 저장 싱크. `rows.append` 누적은 아니다.
"""
from __future__ import annotations

import json
from pathlib import Path

from gvskb.field_labels import add_label
from gvskb.gate import attach_gate, gate_status
from gvskb.report import render_html, render_markdown
from gvskb.scanner import is_dev_requirements_file, parse_manifest_packages, scan_code
from gvskb.schema import ScanReport, ScanSummary
from gvskb.tools.lockfiles import parse_lockfile

PII_RULES = {"GOV-PII-STORE-001", "GOV-PII-LOG-001"}


# ── (a) 개발 전용 의존성 ──────────────────────────────────────────────────────

def test_manifest_parsers_record_dev_scope() -> None:
    pkg = json.dumps({"dependencies": {"express": "4.19.2", "both": "1.0.0"},
                      "devDependencies": {"jest": "29.7.0", "both": "1.0.0"}, "optionalDependencies": {"fsevents": "2.3.3"}})
    rows = {p["name"]: p.get("scope") for p in parse_manifest_packages(pkg, "npm")}
    assert rows == {"express": None, "both": "runtime", "jest": "dev", "fsevents": None} or rows["jest"] == "dev"
    assert rows["jest"] == "dev" and rows["express"] is None and rows["both"] != "dev"

    lock = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"express": "4.19.2"}},
        "node_modules/express": {"version": "4.19.2"},
        "node_modules/jest": {"version": "29.7.0", "dev": True},
    }})
    parsed = parse_lockfile(lock, "package-lock.json")
    scopes = {p["name"]: p.get("scope") for p in parsed["packages"]}
    assert scopes == {"express": None, "jest": "dev"}

    pyproject = (
        "[project]\nname = 'x'\nversion = '1'\ndependencies = ['requests>=2.31']\n"
        "[project.optional-dependencies]\ndev = ['pytest>=8', 'ruff']\ndocs = ['mkdocs']\nextra = ['pillow']\n"
    )
    scopes = {p["name"]: p.get("scope") for p in parse_manifest_packages(pyproject, "pypi")}
    assert scopes == {"requests": None, "pytest": "dev", "ruff": "dev", "mkdocs": "dev", "pillow": None}

    assert is_dev_requirements_file("requirements-dev.txt") and is_dev_requirements_file("app/requirements/test.txt")
    assert is_dev_requirements_file("dev-requirements.txt") and not is_dev_requirements_file("requirements.txt")
    assert not is_dev_requirements_file("requirements-prod.txt")


def _report_with_check(check: dict) -> ScanReport:
    base = {"name": "pkg", "version": "1.0.0", "checked": True, "is_malicious_package": False,
            "vulnerability_count": 0, "verdict": "checked_clean"}
    base.update(check)
    rep = ScanReport(target="fixture", summary=ScanSummary(finding_count=0, by_severity={}, by_decision={}),
                     findings=[], scanned_files=["a.py"])
    rep.dependency_audit = {"audits": [{
        "ecosystem": "npm", "manifest": "package.json", "parsed_count": 1, "checked_count": 1, "unchecked_count": 0,
        "blocked": True, "verdict": "blocked", "checks": [base],
    }]}
    attach_gate(rep)
    return rep


def test_dev_dependency_kev_is_conditional_not_blocked() -> None:
    dev = _report_with_check({"name": "jest-helper", "scope": "dev", "in_kev": True, "vulnerability_count": 1,
                              "verdict": "blocked", "max_cve": "CRITICAL"})
    g = gate_status(dev)
    assert g["verdict"] == "conditional", g["reason"]
    assert "dev_dependency_risk" in g["conditional_criteria"] and not g["block_reasons"]
    assert g["dev_dependency_risks"][0]["name"] == "jest-helper"
    assert "빌드 PC 위험" in g["reason"] and "개발 전용 의존성" in g["reason"]
    md = render_markdown(dev)
    assert "검토 필요 (보안담당자 확인)" in md and "개발 전용 의존성 빌드 PC 위험" in md and "jest-helper" in md
    assert "차단 (반입 불가)" not in md


def test_runtime_dependency_kev_still_blocks_and_dev_malicious_still_blocks() -> None:
    runtime = _report_with_check({"name": "express-x", "in_kev": True, "vulnerability_count": 1, "verdict": "blocked"})
    assert gate_status(runtime)["verdict"] == "blocked"
    dev_mal = _report_with_check({"name": "evil-dev", "scope": "dev", "is_malicious_package": True, "verdict": "blocked",
                                  "advisories": [{"id": "MAL-1"}]})
    g = gate_status(dev_mal)
    assert g["verdict"] == "blocked" and not g["dev_dependency_risks"], "악성은 scope 와 무관하게 차단"
    dev_clean = _report_with_check({"name": "jest", "scope": "dev"})
    assert gate_status(dev_clean)["verdict"] == "approved"


# ── (b) 예외 처리 룰 요약 표 ───────────────────────────────────────────────────

def test_error_handling_rules_become_a_summary_table_from_three_findings() -> None:
    many = "\n".join(f"async function f{i}(){{ await saveUser{i}(u).catch(() => {{}}); }}" for i in range(4)) + "\n"
    report = scan_code(many, filename="server/jobs.js")
    err = [f for f in report.findings if f.rule_id.startswith("KISA-JS-ERR-0")]
    assert len(err) == 4
    md = render_markdown(report)
    html = render_html(report)
    assert "| 예외 처리 룰 | 건수 |" in md and "`KISA-JS-ERR-" in md and "요약 표로 적습니다" in md
    assert "#### " not in md.split("### 코드 안정성·오류처리")[1].split("## ")[0], "요약 표가 있으면 위치 카드는 없다"
    assert "<th>예외 처리 룰</th>" in html
    assert f"{len(err)}건" in md                       # 건수는 그대로 적힌다

    few = "async function f(){ await saveUser(u).catch(() => {}); }\nasync function g(){ await loadKeys().catch(() => {}); }\n"
    md_few = render_markdown(scan_code(few, filename="server/jobs.js"))
    assert "| 예외 처리 룰 | 건수 |" not in md_few and "#### " in md_few


# ── (d) 현장 라벨 → 게이트 라벨 ──────────────────────────────────────────────

def test_label_also_writes_precision_gate_label(tmp_path: Path) -> None:
    report = scan_code("async function f(){ await saveUser(u).catch(() => {}); }\n", filename="src/jobs.js")
    report.target = "C:/점검/sample-tree_점검_20261205"
    report_json = tmp_path / "report.json"
    report_json.write_text(report.model_dump_json(), encoding="utf-8")
    labels = tmp_path / "field.jsonl"
    gate = tmp_path / "gate_labels.json"
    rec = add_label(report_json, "1", "fp", "정리 호출", path=labels, gate_labels=gate)
    rows = json.loads(gate.read_text(encoding="utf-8"))
    assert rec["gate_label"] == rows[0]
    assert rows[0] == {"tree": "sample-tree_점검_20261205", "file": "src/jobs.js", "line": 1,
                       "rule": report.findings[0].rule_id, "verdict": "fp", "note": "정리 호출",
                       # 0.10 — 지문도 함께 실어 게이트가 줄 번호 없이 대조할 수 있게
                       "fingerprint": report.findings[0].match_fingerprint}
    # 같은 위치를 다시 판정하면 바꿔 넣는다 · 미탐은 tp 로(있어야 하는 발견)
    add_label(report_json, "1", "tp", "진짜 삼킴", path=labels, gate_labels=gate)
    add_label(report_json, "GOV-PII-RRN-001@src/data.csv:9", "fn", "명단", path=labels, gate_labels=gate)
    rows = json.loads(gate.read_text(encoding="utf-8"))
    assert [r["verdict"] for r in rows] == ["tp", "tp"] and rows[1]["note"].startswith("[미탐] ")
    assert rows[1]["file"] == "src/data.csv" and rows[1]["line"] == 9
    # 게이트 비교기가 그대로 읽는 형식인지 — 필수 키
    assert all(set(r) >= {"tree", "file", "line", "rule", "verdict"} for r in rows)


def test_cli_label_has_gate_labels_flag() -> None:
    from gvskb.cli import build_parser

    ns = build_parser().parse_args(["label", "r.json", "1", "--verdict", "fp", "--gate-labels", "g.json"])
    assert ns.gate_labels == "g.json"


# ── (e) openpyxl 싱크 ────────────────────────────────────────────────────────

def _pii(code: str, filename: str = "export.py"):
    return sorted((f.rule_id, f.location.line) for f in scan_code(code, filename=filename).findings if f.rule_id in PII_RULES)


def test_openpyxl_worksheet_append_and_cell_are_store_sinks() -> None:
    code = (
        "from openpyxl import Workbook\n"
        "def export(rows, wb):\n"
        "    ws = wb.active\n"
        "    for rrn, phone in rows:\n"
        "        ws.append([rrn, phone])\n"                        # 5 — 평문 주민번호
        "    sheet = wb.create_sheet('연락처')\n"
        "    sheet.cell(row=1, column=1, value=phone)\n"           # 7 — 2급
        "    masked = wb['마스킹']\n"
        "    masked.append([rrn[:6] + '-*******'])\n"              # 9 — 자르기 → 침묵
        "    rows2 = []\n"
        "    rows2.append([rrn, phone])\n"                        # 11 — 리스트 누적은 싱크가 아니다
        "    wb.save('out.xlsx')\n"
    )
    assert _pii(code) == [("GOV-PII-STORE-001", 5), ("GOV-PII-STORE-001", 7)]


def test_non_worksheet_append_stays_silent() -> None:
    code = (
        "def collect(members):\n"
        "    out = []\n"
        "    for m in members:\n"
        "        out.append([m.rrn, m.phone])\n"
        "    return out\n"
    )
    assert _pii(code) == []

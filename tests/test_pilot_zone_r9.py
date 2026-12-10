"""9회차 P4 — 실증 진입 프로파일(`pilot-zone`): 실행 중 외부 통신 목적지가 1개라도 있으면 차단(실증 진입 불가).

`policies/pilot_zone.yaml` 의 `network_policy.external_destinations: deny` 가 켜진 프로파일에서만 동작한다.
기본 프로파일(public-default-strict)은 외부 연결을 **인벤토리**로만 적는다(판정 무관) — 그 동작은 그대로다.
사설 대역·localhost·점 없는 사내 이름·allowed_hosts 는 외부가 아니다. 설치 안내의 다운로드 주소(doc-or-installer)는 조건부.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb.gate import gate_status, is_internal_destination
from gvskb.profiles import list_profiles, load_profile
from gvskb.report import render_html, render_markdown
from gvskb.scanner import scan_path

EXTERNAL_APP = (
    "const KEY = process.env.OPENAI_KEY;\n"
    "async function ask(q) {\n"
    "  const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', body: q });\n"
    "  return r.json();\n"
    "}\n"
    "async function track(ev) { await fetch('https://api.mixpanel.com/track', { method: 'POST', body: ev }); }\n"
)
INTERNAL_APP = (
    "async function ask(q) {\n"
    "  const r = await fetch('http://10.20.30.40:8080/api/ask', { method: 'POST', body: q });\n"
    "  const s = await fetch('http://ai-gateway.intra/v1/ask');\n"
    "  const t = await fetch('http://localhost:9000/health');\n"
    "  return r.json();\n"
    "}\n"
)
README_WITH_DOWNLOAD = (
    "# 설치\n\n1. https://nginx.org/download/nginx-1.26.0.zip 을 받아 풉니다.\n2. `npm install`\n"
)


def _project(tmp_path: Path, app: str, readme: str | None = None) -> Path:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.js").write_text(app, encoding="utf-8")
    if readme:
        (src / "README.md").write_text(readme, encoding="utf-8")
    return src


def test_profile_file_is_registered_and_denies_external() -> None:
    assert "pilot-zone" in list_profiles()
    spec = load_profile("pilot-zone")
    assert spec.resolved and spec.network_policy.get("external_destinations") == "deny"
    assert load_profile("public-default-strict").network_policy.get("external_destinations") is None


@pytest.mark.parametrize("host,internal", [
    ("localhost", True), ("127.0.0.1", True), ("10.1.2.3", True), ("172.16.0.9:8443", True), ("192.168.0.10", True),
    ("ai-gateway", True), ("ai-gateway.intra", True), ("files.corp", True), ("printer.local", True),
    ("api.openai.com", False), ("8.8.8.8", False), ("172.32.0.1", False), ("gov.example.go.kr", False),
])
def test_internal_destination_rules(host: str, internal: bool) -> None:
    assert is_internal_destination(host) is internal
    assert is_internal_destination("api.partner.go.kr", {"api.partner.go.kr"}) is True


def test_pilot_zone_blocks_runtime_external_destinations_with_table(tmp_path: Path) -> None:
    src = _project(tmp_path, EXTERNAL_APP)
    report = scan_path(src, profile="pilot-zone")
    g = gate_status(report)
    assert g["verdict"] == "blocked", g["reason"]
    rows = [r for r in g["block_reasons"] if "external_egress" in r["criteria"]]
    assert len(rows) == 1
    row = rows[0]
    assert row["labels"] == ["실증 진입 불가 — 외부 통신 목적지 2개(국외 2)"]
    assert sorted(d["target"] for d in row["destinations"]) == ["api.mixpanel.com", "api.openai.com"]
    assert "실증 진입 불가" in g["reason"] and "api.openai.com" in g["reason"] and "allowed_hosts" in g["reason"]
    assert g["external_egress"]["policy"] == "deny" and len(g["external_egress"]["runtime"]) == 2
    md = render_markdown(report)
    html = render_html(report)
    for out in (md, html):
        assert "차단 (반입 불가)" in out and "외부 통신 목적지(실증·행정망 프로파일)" in out
        assert "api.openai.com" in out and "OpenAI(미국)" in out and "실행 중" in out
    # JSON 계약 — 소비자(포털)는 criteria 키로 읽는다.
    data = json.loads(report.model_dump_json())
    assert data["profile"] == "pilot-zone"


def test_same_code_is_not_blocked_under_default_profile(tmp_path: Path) -> None:
    """정탐만 늘어야 한다 — 기본 프로파일의 판정은 바뀌지 않는다(외부 연결은 인벤토리)."""
    src = _project(tmp_path, EXTERNAL_APP)
    report = scan_path(src, profile="public-default-strict")
    g = gate_status(report)
    assert g["verdict"] != "blocked" and g["external_egress"] is None
    assert not any("external_egress" in r["criteria"] for r in g["block_reasons"])
    assert "external_egress_build" not in g["conditional_criteria"]
    assert len(report.external_surface) >= 2       # 인벤토리는 그대로 적힌다


def test_internal_destinations_are_not_egress(tmp_path: Path) -> None:
    src = _project(tmp_path, INTERNAL_APP)
    report = scan_path(src, profile="pilot-zone")
    g = gate_status(report)
    assert not any("external_egress" in r["criteria"] for r in g["block_reasons"]), g["reason"]
    assert g["external_egress"] == {"policy": "deny", "runtime": [], "build": []}


def test_allowed_hosts_exempt_a_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """기관이 허용한 사내 호스트는 프로파일의 allowed_hosts 로 뺀다 — 정책 파일만 바꾼다."""
    policies = tmp_path / "policies"
    policies.mkdir()
    src_policy = Path(__file__).resolve().parents[1] / "policies" / "pilot_zone.yaml"
    text = src_policy.read_text(encoding="utf-8").replace("allowed_hosts: []", "allowed_hosts: [api.mixpanel.com]")
    (policies / "pilot_zone.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setenv("GVSKB_POLICIES_DIR", str(policies))
    src = _project(tmp_path, EXTERNAL_APP)
    g = gate_status(scan_path(src, profile="pilot-zone"))
    rows = [r for r in g["block_reasons"] if "external_egress" in r["criteria"]]
    assert len(rows) == 1 and [d["target"] for d in rows[0]["destinations"]] == ["api.openai.com"]
    assert rows[0]["labels"] == ["실증 진입 불가 — 외부 통신 목적지 1개(국외 1)"]


def test_installer_download_url_is_conditional_not_blocked(tmp_path: Path) -> None:
    src = _project(tmp_path, INTERNAL_APP, README_WITH_DOWNLOAD)
    report = scan_path(src, profile="pilot-zone")
    g = gate_status(report)
    assert g["verdict"] != "blocked", g["reason"]
    assert "external_egress_build" in g["conditional_criteria"]
    assert [d["target"] for d in g["external_egress"]["build"]] == ["nginx.org"]
    assert "빌드·설치 시점 외부 목적지 1개" in g["reason"]
    md = render_markdown(report)
    assert "nginx.org" in md and "빌드·설치" in md and "검토 필요 (보안담당자 확인)" in md


def test_unknown_profile_never_applies_deny(tmp_path: Path) -> None:
    """프로파일을 못 찾았으면 요청한 이름만 보고 차단하지 않는다 — 판정 근거를 틀리게 말하지 않는다."""
    src = _project(tmp_path, EXTERNAL_APP)
    report = scan_path(src, profile="pilot-zone-typo")
    g = gate_status(report)
    assert g["external_egress"] is None and not any("external_egress" in r["criteria"] for r in g["block_reasons"])

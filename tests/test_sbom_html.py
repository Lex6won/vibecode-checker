"""SBOM HTML 열람 보고서(설계 A3, 붙임 3) — 원본 값만 옮기고, 한 파일로 열리며, 스크립트 없이 모든 구역이 보인다."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from gvskb.sbom_html import MISSING, render_sbom_html, render_sbom_html_file, sbom_view

REPO = Path(__file__).resolve().parent.parent


def _doc() -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "metadata": {"timestamp": "2026-11-04T00:00:00Z", "tools": {"components": [{"name": "gvskb", "version": "0.6.1"}]},
                     "component": {"bom-ref": "root:demo", "name": "demo-app"}},
        "components": [
            {"bom-ref": "pkg:pypi/flask@3.1.0", "name": "flask", "version": "3.1.0", "type": "library", "purl": "pkg:pypi/flask@3.1.0",
             "licenses": [{"license": {"id": "BSD-3-Clause"}}],
             "properties": [{"name": "gvskb:verdict", "value": "vulnerable"}, {"name": "gvskb:checked", "value": "true"}]},
            {"bom-ref": "pkg:npm/<script>alert(1)</script>@1.0.0", "name": "<script>alert(1)</script>", "version": "1.0.0",
             "type": "library", "purl": "pkg:npm/%3Cscript%3E@1.0.0"},
            {"bom-ref": "pkg:maven/org.example/lib@2.0", "name": "lib", "version": "2.0", "purl": "pkg:maven/org.example/lib@2.0"},
        ],
        "dependencies": [{"ref": "root:demo", "dependsOn": ["pkg:pypi/flask@3.1.0", "pkg:npm/<script>alert(1)</script>@1.0.0"]}],
        "vulnerabilities": [{"id": "GHSA-xxxx-yyyy-zzzz", "description": "test advisory", "ratings": [{"severity": "high"}],
                             "affects": [{"ref": "pkg:pypi/flask@3.1.0"}], "source": {"name": "OSV", "url": "https://osv.dev/x"}}],
    }


def test_values_are_escaped_and_no_script_is_embedded() -> None:
    # 예전 판은 데이터 JSON 을 <script> 블록에 실었다. 스크립트를 뺐으므로(2026-11-29 결정 9) 값은 화면 글자로만 있다.
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script" not in page.lower()
    assert "demo-app" in page


def test_single_file_without_external_resources() -> None:
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    assert "<link" not in page and "sbom-viewer.js" not in page and "woff" not in page
    assert not re.search(r'<script[^>]+src=', page)
    assert not re.search(r'url\(\s*["\']?https?:', page)
    # 원본 JSON 은 같은 폴더의 파일로만 가리킨다.
    assert 'href="demo.sbom.cdx.json" download' in page


def test_all_sections_are_visible_without_script() -> None:
    # 포털은 sandbox CSP 로 보여 준다 — 탭·검색·정렬·CSV·상세 창(스크립트)은 동작하지 않아 뺐다.
    # 모든 구역이 숨김 없이 차례로 있고, 움직이지 않는 단추·입력칸이 남아 있지 않아야 한다.
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    for sid in ("summary", "s1", "s2", "s3", "s4", "s5"):
        tag = re.search(rf'<section class="sec[^"]*" id="{sid}"[^>]*>', page).group(0)
        assert "hidden" not in tag, sid
    for dead in ("<script", "<button", "<input", "<select", "<dialog", "html:not(.js)", "data-sort"):
        assert dead not in page.lower(), dead


def test_detail_sections_are_folded_but_risk_stays_on_the_title_line() -> None:
    # 세부(1~5)는 닫혀 있고 요약은 보인다. 접혀 있어도 위험 수는 제목 줄에 남아야 한다.
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    assert "<details open" not in page and not re.search(r"<details[^>]*\sopen", page)
    assert re.search(r'id="summary"><h2>', page), "명세검증 요약은 접지 않는다"
    title = {}
    for sid in ("s1", "s2", "s3", "s4", "s5"):
        m = re.search(rf'id="{sid}"><details class="fold"><summary>(.*?)</summary><div class="fold-body"><div class="sec-body" id="{sid}-body">', page)
        assert m, sid
        title[sid] = m.group(1)
        # 바로가기가 접기 안쪽을 가리켜야 브라우저가 스크립트 없이 펼친다.
        assert f'href="#{sid}-body"' in page
    assert '<span class="badge badge--danger">취약점 기록 있음 1개</span>' in title["s2"]
    assert "높음 1건" in title["s4"]


def test_missing_values_are_not_invented() -> None:
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    by_name = {c["name"]: c for c in sbom_view(_doc())["rows"]}
    assert by_name["flask"]["licenses"] == "BSD-3-Clause"
    assert by_name["lib"]["licenses"] == MISSING and by_name["lib"]["supplier"] == MISSING
    assert by_name["lib"]["kind"] == "unknown", "a component with no recorded relation is not called direct"
    assert by_name["flask"]["vulnerability_count"] == 1
    assert "취약점 미기록 ≠ 안전 보증" in page


def test_ecosystems_come_from_the_data() -> None:
    # 예전 판의 생태계 필터(스크립트)는 없어졌다. 생태계는 PURL 에서 읽어 수치 줄과 「출처(생태계)」 열에 그대로 적는다.
    page = render_sbom_html(_doc(), source_name="demo.sbom.cdx.json", source_sha256="ab" * 32)
    assert {r["ecosystem"] for r in sbom_view(_doc())["rows"]} == {"PyPI", "npm", "Maven"}
    assert "Maven 1 · PyPI 1 · npm 1" in page
    for eco in ("PyPI", "npm", "Maven"):
        assert f"<td>{eco}</td>" in page


def test_rejects_non_cyclonedx() -> None:
    with pytest.raises(ValueError):
        render_sbom_html({"spdxVersion": "SPDX-2.3"}, source_name="x.json", source_sha256="0" * 64)


def test_file_helper_and_cli_write_stem_sbom_html(tmp_path: Path) -> None:
    src = tmp_path / "proj_2026.sbom.cdx.json"
    src.write_text(json.dumps(_doc()), encoding="utf-8")
    out = render_sbom_html_file(src)
    assert out.endswith("proj_2026.sbom.html") and Path(out).exists()
    target = tmp_path / "custom.html"
    proc = subprocess.run([sys.executable, "-m", "gvskb.cli", "sbom-report", str(src), "-o", str(target)],
                          capture_output=True, text=True, encoding="utf-8", cwd=str(REPO),
                          env={**__import__("os").environ, "PYTHONPATH": str(REPO / "src"), "PYTHONUTF8": "1"})
    assert proc.returncode == 0, proc.stderr[-400:]
    assert target.exists() and "SBOM 구성요소·의존관계 보고서" in target.read_text(encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "gvskb.cli", "sbom-report", str(bad)], capture_output=True, text=True,
                          encoding="utf-8", cwd=str(REPO),
                          env={**__import__("os").environ, "PYTHONPATH": str(REPO / "src"), "PYTHONUTF8": "1"})
    assert proc.returncode == 2

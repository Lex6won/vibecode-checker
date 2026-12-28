"""Defensive coverage contract. Fixtures are inert and never executed."""
import asyncio

import pytest

from gvskb.scanner import scan_path, scan_code
from gvskb.gate import gate_status
from gvskb.sbom import to_cyclonedx
from gvskb.deps_check import run_dependency_audit_async
from gvskb.scanners.html_sink_context import _body_escapes
from gvskb.scanners.asset_review import external_scripts


@pytest.mark.parametrize("ext", ["jsp","jspx","phtml","cshtml","php","php5","java","aspx"])
def test_limits_on_unsupported_web_source(tmp_path, ext):
    (tmp_path / "app.js").write_text("const title = 'sample';")
    (tmp_path / ("view."+ext)).write_text("/* sample */")
    report = scan_path(tmp_path)
    assert not report.coverage.complete
    assert gate_status(report)["verdict"] == "conditional"
    assert gate_status(report)["deployment_hold"]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8"])
def test_title_in_markup_does_not_remove_source(tmp_path, encoding):
    (tmp_path / "index.html").write_text("<!-- 코드 보안 검사 결과 -->\n<p>시험</p>",encoding=encoding)
    result = scan_path(tmp_path)
    assert result.scanned_files == ["index.html"]
    assert result.coverage.asset_inventory_version == 2
    assert gate_status(result)["verdict"] == "approved"


def test_undecodable_source_cannot_pass(tmp_path):
    (tmp_path/"app.js").write_text("let x = 1;")
    (tmp_path/"view.html").write_bytes(b"\xff\xfe\x01")
    assert not gate_status(scan_path(tmp_path))["complete"]


def test_omitted_root_detected(tmp_path):
    (tmp_path/"app.js").write_text("let x = 1;")
    (tmp_path/"node_modules").mkdir()
    (tmp_path/"node_modules"/"misc.js").write_text("const title = 'sample';")
    assert "node_modules/" in scan_path(tmp_path).coverage.missing_sources


def test_preserve_unknown_script_without_url_data(tmp_path):
    (tmp_path / "index.html").write_text('<script src="https://example.invalid/ui.js?value=private"></script>')
    result = scan_path(tmp_path)
    assert not gate_status(result)["complete"]
    assert "private" not in str(result.vendor_bundles)
    assert result.vendor_bundles[0]["version"] is None


def test_script_hint_requires_exact_matching_component(tmp_path):
    (tmp_path / "index.html").write_text('<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>')
    report = scan_path(tmp_path)
    assert not gate_status(report)["complete"]
    audit = asyncio.run(run_dependency_audit_async(tmp_path, report, mode="local",refresh=False))
    assert audit
    components = to_cyclonedx(audit)["components"]
    assert any(c["name"]=="jquery" and c["version"]=="3.7.1" for c in components)
    report.dependency_audit = audit
    entry = audit["audits"][0]["checks"][0]
    assert gate_status(report)["complete"] == bool(entry.get("checked"))
    entry["version"]="0.0.0"
    assert not gate_status(report)["complete"]


def test_ambiguous_name_does_not_become_trusted():
    assert not _body_escapes("return x.replaceAll('&', '&amp;')")
    assert not _body_escapes("return x.replaceAll('&lt;', '<')")
    assert _body_escapes("return x.replaceAll('&', '&amp;').replaceAll('<','&lt;')")
    assert not external_scripts('<script src="/local/app.js"></script>',"index.html")
    assert external_scripts('<script src="https://unpkg.com/example@1.2.3/ui.js"></script>',"index.html")[0]["name"]=="example"


def test_review_needed_for_in_memory_exception():
    report = scan_code("# gvskb: ignore\nx = 2\n",filename="sample.py")
    assert "exceptions_review" in gate_status(report)["conditional_criteria"]


def test_distinct_versions_stay_in_sbom(tmp_path):
    (tmp_path/"view.html").write_text("".join(
        f'<script src="https://code.jquery.com/jquery-{v}.min.js"></script>'
        for v in ("3.7.0", "3.7.1")))
    result = scan_path(tmp_path)
    audit = asyncio.run(run_dependency_audit_async(tmp_path,result,mode="local",refresh=False))
    bom = to_cyclonedx(audit)
    assert {c["version"] for c in bom["components"] if c["name"]=="jquery"} == {"3.7.0","3.7.1"}


def test_unverified_application_boundary(tmp_path):
    (tmp_path/"view.py").write_text("def label(value): return unknown_transform(value)\n")
    (tmp_path/"app.py").write_text("from flask import request\nfrom view import label\n"
                                    "def display():\n    value = request.args.get('label')\n    return label(value)\n")
    report = scan_path(tmp_path)
    assert any(s.engine=="python-module-boundary" for s in report.engines.analysis_skips)
    assert gate_status(report)["verdict"] != "approved"


def test_field_label_alone_is_not_proof():
    result = scan_code("el.innerHTML = row.reg_date;\n",filename="app.js")
    assert gate_status(result)["verdict"] == "conditional"


def test_distinguish_url_context_from_body():
    result = scan_code("el.innerHTML = `<a href=\"${escapeHtml(info)}\">sample</a>`;\n",filename="app.js")
    assert gate_status(result)["verdict"] != "approved"

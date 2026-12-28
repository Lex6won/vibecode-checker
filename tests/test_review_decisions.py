"""Regression cases with synthetic data only. No user project or external calls."""
import hashlib
import json

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_path
from gvskb.tools.range_order import affected


@pytest.mark.parametrize("directory", ["vendor", "third_party", "public/assets", "dist/assets"])
def test_distribution_inventory(tmp_path, directory, monkeypatch):
    monkeypatch.delenv("GVSKB_VENDOR_MANIFEST", raising=False)
    root = tmp_path / "sample"
    folder = root / directory
    folder.mkdir(parents=True)
    (root / "app.js").write_text("let label = 1;\n")
    asset = folder / "quill.min.js"
    asset.write_text("/*! Quill Editor v1.3.7 */\nvar Quill = {};\n")
    report = scan_path(root)
    assert not report.coverage.complete
    assert report.vendor_bundles[0]["name"] == "quill"
    assert gate_status(report)["verdict"] != "approved"
    manifest = tmp_path / "trusted.json"
    manifest.write_text(json.dumps({hashlib.sha256(asset.read_bytes()).hexdigest(): ["quill", "1.3.7"]}))
    monkeypatch.setenv("GVSKB_VENDOR_MANIFEST", str(manifest))
    from gvskb.verify_tree import verify_tree
    verified = scan_path(root)
    assert verified.vendor_bundles[0]["verified"]
    assert verify_tree(root, verified.model_dump(mode="json"))["state"] == "same"
    asset.write_text(asset.read_text() + "/* changed */\n")
    assert not scan_path(root).coverage.complete
    assert verify_tree(root, verified.model_dump(mode="json"))["state"] == "changed"


def test_imported_response_with_long_label(tmp_path):
    (tmp_path / "api.js").write_text(
        "export async function api(){return fetch('/demo').then(value => value.json());}\n")
    (tmp_path / "app.js").write_text(
        "import {api} from './api.js';\nconst label='" + "a"*2500 +
        "';\nconst data = await api();\nel.innerHTML = data.note;\n")
    result = scan_path(tmp_path)
    assert any(f.confidence == "confirmed" and f.rule_id == "KISA-JS-INPUT-04" for f in result.findings)
    assert gate_status(result)["verdict"] == "conditional"


def test_imported_argument_forwarding(tmp_path):
    (tmp_path / "view.js").write_text("export function select(data){return data.note;}\n")
    (tmp_path / "app.js").write_text(
        "import {select} from './view.js';\nconst data = await fetch('/demo').then(r => r.json());\n"
        "el.innerHTML = select(data);\n")
    assert any(f.confidence == "confirmed" and f.rule_id == "KISA-JS-INPUT-04"
               for f in scan_path(tmp_path).findings)


def test_message_and_catch(tmp_path):
    (tmp_path / "app.js").write_text(
        "window.addEventListener('message', e => { document.title = String(e.data); });\n"
        "try {show()} catch {}\n")
    rules = {f.rule_id for f in scan_path(tmp_path).findings}
    assert {"GOV-JS-MESSAGE-ORIGIN", "KISA-JS-ERR-03"} <= rules


def test_bounded_server_analysis(tmp_path):
    path = tmp_path / "server.js"
    path.write_text("const http=require('http');\nhttp.createServer((req,res)=>res.end('ok'));\n")
    assert scan_path(tmp_path).coverage.complete
    path.write_text("const express = require('express');\nconst app=express();\n" + ("// " + "a"*95 + "\n")*5400)
    result = scan_path(tmp_path)
    assert not result.coverage.complete and result.engines.analysis_skips
    assert not gate_status(result)["complete"]


def test_field_review_gate():
    from scripts.field_review import measure, release_ok

    row = dict(snapshot="a"*64, scope="app", app="alpha", split="eval", id="one",
               detected=True, complete=True, approved=False, confidence="confirmed", votes=[])
    row["votes"] = [dict(snapshot=row["snapshot"], scope="app", label=label, reviewer=name, ref=name)
                    for name, label in (("A", "defect"), ("B", "safe"))]
    assert measure([row])["counts"]["disputed"] == 1
    row["votes"].append(dict(row["votes"][0], role="arbiter", reviewer="C"))
    baseline = measure([row])
    assert not release_ok(baseline, baseline)  # no independent negative control
    normal = dict(row, id="two", detected=False, approved=True,
                  votes=[dict(v, label="safe") for v in row["votes"][:2]])
    assert release_ok(measure([row,normal]), measure([row,normal]))
    assert not release_ok(measure([{**row, "approved":True}]), baseline)
    assert not release_ok(measure([{**row, "detected":False}]), baseline)
    with pytest.raises(ValueError):
        measure([row, {**row,"split":"dev"}])


def test_version_boundaries():
    row = {"package":{"ecosystem":"npm"}, "ranges":[{"type":"SEMVER","events":[
        {"fixed":"1.0.0"}, {"introduced":"0"}, {"introduced":"2.0.0"}, {"last_affected":"2.0.1"}]}]}
    assert [affected(row, v) for v in ("1.0.0-rc.2","1.0.0+build","2.0.1","2.0.2")] == [True,False,True,False]
    row["ranges"][0]["events"].append({"fixed":"unknown"})
    assert affected(row,"2.0.2") is None
    assert affected({"package":"legacy", "ecosystem":"PyPI","versions":["1.0"]}, "1.0.0")

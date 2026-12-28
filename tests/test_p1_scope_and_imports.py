"""Offline controls for import resolution, asset attribution and review coverage."""
import asyncio
import base64
import hashlib
import json
from pathlib import Path

import pytest

from gvskb.deps_check import run_dependency_audit_async
from gvskb.gate import gate_status
from gvskb.sbom import to_cyclonedx
from gvskb.scanner import scan_path
from gvskb.scanners._ts_parse import load_languages

DIGEST = hashlib.sha256(b"/* inert sample */").digest()
SRI = "sha256-" + base64.b64encode(DIGEST).decode()
TAG = '<script src="https://static.invalid/ui.js?token=private" crossorigin="anonymous" integrity="' + SRI + '"></script>'


def assets(tmp_path, monkeypatch, tag, *, internal=False):
    root = tmp_path / "app"
    root.mkdir()
    manifest = (root if internal else tmp_path) / "trusted.json"
    manifest.write_text(json.dumps({DIGEST.hex(): ["jquery", "3.7.1"]}))
    monkeypatch.setenv("GVSKB_VENDOR_MANIFEST", str(manifest))
    (root / "index.html").write_text("\n" + tag)
    return root, scan_path(root)


def test_integrity_joins_trusted_inventory_but_does_not_skip_audit(tmp_path, monkeypatch):
    root, report = assets(tmp_path, monkeypatch, TAG)
    row, = report.vendor_bundles
    assert (row["detected_by"], row["version"], row["line"]) == ("sri", "3.7.1", 2)
    assert "private" not in str(row) and not row.get("verified")
    assert not gate_status(report)["complete"]
    audit = asyncio.run(run_dependency_audit_async(root, report, mode="local", refresh=False))
    components = to_cyclonedx(audit)["components"]
    assert any(c["name"] == "jquery" and c["version"] == "3.7.1" for c in components)
    report.dependency_audit = audit
    check = audit["audits"][0]["checks"][0]
    assert gate_status(report)["complete"] == bool(check.get("checked"))
    check["version"] = "1.0.0"
    assert not gate_status(report)["complete"]


@pytest.mark.parametrize("tag,internal", [
    (TAG, True),
    (TAG.replace("https:", "http:"), False),
    (TAG.replace(SRI, SRI + " " + SRI), False),
    (TAG.replace(SRI, "sha256-" + "A" * 43 + "="), False),
    (TAG.replace("anonymous", "other"), False),
    (TAG.replace("integrity=", 'integrity="" integrity='), False),
    (TAG.replace("static.invalid/ui.js", "code.jquery.com/jquery-3.0.0.min.js"), False),
])
def test_unknown_or_conflicting_assets_remain_incomplete(tmp_path, monkeypatch, tag, internal):
    _, report = assets(tmp_path, monkeypatch, tag, internal=internal)
    row, = report.vendor_bundles
    assert row["version"] is None
    assert any(s.engine == "external-script" for s in report.engines.analysis_skips)
    gate = gate_status(report)
    assert not gate["complete"] and "index.html#script-1" in str(gate)
    assert "private" not in str(row) + str(gate)


@pytest.mark.parametrize("statement,local", [
    ("from werkzeug.utils import secure_filename as clean", False),
    ("from pkg.utils import clean", True),
    ("from pkg.utils import normalize as clean", True),
    ("from pkg import utils as clean", True),
    ("from . import clean", True),
])
def test_qualified_python_boundary(tmp_path, statement, local):
    folder = tmp_path / "src" / "pkg"
    folder.mkdir(parents=True)
    (folder / "utils.py").write_text("def clean(value): return unknown_transform(value)\n")
    (folder / "api.py").write_text("from flask import request as incoming\n" + statement +
                                    "\ndef view():\n    return clean(incoming.args.get('name'))\n")
    report = scan_path(tmp_path)
    assert any(s.engine == "python-module-boundary" for s in report.engines.analysis_skips) == local


@pytest.mark.skipif(not load_languages(), reason="optional JavaScript parser")
@pytest.mark.parametrize("value,expected", [
    ("String(req.body.cmd)", True),
    ("req.query.label", True),
    ("'fixed'", False),
    ("String('req.body.cmd')", False),
    ("req.user.display", False),
    ("normalize(req.body.cmd)", False),
])
def test_imported_read_uses_actual_export_and_argument(tmp_path, value, expected):
    source = Path(__file__).parents[1] / "eval_corpus/projects/k_ts_2026/t06_cross_file/src/run.ts"
    text = source.read_text("utf8").replace("{ commandFrom }", "{ commandFrom as readField }")
    (tmp_path / "run.ts").write_text(text.replace("commandFrom(req)", "readField(req)"))
    (tmp_path / "input.ts").write_text("export function commandFrom(req: Request) { return " + value + "; }")
    (tmp_path / "other.ts").write_text("export function commandFrom(req: Request) { return req.body.cmd; }")
    def traced():
        return any(h.engine == "js-flow" and h.rule_id == "KISA-JS-INPUT-05" and h.location.line == 6
                   for h in scan_path(tmp_path).findings)

    assert traced() == expected
    (tmp_path / "run.ts").write_text(text.replace("commandFrom(req)", "readField({})"))
    assert not traced()
    (tmp_path / "run.ts").write_text(text.replace("commandFrom(req)", "readField(req)"))
    (tmp_path / "input.js").write_text("export function commandFrom(req) { return 'fixed'; }")
    assert not traced()

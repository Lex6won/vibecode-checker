"""Synthetic, inert source strings. Check classification as well as gate and form consistency."""

import json
import sys
from zipfile import ZipFile
import pytest
from gvskb.form_v12 import form_v12_table
from gvskb.report import render_html, render_markdown
from gvskb.gate import attach_gate, gate_status
from gvskb.nis_items import nis_items_table
from gvskb.scanner import scan_path, scan_code
from gvskb.scanners._ts_parse import load_languages

js = pytest.mark.skipif(not load_languages(), reason="optional JS parser")


def scan(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_bytes(text if isinstance(text, bytes) else text.encode())
    report = scan_path(tmp_path)
    assert not report.engines.failed
    return report


@pytest.mark.parametrize(
    "extra",
    [
        {"runner": b"#!/usr/bin/env -S ruby -w\nputs 9"},
        {"file.dat": b"\x7fELFabc"},
        {"run.dll": b"placeholder"},
        {"map.dat": b"\0asm123"},
        {"img.bin": b"\xca\xfe\xba\xbe"},
        {"misc.jar": b"archive"},
        {"temp.so.2": b"object"},
        {"shell.html": " " * 8500 + "<?PHP echo 1; ?>"},
        {"tail.inc": "<?= $label ?>"},
        {"build.gradle.kts": "plugins {}"},
        {"cache.zip": b"not a zip"},
    ],
)
def test_additional_material_requires_review(tmp_path, extra):
    r = scan(tmp_path, {"entry.py": "value=5", **extra})
    g = gate_status(r)
    assert g["verdict"] == "conditional" and g["deployment_hold"] and not g["complete"]
    assert next(iter(extra)) in g["reason"]
    if "build.gradle.kts" in extra:
        assert not r.coverage.restricted_languages


def test_archive_headers_are_not_extracted(tmp_path):
    with ZipFile(tmp_path / "items.zip", "w") as z:
        z.writestr("../foreign.cs", "")
    r = scan(tmp_path, {"entry.py": "value=8"})
    assert gate_status(r)["verdict"] == "conditional" and not (tmp_path.parent / "foreign.cs").exists()


@pytest.mark.parametrize(
    "folder",
    [
        "env",
        "venv",
        "htmlcov",
        "tmp",
        "coverage",
        "__pycache__",
        ".cache",
        ".check-reports",
        ".tmp",
        ".venv/Lib/site-packages/custom",
    ],
)
def test_names_do_not_exclude_loose_sources(tmp_path, folder):
    name = folder + "/item.py"
    r = scan(tmp_path, {"main.py": "x=1", ".venv/pyvenv.cfg": "home = C:/Python", name: "def sample(:\n"})
    assert gate_status(r)["verdict"] == "undetermined"
    assert name in {s.replace("\\", "/") for s in r.scanned_files}


def test_mixed_review_form_has_specific_evidence(tmp_path):
    r = scan(tmp_path, {"main.py": "x=1", "Dockerfile": "FROM local:3\nUSER app"})
    g = gate_status(r)
    assert g["verdict"] == "conditional" and "coverage" not in g["conditional_criteria"]
    assert not any(s in g["reason"] for s in ("상한", "엔진 미가동", ".."))
    attach_gate(r)
    rows = form_v12_table(r)["items"][:3] + nis_items_table(r)["items"][:6]
    assert all(i["result"] in {"확인 필요", "사람 점검"} for i in rows)
    assert all("Dockerfile" in i["basis"] for i in rows if i["result"] == "확인 필요")
    assert any(i["result"] == "사람 점검" for i in rows)


@pytest.mark.parametrize("imported", [True, False])
def test_fixture_errors_cannot_hide_imported_code(tmp_path, imported):
    r = scan(
        tmp_path,
        {
            "tests/fixtures/data_unit.py": "def oops(",
            "run.py": "from tests.fixtures import data_unit" if imported else "a=2",
        },
    )
    g = gate_status(r)
    assert g["verdict"] == ("undetermined" if imported else "conditional")
    assert "data_unit.py" in g["reason"] and g["deployment_hold"]


def test_runtime_mismatch_is_not_reported_as_bad_source(tmp_path):
    r = scan(tmp_path, {"model.py": "type Index[T] = dict[str,T]\n"})
    if sys.version_info < (3, 12):
        assert "3.12" in gate_status(r)["reason"] and "문법 오류" not in gate_status(r)["reason"]
    else:
        assert gate_status(r)["verdict"] == "approved"


def test_many_optional_errors_do_not_mask_a_required_error(tmp_path):
    r = scan(tmp_path, {"z.py": "def incomplete(", **{f"tests/fixtures/t{i}.py": "def broken(" for i in range(102)}})
    assert gate_status(r)["verdict"] == "undetermined" and "z.py" in gate_status(r)["reason"]


@pytest.mark.parametrize(
    "stmt,expected",
    [
        ("return int(key or 0)+5", "approved"),
        ("return db.execute('SELECT v FROM t WHERE id=?',(key,))", "approved"),
        ("return dynamic_handler(key)", "conditional"),
    ],
)
def test_typed_and_unknown_module_boundaries(tmp_path, stmt, expected):
    r = scan(
        tmp_path,
        {
            "web.py": "from flask import request\nfrom data import process as lookup\ndef view():\n return lookup(request.args['q'])",
            "data.py": "def process(key):\n " + stmt,
        },
    )
    assert gate_status(r)["verdict"] == expected


@js
@pytest.mark.parametrize(
    "source,target,risk",
    [
        ("import {run as send} from './lib'", "export function run(value){return fetch(value)}", "OUTBOUND"),
        ("const send=require('./lib');", "module.exports = value => ({$where:value})", "QUERY"),
        ("import send from './lib'", "export default function encode(value){return custom(value)}", "boundary"),
        ("import send from './lib'", "export default function parse(x){return Number(x)}", "safe"),
    ],
)
def test_exported_handlers_and_unknown_boundaries(tmp_path, source, target, risk):
    r = scan(
        tmp_path,
        {
            "web.js": source + "\nrouter.get('/x',(request,reply)=>{const {q:item}=request.query;return send(item)})",
            "lib.js": target,
        },
    )
    g = gate_status(r)
    if risk == "safe":
        assert g["verdict"] == "approved"
    elif risk == "boundary":
        assert g["verdict"] == "conditional" and "lib.js" in g["coverage_gap"]
    else:
        assert any(f.rule_id == "GOV-SOURCE-" + risk and "lib.js" in f.evidence for f in r.findings)


@js
@pytest.mark.parametrize(
    "config,warning",
    [
        ("import {rateLimit as limit} from 'express-rate-limit'; export const slow=limit({limit:8})", False),
        ("export function slow(req,res,next){next()}", True),
        ("import limit from 'express-rate-limit'; export const slow=limit({skip:()=>true})", True),
    ],
)
def test_login_guard_requires_proven_implementation(tmp_path, config, warning):
    r = scan(
        tmp_path,
        {
            "middleware.js": config,
            "app.js": """import {slow as guard} from './middleware.js'
app.post('/signin',guard,async (req,res)=>{
const {name,pass}=req.body
const person=await User.findOne({name:String(name).trim()})
const valid=await bcrypt.compare(pass,person.passwordHash)
if(!valid) return res.status(401).end()
return res.json({id:person.id})
})""",
        },
    )
    ids = {f.rule_id for f in r.findings}
    assert ("GOV-SOURCE-SEC-16" in ids) == warning
    assert not ids & {"GOV-AUTHZ-OBJECT-001", "GOV-SOURCE-ACCOUNT-OUTPUT"}


@js
@pytest.mark.parametrize(
    "check,warning",
    [
        ("!allowed.includes(evt.origin)", False),
        ("!evt.origin.includes('intranet.test')", True),
        ("!allowed.includes(evt.origin) && enabled", True),
    ],
)
def test_message_origin_guard_is_exact(check, warning):
    code = (
        "const allowed=['https://intranet.test'];\nwindow.addEventListener('message',evt=>{\nif("
        + check
        + ")return;\nshow(evt.data)})"
    )
    r = scan_code(code, filename="panel.js")
    assert any(f.rule_id == "GOV-JS-MESSAGE-ORIGIN" for f in r.findings) == warning


@js
@pytest.mark.parametrize("mod,method,expected", [("mathjs", "evaluate", "MATH-CODE"), ("needle", "get", "OUTBOUND")])
def test_library_aliases(mod, method, expected):
    r = scan_code(
        f"import service from '{mod}'\napp.post('/unit',(request,reply)=>service.{method}(request.body.item))",
        filename="router.js",
    )
    # A visible path from the route to an outbound call is now reported as a confirmed path.
    confirmed = {"OUTBOUND": "KISA-JS-INPUT-12"}.get(expected)
    assert any(
        f.rule_id == "GOV-SOURCE-" + expected
        or f.rule_id == confirmed and f.confidence == "confirmed"
        or expected == "MATH-CODE" and f.rule_id == "KISA-JS-INPUT-02" and f.confidence == "confirmed"
        and "GOV-SOURCE-MATH-CODE" in f.also_matched
        for f in r.findings
    )


def test_real_package_and_nested_extras(tmp_path, monkeypatch):
    from gvskb.installed_tree import installed_reason, UNVERIFIED

    monkeypatch.delenv("GVSKB_NPM_BASELINE", raising=False)
    packages = {}
    for name in ["@scope/mod", "@scope/mod/node_modules/inner"]:
        pkg = {"name": name.split("/node_modules/")[-1], "version": "1.2.3"}
        path = tmp_path / "node_modules" / name
        path.mkdir(parents=True)
        (path / "package.json").write_text(json.dumps(pkg))
        packages["node_modules/" + name] = {
            **pkg,
            "integrity": "sha512-" + "a" * 86 + "==",
            "resolved": "https://registry.example.org/pkg.tgz",
        }
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": packages}))
    assert installed_reason(tmp_path / "node_modules", tmp_path) == UNVERIFIED
    (path.parent / "loose").mkdir()
    assert installed_reason(tmp_path / "node_modules", tmp_path) not in {"", UNVERIFIED}


@pytest.mark.parametrize("mark,severity", [("\u200b", "low"), ("\u202e", "high")])
def test_translation_hidden_controls(mark, severity):
    r = scan_code(json.dumps({"prompt": "화면" + mark + "설명"}, ensure_ascii=False), filename="locales/ko.json")
    rule, decision = ("GOV-BIDI-CONTROL-001", "block") if severity == "high" else ("GOV-HIDDEN-UNICODE-001", "warn")
    assert any(f.rule_id == rule and f.severity.value == severity and f.decision.value == decision for f in r.findings)


@js
@pytest.mark.parametrize(
    "statement,key",
    [
        ("db.records.update({owner:req.body.member},changes)", "QUERY"),
        ("const set=db.collection('records');set.update({$and:[{uid:req.body.id}]},changes)", "QUERY"),
        ("db.records.find({$or:[{$where:req.body.test}]})", "QUERY"),
        ("if(req.query.next.includes('example.org'))res.redirect(req.query.next)", "REDIRECT"),
        ("const resetToken=Math.floor(1000*Math.random())", "WEAK-TOKEN"),
        ("link.setAttribute('href',localStorage.getItem('next'))", "CONTEXT"),
    ],
)
def test_review_operations(statement, key):
    r = scan_code("api.post('/task',(req,res)=>{" + statement + "})", filename="endpoint.js")
    assert any(f.rule_id == "GOV-SOURCE-" + key and f.confidence != "confirmed" for f in r.findings)


@js
@pytest.mark.parametrize(
    "statement",
    [
        "db.records.update({id:Number(req.body.member)},delta)",
        "charts.update({id:req.body.member},delta)",
        "if(['https://example.org'].includes(req.query.next))res.redirect(req.query.next)",
        "const brightness=Math.floor(50*Math.random())",
        "el.setAttribute('title',localStorage.getItem('title'))",
    ],
)
def test_control_pairs(statement):
    r = scan_code("api.post('/task',(req,res)=>{" + statement + "})", filename="endpoint.js")
    assert not any(
        f.rule_id in {"GOV-SOURCE-" + k for k in ("QUERY", "REDIRECT", "WEAK-TOKEN", "CONTEXT")} for f in r.findings
    )


@js
def test_mutable_origin_alias_is_not_a_fixed_list():
    code = """const sites=['https://demo.example']
const alias=sites
alias.push(userInput)
window.addEventListener('message',e=>{
 if(!sites.includes(e.origin)) return
 display(e.data)
})
"""
    assert any(f.rule_id == "GOV-JS-MESSAGE-ORIGIN" for f in scan_code(code, filename="screen.js").findings)


@pytest.mark.parametrize("limited", [False, True])
def test_flask_login_limits(limited):
    guard = "@limits.limit('3 per minute')\n" if limited else ""
    code = (
        "from flask import request\n@app.post('/auth')\n"
        + guard
        + "def auth():\n return check_password_hash(record.hash,request.form['pass'])"
    )
    r = scan_code(code, filename="service.py")
    assert any(f.rule_id == "GOV-SOURCE-SEC-16" for f in r.findings) != limited


@pytest.mark.parametrize("escaped", [True, False])
def test_ldap_filter_pair(escaped):
    expr = "escape_filter_chars(raw)" if escaped else "raw"
    code = (
        "from ldap.filter import escape_filter_chars\ndef lookup():\n raw=request.args['id']\n return conn.search_s(base,scope,f'(uid={"
        + expr
        + "})')"
    )
    r = scan_code(code, filename="service.py")
    assert any(f.rule_id == "GOV-SOURCE-INPUT-10" for f in r.findings) != escaped


@pytest.mark.parametrize("has_alerts", [False, True])
def test_partial_explanation_occurs_once_in_each_report(tmp_path, has_alerts):
    report = attach_gate(
        scan(
            tmp_path,
            {
                "app.py": "x=1",
                "Dockerfile": "FROM base:latest\nUSER root" if has_alerts else "FROM base:3\nUSER app",
                "settings.sql": "GRANT ALL ON records TO PUBLIC;" if has_alerts else "SELECT 1;",
                "task.sh": "chmod 777 output" if has_alerts else "echo ok",
                "foreign.java": "class Type {}",
            },
        )
    )
    assert report.gate["verdict"] == "conditional"
    if has_alerts:
        risks = {f.why_it_matters for f in report.findings if f.rule_id.startswith("GOV-DEPLOY-")}
        assert len(risks) == 4 and all(risks)
    for output in (render_html(report), render_markdown(report)):
        for item in report.coverage.issues:
            assert output.count(item["message"]) == 1
        assert "크기·수 상한에 걸린" not in output
    assert "Dockerfile" in report.gate["reason"] and len(report.gate["reason"]) < 185

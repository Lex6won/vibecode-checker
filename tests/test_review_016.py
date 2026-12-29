"""Paired synthetic fixtures. Their contents are data, never executed."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_path
from gvskb.scanners._ts_parse import load_languages


def audit(tmp_path, files, risk, rule=None):
    for name, text in files.items():
        (tmp_path / name).write_text(text, "utf8")
    r = scan_path(tmp_path)
    gate = gate_status(r)
    assert not r.engines.failed
    assert gate["deployment_hold"] == risk, (gate["verdict"], gate["coverage_gap"], [f.rule_id for f in r.findings])
    if not risk:
        assert gate["verdict"] == "approved"
    if rule:
        assert any(rule in f.rule_id for f in r.findings)
    return r


JS = pytest.mark.skipif(not load_languages(), reason="optional parser")
SERVER = "const express=require('express');const app=express();const lib=require('./lib');\n"
APP = """from flask import Flask, request, jsonify, make_response, abort
from markupsafe import escape
import logic
site=Flask(__name__)
"""
ROUTE = """
@site.get('/read')
def render():
    name=request.args.get('title')
    """


@JS
@pytest.mark.parametrize("ext", ["js", "ts"])
@pytest.mark.parametrize(
    "binding,ret",
    [
        ("const {a: dest}", "{a:value}"),
        ("const {a:{dest}}", "{a:{dest:value}}"),
        ("const {dest='/'}", "{dest:value}"),
        ("const [dest]", "[value]"),
        ("let dest; ({dest}", "{dest:value}"),
        ("const {...rest}", "{dest:value}"),
    ],
)
def test_return_binding(tmp_path, ext, binding, ret):
    stmt = binding + "=lib.pick(req.query.term)" + (")" if binding.startswith("let") else "")
    target = "rest.dest" if "rest" in binding else "dest"
    audit(
        tmp_path,
        {
            "web." + ext: SERVER + "app.get('/read',(req,res)=>{" + stmt + ";res.redirect(" + target + ")})",
            "lib." + ext: "exports.pick=value=>(" + ret + ");",
        },
        True,
        "REDIRECT",
    )


@pytest.mark.parametrize(
    "expression,risk",
    [
        ("return build(name)", True),
        ("return clean(name)", False),
        ("return read()", True),
        ("return ''.join(str(x) for x in name.split())", True),
        ("return ''.join(escape(x) for x in name.split())", False),
        ("items=[]\n    items.extend([name])\n    return ','.join(items)", True),
        ("head,*tail=name.split(',')\n    return head", True),
        ("out=make_response(name)\n    out.headers['Content-Type']='text/plain'\n    return out", False),
        ("out=make_response(name)\n    out.mimetype='text/plain'\n    out.mimetype='text/html'\n    return out", True),
        ("if name not in ALLOWED: abort(404)\n    return name", False),
        ("if name not in ALLOWED: print('unlisted')\n    return name", True),
        ("if name in ALLOWED: return request.args['other']\n    return 'none'", True),
        ("return external(name)", True),
    ],
)
def test_output_scope(tmp_path, expression, risk):
    helpers = """ALLOWED=('staff','public')
def build(v): return '<p>'+v
def clean(v): return escape(v)
def read(): return request.args['note']
"""
    audit(tmp_path, {"views.py": APP + helpers + ROUTE + expression, "logic.py": ""}, risk)


@pytest.mark.parametrize(
    "body,risk", [("return key.strip()", False), ("return unknown(key)", True), ("return self.process(key)", True)]
)
def test_instance(tmp_path, body, risk):
    audit(
        tmp_path,
        {
            "views.py": APP + ROUTE + "obj=logic.Lookup()\n    return jsonify(obj.search(name))",
            "logic.py": "class Lookup:\n    def search(self,key): "
            + body
            + "\n    def process(self,v): return external(v)",
        },
        risk,
    )


@JS
@pytest.mark.parametrize(
    "url,risk",
    [
        ("'/q?term='+encodeURIComponent(lib.clean(req.query.k))", False),
        ("encodeURI(lib.clean(req.query.k))", True),
        ("'//other/?term='+encodeURIComponent(lib.clean(req.query.k))", True),
        ("lib.clean(req.query.k)", True),
    ],
)
def test_component_only(tmp_path, url, risk):
    audit(
        tmp_path,
        {
            "routes.js": SERVER + "app.get('/q',(req,res)=>res.redirect(" + url + "))",
            "lib.js": "exports.clean = v => String(v).trim()",
        },
        risk,
    )


@JS
@pytest.mark.parametrize("fallback,risk", [("'/home'", False), ("key", True)])
def test_lookup_fallback(tmp_path, fallback, risk):
    audit(
        tmp_path,
        {
            "routes.ts": SERVER + "app.get('/q',(req,res)=>res.redirect(lib.go(req.query.k)))",
            "lib.ts": "const paths={a:'/one',b:'/two'};exports.go=key=>paths[key]||" + fallback,
        },
        risk,
    )


@pytest.mark.parametrize(
    "field,risk", [("authorNo", False), ("authority_id", False), ("auth_code", True), ("authToken", True)]
)
def test_token_word(tmp_path, field, risk):
    r = inspect_token(tmp_path, field)
    assert (
        any(f.rule_id in {"GOV-SOURCE-WEAK-TOKEN", "GOV-SOURCE-SEC-08", "KISA-PY-SEC-08"} for f in r.findings) == risk
    )


def inspect_token(root, field):
    (root / "logic.py").write_text("")
    (root / "site.py").write_text(
        APP + "import random\n" + ROUTE + field + "=random.randint(1,500)\n    return jsonify(id=" + field + ")"
    )
    report = scan_path(root)
    assert not report.engines.failed
    return report


@pytest.mark.parametrize(
    "init,protected",
    [
        ("shield.init_app(server)", True),
        ("shield.init_app(other)", False),
        ("pass", False),
        ("if ready: shield.init_app(server)", False),
    ],
)
def test_blueprint_scope(tmp_path, init, protected):
    text = """from flask import Flask, Blueprint, request, session
from flask_wtf.csrf import CSRFProtect
shield=CSRFProtect()
api=Blueprint('api', __name__)
@api.post('/rename')
def rename():
    if session.get('account'):
        database.save(request.form['label'])
    return 'done'
def create():
    server=Flask(__name__)
    OTHER
    server.register_blueprint(api)
    return server
""".replace("OTHER", init)
    (tmp_path / "server.py").write_text(text)
    report = scan_path(tmp_path)
    assert not report.engines.failed
    assert any("SOURCE-INPUT-11" in f.rule_id for f in report.findings) != protected

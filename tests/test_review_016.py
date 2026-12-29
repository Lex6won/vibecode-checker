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
    if risk:
        assert gate["verdict"] in {"conditional", "blocked"}
    else:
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


@JS
@pytest.mark.parametrize(
    "registration,confirmed",
    [
        ("app.get('/r',send)", True),
        ("app.get('/r',unknown,send)", False),
        ("app.use(validate);app.get('/r',send)", False),
        ("app.get('/r',(q,p,next)=>next(),send)", True),
        ("app.get('/r',check,send)", True),
        ("app.get('/r',adjust,send)", False),
        ("app.get('/r',decorate(send))", False),
        ("mount(app)", True),
        ("app.get('/r',forward(send))", True),
        ("app.get('/r',wrap(send))", False),
        ("const h=new Handler();app.get('/r',h.open)", True),
        ("mount(somethingElse)", False),
        ("", False),
    ],
)
def test_route_provenance(tmp_path, registration, confirmed):
    app = """import express from 'express';
import {send,check,adjust,forward,wrap,Handler} from './views';
import {mount} from './registry';
const app=express();
"""
    views = """export function send(req,res){return res.redirect(req.query.next)}
export function check(req,res,next){if(!req.session.id)return res.end();next()}
export function adjust(req,res,next){req.query.next=ensure(req.query.next);next()}
export function forward(fn){return (a,b)=>fn(a,b)}
export function wrap(fn){return (a,b)=>fn(check(a),b)}
export class Handler {open(q,p){return p.redirect(q.query.url)}}
"""
    for f, code in {
        "index.js": app + registration,
        "views.js": views,
        "registry.js": "import {send} from './views';export function mount(site){site.get('/r',send)}",
    }.items():
        (tmp_path / f).write_text(code)
    r = scan_path(tmp_path)
    assert not r.engines.failed
    assert any(x.confidence == "confirmed" and "요청" in x.evidence for x in r.findings) == confirmed


@pytest.mark.parametrize(
    "helper,risk",
    [
        ("def compact(x): return x[:10]\ndef tidy(t): return compact(t)", False),
        ("def compact(x): return custom(x)\ndef tidy(t): return compact(t)", True),
        ("def tidy(t): return sorted([t])[0]", False),
        ("def tidy(t): return max(0,int(t)) if t.isdecimal() else 1", False),
        ("def tidy(t): return tidy(t)", True),
    ],
)
def test_python_local_summaries(tmp_path, helper, risk):
    audit(tmp_path, {"site.py": APP + ROUTE + "return jsonify(logic.tidy(name))", "logic.py": helper}, risk)


@JS
@pytest.mark.parametrize(
    "helper,risk",
    [
        ("function fit(x){return x.slice(1)};exports.convert=x=>fit(x)", False),
        ("function fit(x){return external(x)};exports.convert=x=>fit(x)", True),
        ("exports.convert=x=>{let n;switch(x){case 'y':n=2;break;default:n=1}return n}", False),
        ("exports.convert=x=>{switch(x){case 'no': return fn(x);default:return 0}}", True),
        (
            "const ids=['ab'];exports.convert=x=>{const found=[];for(const id of ids){if(id.includes(x)) found.push(id)}return found}",
            False,
        ),
        ("const ids=['ab'];exports.convert=x=>{for(const id of ids){other(x)}return 3}", True),
        ("exports.convert=x=>db.people.findMany({where:{name:x}})", True),
    ],
)
def test_js_local_summaries(tmp_path, helper, risk):
    audit(
        tmp_path,
        {"api.js": SERVER + "app.get('/find',(req,res)=>res.json(lib.convert(req.query.name)))", "lib.js": helper},
        risk,
    )


@JS
@pytest.mark.parametrize(
    "body,rule",
    [
        ("const s=window.localStorage; const k='jwt';s.setItem(k,usr.secret)", "BROWSER-TOKEN"),
        ("const vault=sessionStorage;const v=vault.getItem('src'); el.href=v", "CONTEXT"),
        ("const profile={passwordHash:actor.hash};res.json({account:profile})", "ACCOUNT-OUTPUT"),
        ("res.json({account:{displayName:actor.name}})", None),
        ("const s=window.localStorage;s.setItem('language',usr.lang)", None),
    ],
)
def test_nested_data(tmp_path, body, rule):
    audit(
        tmp_path,
        {"site.js": SERVER + "app.get('/profile',(req,res)=>{" + body + "})", "lib.js": "exports.version=1"},
        bool(rule),
        rule,
    )


@pytest.mark.parametrize("expr", ["external(name)", "plugin.execute(name)", "unknown.fromstring(name)"])
def test_opaque_output_keeps_review_without_claiming_xss(tmp_path, expr):
    report = audit(tmp_path, {"app.py": APP + ROUTE + "return " + expr, "logic.py": ""}, True)
    assert "HTML 응답" in gate_status(report)["coverage_gap"]
    assert not any(f.rule_id == "KISA-PY-INPUT-04" for f in report.findings)


def test_raw_output_survives_opaque_neighbor(tmp_path):
    audit(tmp_path, {"app.py": APP + ROUTE + "return external(name) + name", "logic.py": ""}, True, "KISA-PY-INPUT-04")

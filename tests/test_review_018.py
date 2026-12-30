"""Paired synthetic controls. Fixtures are inert source text."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages

js = pytest.mark.skipif(not load_languages(), reason="optional parser")


def review(tmp_path, files, expected):
    for name, source in files.items():
        (tmp_path / name).write_text(source, encoding="utf8")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert not report.engines.failed
    assert gate["verdict"] == ("conditional" if expected else "approved"), (
        gate["coverage_gap"],
        [f.rule_id for f in report.findings],
    )
    assert gate["deployment_hold"] == expected
    if expected:
        assert report.findings or gate["coverage_gap"]
    else:
        assert not report.findings
    return report


@pytest.mark.parametrize("framework", ["fastapi", "flask", "django"])
@pytest.mark.parametrize("number", [False, True])
@pytest.mark.parametrize("arg", ["label", "section", "record_id"])
def test_parameter_binding(tmp_path, framework, number, arg):
    files = {"catalog.py": "def read(key): return external(key)\n"}
    if framework == "fastapi":
        start = "from fastapi import APIRouter\nr=APIRouter()\n@r.get('/preview')\n"
        params = arg + (": int" if number else ": str")
    else:
        rule = "/preview/<" + ("int" if number else "str") + ":" + arg + ">"
        if framework == "flask":
            start = f"from flask import Flask,jsonify\napp=Flask(__name__)\n@app.route('{rule}')\n"
            params = arg
        else:
            start = "from django.http import JsonResponse\n"
            params = "request, " + arg
            files["urls.py"] = (
                f"from django.urls import path\nfrom view import preview\nurlpatterns=[path('{rule}',preview)]"
            )
    files["view.py"] = (
        "from catalog import read\n"
        + start
        + f"def preview({params}):\n    alias=str({arg}).strip()\n    return {{'value':read(alias)}}\n"
    )
    review(tmp_path, files, not number)


@pytest.mark.parametrize("count", [3, 8, 25])
def test_module_facts_are_shared_without_route_state(tmp_path, count, monkeypatch):
    from gvskb.scanners import response_flow

    original = response_flow.response_context
    calls = []

    def count_context(tree):
        calls.append(tree)
        return original(tree)

    monkeypatch.setattr(response_flow, "response_context", count_context)
    code = "from flask import Flask, request\napp=Flask(__name__)\n"
    code += "".join(f"@app.get('/{i}')\ndef view{i}():\n    title='fixed'\n    return title\n" for i in range(count))
    code += "@app.get('/last')\ndef tail():\n    title=request.args.get('title')\n    return title\n"
    report = review(tmp_path, {"view.py": code}, True)
    assert len(calls) == 1
    assert [f.location.line for f in report.findings if "INPUT-04" in f.rule_id] == [len(code.splitlines())]


@pytest.mark.parametrize(
    "guard,expected",
    [
        ("not re.fullmatch('[A-Z]+',title)", False),
        ("re.fullmatch('[A-Z]+',title) is None", False),
        ("not title.isalnum()", False),
        ("not re.fullmatch('.+',title)", True),
        ("re.fullmatch('[A-Z]+',title)", True),
        ("title.isalnum() is None", True),
    ],
)
def test_guard_polarity(tmp_path, guard, expected):
    source = f"""from flask import Flask, request, abort
import re
app=Flask(__name__)
@app.get('/')
def page():
    title=request.args.get('name')
    if {guard}:
        abort(404)
    return '<span>'+title+'</span>'
"""
    review(tmp_path, {"pages.py": source}, expected)


@pytest.mark.parametrize(
    "mime", ["application/pdf", "audio/ogg", "font/ttf", "application/xml", "image/svg+xml", "text/html"]
)
def test_explicit_type(tmp_path, mime):
    code = f"""from flask import Flask,request,Response
site=Flask(__name__)
@site.get('/display')
def item():
    value=request.args.get('value')
    return Response(value,content_type='{mime}; charset=utf-8')
"""
    review(tmp_path, {"site.py": code}, mime.endswith(("xml", "html")))


@js
@pytest.mark.parametrize("binding,field", [("{target}", "target"), ("{target:dest}", "dest"), ("{target:loc}", "loc")])
@pytest.mark.parametrize("action", ["redirect", "json"])
def test_callback_bindings(tmp_path, binding, field, action):
    code = """const express=require("express");const app=express();
const util=require("./util");
app.get('/',(req,res)=>{util.fetchLabel(req.query.q).then((%s)=>res.%s(%s))});
""" % (binding, action, field)
    report = review(
        tmp_path,
        {"main.js": code, "util.js": "exports.fetchLabel=async(v)=>({target:String(v)});"},
        action == "redirect",
    )
    if action == "redirect":
        assert any("REDIRECT" in f.rule_id or "INPUT-07" in f.rule_id for f in report.findings)


@js
@pytest.mark.parametrize(
    "expr",
    [
        "String(key).trim()",
        "String(key).toLowerCase()",
        "String(key).slice(1,9)",
        "key",
        "JSON.parse(key)",
        "{ equals:key }",
    ],
)
def test_typed_condition(tmp_path, expr):
    helper = (
        """const {PrismaClient}=require('@prisma/client');
const data=new PrismaClient();
exports.pick=async(key)=>{const title=%s; return data.book.findFirst({where:{title}});};"""
        % expr
    )
    main = """const express=require("express");const api=express();
const lookup=require("./db");
api.get('/',async(req,res)=>res.json(await lookup.pick(req.query.q)));"""
    review(tmp_path, {"web.js": main, "db.js": helper}, not expr.startswith("String"))


@pytest.mark.parametrize(
    "init,use",
    [
        ("s=Backend()", "s.lookup(label)"),
        ("stores=(Backend(),)", "stores[0].lookup(label)"),
        ("read=Backend().lookup", "read(label)"),
        ("s=build()", "s.lookup(label)"),
    ],
)
@pytest.mark.parametrize("safe", [False, True])
def test_service_bindings(tmp_path, init, use, safe):
    lib = """class Backend:
    def __init__(self):
        self.lookup_table={'test':'test'}
    def lookup(self,keyword):
        return %s

def build():
    item=Backend()
    return item
""" % ("self.lookup_table.get(keyword,'')" if safe else "external(keyword)")
    endpoint = f"""from flask import Flask,request,jsonify
from service import Backend,build
app=Flask(__name__)
{init}
@app.get('/')
def home():
    label=request.args.get('value')
    return jsonify(result={use})
"""
    review(tmp_path, {"view.py": endpoint, "service.py": lib}, not safe)


@js
@pytest.mark.parametrize(
    "setup", ["const svc=lib.make()", "const svc=lib.shared", "const {shared: svc}=require('./lib')"]
)
def test_exported_receiver(tmp_path, setup):
    lib = """class Repo { get(x) { return unknown(x); } }
exports.shared=new Repo();
exports.make=()=>new Repo();"""
    site = (
        """const express=require('express'); const web=express();
const lib=require('./lib');
%s;
web.get('/',(req,res)=>res.json(svc.get(req.query.q)));"""
        % setup
    )
    review(tmp_path, {"index.js": site, "lib.js": lib}, True)


@pytest.mark.parametrize("expression", ["pages.get('en')", "pages['en']", "pages.get('en',None)"])
@pytest.mark.parametrize("safe", [True, False])
def test_response_map(tmp_path, expression, safe):
    code = """from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from html import escape
api=FastAPI()
@api.get('/ui')
def display(text:str):
    pages={'en':HTMLResponse(%s)}
    return %s
""" % ("escape(text)" if safe else "text", expression)
    review(tmp_path, {"service.py": code}, not safe)


@js
@pytest.mark.parametrize(
    "layer,confirmed",
    [
        ("api.use(parse.json());", True),
        ("api.use(parse.urlencoded({extended:false}));", True),
        ("api.use(secure());", True),
        ("api.use(parse.json({verify:before}));", False),
        ("api.use(opaque());", False),
        ("api.use(secure());api.use(change);", False),
    ],
)
def test_commonjs_middleware(tmp_path, layer, confirmed):
    code = (
        """const express=require('express');
const api=express();
const parse=require('body-parser');
const secure=require('helmet');
const handlers=require('./handlers');
%s
api.get('/preview',handlers.choose);"""
        % layer
    )
    fn = "exports.choose=function(req,res){return res.redirect(req.query.target)};"
    report = review(tmp_path, {"index.js": code, "handlers.js": fn}, True)
    assert any(f.confidence == "confirmed" for f in report.findings) == confirmed


@pytest.mark.parametrize("access", ["options['plain']", "options.get('plain')", "options.get('plain',None)"])
def test_fixed_choice_does_not_merge_unrelated_response(tmp_path, access):
    text = (
        """from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from html import escape
api=FastAPI()
@api.get('/')
def render(label:str):
    options={'plain':HTMLResponse(escape(label)),'other':HTMLResponse(label)}
    return %s
"""
        % access
    )
    review(tmp_path, {"main.py": text}, False)


@js
@pytest.mark.parametrize(
    "prefix,good", [("", True), ("routes.use(transform);", False), ("routes.use(unknown());", False)]
)
def test_router_returned_by_required_factory(tmp_path, prefix, good):
    site = """const express=require('express');
const server=express();
server.use('/news', require('./factory')());"""
    folder = (
        """const routes=require('express').Router();
const impl=require('./impl');
module.exports=function(){
%s
routes.get('/list',impl.visit);
return routes;
};"""
        % prefix
    )
    target = "exports.visit=function(req,res){return res.redirect(req.query.page);};"
    report = review(tmp_path, {"index.js": site, "factory.js": folder, "impl.js": target}, True)
    assert any(f.confidence == "confirmed" for f in report.findings) == good


@pytest.mark.parametrize(
    "expression", ["asdict(Info(text))", "asdict(Info(label=text))", "asdict(Info(label=text,order=2))"]
)
def test_known_record_defaults(tmp_path, expression):
    module = (
        """from dataclasses import dataclass,asdict
@dataclass
class Info:
    label: str
    order: int = 0
def make(text):
    return %s
"""
        % expression
    )
    api = """from fastapi import FastAPI
from helper import make
app=FastAPI()
@app.get('/label')
def display(label:str):
    return make(label)
"""
    review(tmp_path, {"api.py": api, "helper.py": module}, False)


@js
@pytest.mark.parametrize("source,target", [("req", "res"), ("incoming", "outgoing"), ("input", "reply")])
def test_unverified_redirect_has_one_review_with_both_reasons(tmp_path, source, target):
    app = """const express=require('express');
const pages=require('./pages');
const app=express();
app.use(modify);
app.get('/go',pages.jump);
"""
    view = f"exports.jump=function({source},{target}){{return {target}.redirect({source}.query.next);}}"
    report = review(tmp_path, {"main.js": app, "pages.js": view}, True)
    rows = [f for f in report.findings if f.location.file.endswith("pages.js")]
    assert [(f.rule_id, f.confidence, f.also_matched) for f in rows] == [
        ("KISA-JS-INPUT-07", "pattern-only", ["GOV-SOURCE-REDIRECT"])
    ]
    raw = scan_code(view, filename="pages.js", collapse_duplicates=False)
    assert {f.rule_id for f in raw.findings} >= {"KISA-JS-INPUT-07", "GOV-SOURCE-REDIRECT"}


@js
def test_separate_header_on_redirect_line_stays_visible():
    view = """exports.jump=function(req,res){
    res.setHeader('Location',req.query.page); return res.redirect(req.query.next);
};"""
    report = scan_code(view, filename="pages.js")
    assert {f.rule_id for f in report.findings} >= {"KISA-JS-INPUT-07", "GOV-SOURCE-REDIRECT"}

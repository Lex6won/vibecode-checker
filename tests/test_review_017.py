"""Independent paired variations. All snippets are scanned as text."""

import pytest
from gvskb.gate import gate_status
from gvskb.scanner import scan_path


def check(tmp_path, files, verdict, rule=None):
    for file, source in files.items():
        (tmp_path / file).write_text(source, encoding="utf8")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert gate["verdict"] == verdict, (gate["coverage_gap"], [f.rule_id for f in report.findings])
    if rule:
        assert any(rule in f.rule_id for f in report.findings)
    if verdict == "approved":
        assert not report.findings
    return report


@pytest.mark.parametrize("escaped", [True, False])
@pytest.mark.parametrize("expr", ["second", 'second if term else HTMLResponse("ok")', "carry(second)"])
def test_response_identity(tmp_path, expr, escaped):
    source = """from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from html import escape
api=FastAPI()
def carry(x): return x
@api.get('/show')
def preview(term:str):
    first=HTMLResponse(content=%s)
    second=first
    return %s
""" % ("escape(term)" if escaped else "term", expr)
    check(tmp_path, {"view.py": source}, "approved" if escaped else "conditional", None if escaped else "INPUT-04")


@pytest.mark.parametrize(
    "mime,review", [("image/webp", False), ("image/svg+xml", True), ("text/html", True), ("text/plain", False)]
)
def test_changed_media_type(tmp_path, mime, review):
    source = (
        """from flask import Flask,request,make_response
app=Flask(__name__)
@app.get('/')
def show():
    result=make_response()
    result.set_data(request.args.get('note'))
    result.headers.update({'content-type':'%s'})
    return result
"""
        % mime
    )
    check(tmp_path, {"show.py": source}, "conditional" if review else "approved", "INPUT-04" if review else None)


@pytest.mark.parametrize("pattern,safe", [("[A-Z0-9]+", True), ("[^0-9]+", False), ("[A-Z<>]+", False)])
def test_fullmatch(tmp_path, pattern, safe):
    source = (
        """import re
from flask import Flask,request,abort
app=Flask(__name__)
@app.get('/')
def show():
    key=request.args.get('note')
    if re.fullmatch('%s',key) is None:
        abort(400)
    return '<div>'+key+'</div>'
"""
        % pattern
    )
    check(tmp_path, {"ui.py": source}, "approved" if safe else "conditional", None if safe else "INPUT-04")


@pytest.mark.parametrize("safe", [True, False])
def test_constructed_service(tmp_path, safe):
    source = """from flask import Flask, request, jsonify
from shop import catalog
app=Flask(__name__)
app.service=catalog()
@app.get('/')
def list_items():
    return jsonify(app.service.lookup(request.args.get('title')))
"""
    code = """class Catalog:
    def __init__(self):
        self.values=['a','b']
    def lookup(self,title):
        return %s

def catalog():
    return Catalog()
""" % ("[v for v in self.values if title in v]" if safe else "unverified(title)")
    check(tmp_path, {"main.py": source, "shop.py": code}, "approved" if safe else "conditional")


@pytest.mark.parametrize("expr", ["new mod.Reader()", "new Reader()"])
def test_unknown_instance(tmp_path, expr):
    from gvskb.scanners._ts_parse import load_languages

    if not load_languages():
        pytest.skip("parser optional")
    code = (
        """const express=require("express"); const api=express();
const mod=require("./services"); const {Reader}=require('./services');
const service=%s;
api.get('/',(req,res)=>res.json(service.read(req.query.name)));
"""
        % expr
    )
    check(
        tmp_path,
        {"index.js": code, "services.js": "class Reader { read(q){return external(q)} } module.exports={Reader};"},
        "conditional",
    )


@pytest.mark.parametrize(
    "layer,expected",
    [
        ("app.use(server.json());", True),
        ("app.use(server.json({verify: transform}));", False),
        ("app.use(server.static('files'));app.use(unknown);", False),
        ("app.use(other.json());", False),
        ("app.use(logger('short'));", True),
        ("app.use(logger(options));", False),
    ],
)
def test_registration_layers(tmp_path, layer, expected):
    from gvskb.scanners._ts_parse import load_languages

    if not load_languages():
        pytest.skip("parser optional")
    main = (
        """import server from 'express';
import logger from 'morgan';
import {open} from './route';
const app=server();
"""
        + layer
        + "\napp.get('/home',open);\n"
    )
    report = check(
        tmp_path, {"main.js": main, "route.js": "export function open(q,r){r.redirect(q.query.to)}"}, "conditional"
    )
    assert any(f.confidence == "confirmed" and "요청" in f.evidence for f in report.findings) == expected


@pytest.mark.parametrize(
    "mounted,extra,expected",
    [
        (True, "", True),
        (False, "", False),
        (True, "router.use(unknown);", False),
    ],
)
def test_router_factory(tmp_path, mounted, extra, expected):
    from gvskb.scanners._ts_parse import load_languages

    if not load_languages():
        pytest.skip("parser optional")
    main = """import lib from 'express';
import create from './pages';
const app=lib();
""" + ("app.use('/admin',create());" if mounted else "create();")
    pages = (
        """import express from 'express';
import {visit} from './route';
export default function build(){
const router=express.Router();
%s
router.get('/home',visit);
return router;
}
"""
        % extra
    )
    report = check(
        tmp_path,
        {"main.js": main, "pages.js": pages, "route.js": "export function visit(q,r){r.redirect(q.query.to)}"},
        "conditional",
    )
    assert any(f.confidence == "confirmed" and "요청" in f.evidence for f in report.findings) == expected


@pytest.mark.parametrize("local", [True, False])
def test_review_reason_on_every_report(tmp_path, local):
    from gvskb.report import render_html, render_markdown

    files = {
        "front.py": """from flask import Flask,request
from package import convert
site=Flask(__name__)
@site.get('/')
def entry():
    return convert(request.args.get('title'))
"""
    }
    if local:
        files["package.py"] = "def convert(value): return unknown(value)"
    report = check(tmp_path, files, "conditional")
    reason = "파일 간 값 전달 확인 필요" if local else "HTML 응답의 반환값 확인 필요"
    for rendered in (gate_status(report)["reason"], render_markdown(report), render_html(report)):
        assert reason in rendered and "front.py" in rendered and "6행" in rendered

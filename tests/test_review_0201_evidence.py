"""Observe the actual use of cross-file inputs, without executing the fixtures."""

import pytest
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages
from gvskb.gate import gate_status

js = pytest.mark.skipif(not load_languages(), reason="optional parser")


def inspect_project(tmp_path, files):
    for filename, text in files.items():
        (tmp_path / filename).write_text(text, encoding="utf8")
    report = scan_path(tmp_path)
    assert not report.engines.failed
    return report


@js
@pytest.mark.parametrize("method", ["evaluate", "eval", "compile"])
def test_math_pair(method):
    code = f"""const mathjs=require('mathjs');
const express=require('express');
const app=express();
app.post('/unit',(req,res)=>{{res.json(mathjs.{method}(req.body.value));}});
"""
    result = scan_code(code, filename="main.js")
    rows = [f for f in result.findings if f.rule_id in {"KISA-JS-INPUT-02", "GOV-SOURCE-MATH-CODE"}]
    assert len(rows) == 1 and rows[0].confidence == "confirmed"
    assert rows[0].also_matched == ["GOV-SOURCE-MATH-CODE"]
    raw = scan_code(code, filename="main.js", collapse_duplicates=False)
    assert {f.rule_id for f in raw.findings} >= {"KISA-JS-INPUT-02", "GOV-SOURCE-MATH-CODE"}
    from gvskb.scanners.regex_scanner import merge_math_reviews

    second = next(f for f in raw.findings if f.rule_id == "GOV-SOURCE-MATH-CODE")
    second.location.column += 8
    assert len(merge_math_reviews(raw.findings)) == len(raw.findings)


@pytest.mark.parametrize("transfer", ["param", "field", "bound", "list"])
def test_method_inputs_do_not_leak_into_other_classes(tmp_path, transfer):
    setup, invoke = {
        "param": ("repo = Repo()", "repo.drop(word)"),
        "field": ("repo = Repo()", "repo.value = word\n    repo.run()"),
        "bound": ("action = Repo().drop", "action(word)"),
        "list": ("jobs = [Repo()]", "jobs[0].drop(word)"),
    }[transfer]
    lib = """import os
class Other:
    def drop(self, part):
        os.unlink('here/' + part)
class Repo:
    def drop(self, part):
        os.unlink('here/' + part)
    def run(self):
        os.remove('here/' + self.value)
"""
    main = f"""from flask import Flask, request
from service import Repo
app=Flask(__name__)
@app.get('/')
def page():
    word = request.args.get("part")
    {setup}
    {invoke}
    return 'done'
"""
    r = inspect_project(tmp_path, {"service.py": lib, "web.py": main})
    assert [(f.location.file, f.location.line) for f in r.findings if f.rule_id == "KISA-PY-INPUT-03"] == [
        ("service.py", 9 if transfer == "field" else 7)
    ]


@pytest.mark.parametrize("body,flag", [("word", True), ("escape(word)", False), ("'hello'", False)])
def test_html_helper(tmp_path, body, flag):
    main = """from fastapi import FastAPI
from service import answer
app=FastAPI()
@app.get('/')
def page(label:str):
    return answer(label)
"""
    lib = f"""from html import escape
from fastapi.responses import HTMLResponse
def answer(word):
    return HTMLResponse({body})
"""
    r = inspect_project(tmp_path, {"service.py": lib, "web.py": main})
    assert any(f.rule_id == "KISA-PY-INPUT-04" for f in r.findings) == flag


@js
@pytest.mark.parametrize(
    "service,call,flag",
    [
        ("exports.data=new Data();", "lib.data.read(req.query.label)", True),
        ("exports.data=()=>new Data();", "obj.read(req.query.label)", True),
        ("exports.Data=Data;", "new lib.Data().read(req.query.label)", True),
        ("exports.data=new Data();", "lib.data.read('fixed')", False),
    ],
)
def test_external_boundary(tmp_path, service, call, flag):
    lib = "const api=require('example-library');\nclass Data { read(value) {return api.lookup(value);} }\n" + service
    setup = "const obj=lib.data();" if "obj." in call else ""
    web = f"""const express=require("express");
const app=express();
const lib=require("./lib");
{setup}
app.get('/data',(req,res)=>res.json({call}));
"""
    r = inspect_project(tmp_path, {"lib.js": lib, "web.js": web})
    rows = [f for f in r.findings if f.rule_id == "GOV-SOURCE-EXTERNAL-ARG"]
    assert bool(rows) == flag
    if flag:
        assert "api.lookup" in rows[0].evidence and rows[0].confidence != "confirmed"
        assert gate_status(r)["deployment_hold"]


@js
@pytest.mark.parametrize(
    "output,flag", [("send('<p>'+word+'</p>')", True), ("json({word})", False), ("send({word})", False)]
)
def test_promise_return(tmp_path, output, flag):
    main = f"""const express=require('express');
const app=express();
const lib=require('./lib');
app.get('/data',(req,res)=>{{lib.answer(req.query.label).then(word=>res.{output});}});
"""
    r = inspect_project(tmp_path, {"main.js": main, "lib.js": "exports.answer=async v=>String(v);"})
    assert any(f.rule_id == "GOV-SOURCE-ASYNC-HTML" for f in r.findings) == flag


@js
@pytest.mark.parametrize("criteria,flag", [("arg", True), ("{label:String(arg)}", False), ("{id:7}", False)])
def test_query_filter(tmp_path, criteria, flag):
    lib = f"""const {{ PrismaClient }}=require('@prisma/client');
const db=new PrismaClient();
exports.find=async arg=>db.documents.findFirst({{where:{criteria}}});
"""
    main = """const express=require('express');
const app=express();
const lib=require('./lib');
app.get('/data',async (req,res)=>res.json(await lib.find(req.query.label)));
"""
    r = inspect_project(tmp_path, {"main.js": main, "lib.js": lib})
    assert any(f.rule_id == "GOV-SOURCE-QUERY" for f in r.findings) == flag


@js
@pytest.mark.parametrize(
    "predicate,good",
    [
        ("x => x === '/green'", True),
        ("x => x !== '/green'", False),
        ("x => '/green' === x || x === '/yellow'", True),
        ("x => x === '/green' || true", False),
        ("x => { if(x === '/green') return true; return true; }", False),
        ("async x => x === '/green'", False),
        ("x => {return ['/green'].includes(x);}", True),
        ("x => ['/green'].some(k => k === x)", True),
        ("x => ['/green'].some(async k => k === x)", False),
    ],
)
@pytest.mark.parametrize("external", [True, False])
def test_guard_return_contract(tmp_path, predicate, good, external):
    files = {}
    setup = f"const ok={predicate};"
    if external:
        files["test-guard.js"] = "export " + setup
        setup = "import {ok} from './test-guard';"
    files["main.js"] = f"""import express from 'express';
{setup}
const app=express();
app.get('/go',(req,res)=>{{
  const u = req.query.choice;
  if(!ok(u)) return res.sendStatus(400);
  return res.redirect(u);
}});
"""
    result = inspect_project(tmp_path, files)
    assert gate_status(result)["deployment_hold"] != good


@js
@pytest.mark.parametrize(
    "branch,good",
    [
        ("if (!allowed.has(x)) return res.end();", True),
        ("if (!allowed.has(x)) { return res.sendStatus(400); }", True),
        ("if (allowed.has(x)) return res.end();", False),
        ("if (!allowed.has(x) && ready) return res.end();", False),
        ("if (!allowed.has(x) || ready) return res.end();", True),
        ("if (!allowed.has(x)) return res.end(); x=req.query.second;", False),
        ("const config={list: allowed}; config.list.add(req.query.alt); if(!allowed.has(x))return res.end();", False),
    ],
)
def test_mutation_and_branch_order(tmp_path, branch, good):
    code = f"""const express=require('express');
const app=express();
const allowed=new Set(['/green']);
app.get('/go',(req,res)=>{{
 let x=req.query.first;
 const ready=req.query.ready==='1';
 {branch}
 return res.redirect(x);
}});
"""
    result = inspect_project(tmp_path, {"api.js": code})
    assert gate_status(result)["deployment_hold"] != good

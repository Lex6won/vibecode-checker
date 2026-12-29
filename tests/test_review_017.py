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

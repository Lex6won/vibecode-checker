"""Paired synthetic controls. Fixtures are inert source text."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_path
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

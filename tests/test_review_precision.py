"""Paired inert samples. No application code is executed."""
import pytest
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages
from gvskb.gate import gate_status


def typed(path, text, cwe="CWE-79"):
    return [f for f in scan_code(text, filename=path).findings if cwe in f.cwe]


@pytest.mark.parametrize("name,dynamic,normal", [
    ("a.vue", '<p v-html="record.note"></p>', '<p>{{ record.note }}</p>'),
    ("a.svelte", "{@html record.note}", "{record.note}"),
    ("a.ts", "const x = sanitizer.bypassSecurityTrustHtml(record.note)", "const x = record.note"),
    ("a.html", "{{ record.note|safe }}", "{{ record.note|e }}"),
    ("a.html", "{% autoescape false %}{{ record.note }}{% endautoescape %}", "{{ record.note }}"),
    ("a.ejs", "<%- record.note %>", "<%= record.note %>"),
    ("a.hbs", "{{{record.note}}}", "{{record.note}}"),
    ("a.html", '<div [innerHTML]="item.value"></div>', '<div>{{item.value}}</div>'),
])
def test_template_output(name, dynamic, normal):
    rows = typed(name, dynamic)
    assert rows and all(f.confidence != "confirmed" for f in rows)
    assert not typed(name, normal)


@pytest.mark.parametrize("name,text", [
    ("x.vue", """<p v-html="'Hello'">"""), ("x.ejs", "<%- 'label' %>"),
    ("x.html", "<!-- {{ item|safe }} -->"), ("x.ts", "// sanitizer.bypassSecurityTrustHtml(x)"),
    ("x.hbs", "{{! {{{ ignored }}} }}"), ("x.svelte", "{@html 'label'}"),
])
def test_template_non_execution(name, text):
    assert not typed(name, text)


def test_python_response_context():
    prefix = "from flask import Flask, request\napp=Flask(__name__)\n@app.get('/')\ndef view():\n    msg = request.args.get('note')\n"
    assert typed("view.py", prefix + '    return f"<p>{msg}</p>"')
    assert not typed("view.py", prefix + '    return {"note": msg}')
    assert not typed("view.py", prefix + '    return f"<p>{escape(msg)}</p>"')


@pytest.mark.parametrize("call", ["cookieParser('fixture-value')", "jwt.sign(payload, 'fixture-value')",
                                  "jwt.verify(payload, 'fixture-value')"])
def test_credential_arguments(call):
    rows = typed("api.ts", call, "CWE-798")
    assert rows and all("fixture-value" not in f.evidence for f in rows)
    assert not typed("api.ts", call.replace("'fixture-value'", "settings.key"), "CWE-798")


def test_translation_keeps_secret_controls():
    import json
    def risk(key, value):
        return [f for f in scan_code(json.dumps({key: value}, ensure_ascii=False),
                                     filename="ui/locales/de.json").findings if f.decision.value == "block"]
    assert not risk("TITLE_CHANGE_PASSWORD", "Passwort ändern")
    assert risk("PASSWORD", "Bv75demo83x4")
    assert risk("LABEL_PASSWORD", "Bv75demo83x4")


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize("factory", [True, False])
def test_route_import_resolves_without_parameter_name_guess(tmp_path, factory):
    server = tmp_path / "server.js"
    view = tmp_path / "route.js"
    def register(symbol):
        server.write_text("import express from 'express'; import { view as show } from './route.js';"
                          "const app=express(); app.get('/sample', " + symbol + ");")
    handler = "(input, output) => {output.send(input.query.note)}"
    view.write_text("export const view = " + ("() => " if factory else "") + handler)
    register("show()" if factory else "show")
    def rows():
        return [f for f in scan_path(tmp_path).findings if f.engine == "js-flow" and "CWE-79" in f.cwe]
    assert rows()
    register("other")
    assert not rows()
    register("show()" if factory else "show")
    view.write_text(view.read_text().replace("output.send", "output.json"))
    assert not rows()


def test_scope_hold_for_confirmed_required_action():
    result = scan_code("print('ok')", filename="main.py")
    assert not gate_status(result)["confirmed_review_count"]


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
def test_commonjs_explicit_route_and_text_control(tmp_path):
    (tmp_path/"app.js").write_text("const server = require('express'); const app=server();"
                                   "const page=require('./page'); app.get('/display', page.show);")
    handler = tmp_path/"page.js"
    def run(method):
        handler.write_text("exports.show = function(q,r){r." + method + "('<p>' + q.query.note + '</p>')}")
        return [f for f in scan_path(tmp_path).findings if f.engine=="js-flow" and "CWE-79" in f.cwe]
    assert run("send")
    assert not run("type('text/plain').send")


def test_query_object_check_is_specific():
    assert typed("store.js", "items.findOne(req.body)", "CWE-943")
    assert not typed("store.js", "items.findOne({owner: session.id})", "CWE-943")

@pytest.mark.parametrize("path,code,control,cwe", [
    ("app.ts", "const key='fixture-value';jwt.sign(data,key)", "const key=settings.key;jwt.sign(data,key)", "CWE-798"),
    ("svc.js", "fs.chmodSync(path, 0o777)", "fs.chmodSync(path, 0o600)", "CWE-732"),
    ("svc.js", "res.setHeader('lang', req.query.lang)", "res.setHeader('lang', 'ko')", "CWE-113"),
    ("svc.js", "const c=jwt.decode(raw);res.json({user:c.sub})", "const c=jwt.verify(raw,key);res.json({user:c.sub})", "CWE-347"),
    ("view.py", "@app.get('/')\ndef page(item):\n    return_value=Record.query.get(item)",
     "@app.get('/')\ndef page(item):\n    return_value=Record.query.get(42)", "CWE-639"),
    ("view.py", "@app.get('/')\ndef page():\n    resp.headers['lang']=request.args['lang']",
     "@app.get('/')\ndef page():\n    resp.headers['lang']='ko'", "CWE-113"),
])
def test_manual_review_signals(path, code, control, cwe):
    assert typed(path, code, cwe)
    assert not typed(path, control, cwe)


@pytest.mark.parametrize("path,content", [("mapping.xml", "<mapper namespace='org'/>"),
                                          ("deployment.yml", "apiVersion: v1\nkind: Pod")])
def test_config_content(path, content):
    assert not gate_status(scan_code(content, filename=path))["complete"]
    assert gate_status(scan_code("sample", filename=path))["complete"]

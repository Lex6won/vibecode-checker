"""Paired controls for 0.19.0. Every accepted shape has a risky twin. Fixtures are inert source text."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages
from gvskb.scanners.value_checks import pattern_excludes

js = pytest.mark.skipif(not load_languages(), reason="optional parser")


def held(tmp_path, files):
    """True if the project needs a person, False if it is approved with no finding."""
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf8")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert not report.engines.failed
    assert gate["verdict"] in {"approved", "conditional"}, gate
    if gate["verdict"] == "approved":
        assert not report.findings
    return gate["verdict"] == "conditional"


# -- Django and other URL tables --------------------------------------------

VIEW = "from django.http import HttpResponse, JsonResponse\n{imports}\n\ndef page(request, key):\n    {body}\n"
SINKS = {
    "markup": ("", "return HttpResponse('<h3>' + key + '</h3>')"),
    "address": ("import httpx", "return JsonResponse({'t': httpx.get('http://' + key).text})"),
    "delete": ("import os", "os.unlink('store/' + key)\n    return JsonResponse({})"),
    "move": ("import shutil", "shutil.move('store/a', 'store/' + key)\n    return JsonResponse({})"),
    "helper": ("from .files import drop", "drop(key)\n    return JsonResponse({})"),
}


def django(view, route):
    return {
        "desk/__init__.py": "",
        "desk/views.py": view,
        "desk/files.py": "import shutil\n\ndef drop(name):\n    shutil.rmtree('store/' + name)\n",
        "desk/urls.py": "from django.urls import path, re_path\nfrom . import views\nurlpatterns = [" + route + "]\n",
    }


@pytest.mark.parametrize("sink", SINKS)
@pytest.mark.parametrize(
    "route,risky",
    [
        ("path('p/<path:key>/', views.page)", True),
        ("path('p/<str:key>/', views.page)", True),
        (r"re_path(r'^p/(?P<key>.+)/$', views.page)", True),
        ("path('p/<int:key>/', views.page)", False),
        (r"re_path(r'^p/(?P<key>[0-9]{4})/$', views.page)", False),
    ],
)
def test_url_table_supplies_view_arguments(tmp_path, sink, route, risky):
    imports, body = SINKS[sink]
    files = django(VIEW.format(imports=imports, body=body), route)
    if not risky and sink in {"markup", "address"}:
        files["desk/views.py"] = files["desk/views.py"].replace("+ key", "+ str(key)")
    if not risky and sink in {"delete", "move"}:
        files["desk/views.py"] = files["desk/views.py"].replace("+ key", "+ f'{key}.txt'")
    assert held(tmp_path, files) == risky


@pytest.mark.parametrize("sink", SINKS)
@pytest.mark.parametrize("more", ["", ", path('q/<str:key>/', views.page)"])
def test_slug_cannot_hold_markup_but_still_chooses_the_target(tmp_path, sink, more):
    imports, body = SINKS[sink]
    files = django(VIEW.format(imports=imports, body=body), "path('p/<slug:key>/', views.page)" + more)
    assert held(tmp_path, files) == (sink != "markup" or bool(more))


@pytest.mark.parametrize(
    "body,risky",
    [
        ("return HttpResponse('<h3>' + request.GET['w'] + '</h3>')", True),
        ("word = request.POST.get('w')\n    return HttpResponse(f'<h3>{word}</h3>')", True),
        ("return render(request, 'a.html', {'w': mark_safe('<i>' + key + '</i>')})", True),
        ("return render(request, 'a.html', {'w': key})", False),
        ("return HttpResponse(format_html('<h3>{}</h3>', key))", False),
        ("return HttpResponse(get_template('a.html').render({'w': key}, request))", False),
        ("return HttpResponse(key, content_type='text/plain')", False),
        ("return HttpResponse('<h3>' + request.user.username + '</h3>')", False),
    ],
)
def test_django_html_output(tmp_path, body, risky):
    imports = (
        "from django.shortcuts import render\nfrom django.template.loader import get_template\n"
        "from django.utils.html import format_html\nfrom django.utils.safestring import mark_safe"
    )
    assert held(tmp_path, django(VIEW.format(imports=imports, body=body), "path('p/<str:key>/', views.page)")) == risky


# -- One route does not guard another ----------------------------------------


@pytest.mark.parametrize("hook,risky", [("@app.get('/check')", True), ("@app.before_request", False)])
def test_python_check_in_another_route(tmp_path, hook, risky):
    code = (
        "import os\nfrom flask import Flask, request, jsonify, abort\napp = Flask(__name__)\n\n"
        + hook
        + "\ndef first():\n    if request.args.get('item') not in ('a', 'b'):\n        abort(400)\n\n"
        "@app.get('/open')\ndef second():\n    os.remove('store/' + request.args.get('item'))\n    return jsonify(ok=1)\n"
    )
    assert held(tmp_path, {"main.py": code}) == risky


@js
@pytest.mark.parametrize(
    "guard,risky",
    [
        ("app.get('/check', (req, res) => { if (!OK.has(req.query.item)) return res.sendStatus(400); res.end(); });", True),
        ("app.use((req, res, next) => { if (!OK.has(req.query.item)) return res.sendStatus(400); next(); });", False),
    ],
)
def test_js_check_in_another_route(tmp_path, guard, risky):
    code = (
        "const express = require('express');\nconst fs = require('fs');\nconst app = express();\n"
        "const OK = new Set(['a', 'b']);\n"
        + guard
        + "\napp.get('/open', (req, res) => {\n  const item = req.query.item;\n  fs.unlinkSync('store/' + item);\n  res.end();\n});\n"
    )
    assert held(tmp_path, {"main.js": code}) == risky


# -- Checks on a value ---------------------------------------------------------


@pytest.mark.parametrize(
    "pattern,whole,closed",
    [
        (r"[a-z0-9_-]{1,20}", True, True),
        (r"(open|closed)", True, True),
        (r"[가-힣 ]+", True, True),
        (r"^[0-9]+\Z", False, True),
        (r"[a-z]+", False, False),
        (r"(open|<.*>)", True, False),
        (r"[^a-z]+", True, False),
        (r".+", True, False),
    ],
)
def test_pattern_is_judged_by_what_it_accepts(pattern, whole, closed):
    assert pattern_excludes(pattern, "<>\"'&", whole) == closed


@pytest.mark.parametrize(
    "check,risky",
    [
        ("if not word or not word.isalnum():\n        return 'x', 400", False),
        ("if len(word) > 9 or not word.isdigit():\n        return 'x', 400", False),
        ("if not (word.isalnum() or len(word) == 3):\n        return 'x', 400", True),
        ("if not word.isalnum() and len(word) > 9:\n        return 'x', 400", True),
        ("if not word.isalnum():\n        print('odd')", True),
        ("if not word.isalnum():\n        return 'x', 400\n    word = request.args.get('other', '')", True),
    ],
)
def test_combined_checks(tmp_path, check, risky):
    code = (
        "from flask import Flask, request\napp = Flask(__name__)\n\n@app.get('/')\ndef show():\n"
        "    word = request.args.get('word', '')\n    " + check + "\n    return '<h3>' + word + '</h3>'\n"
    )
    assert held(tmp_path, {"main.py": code}) == risky


# -- Values and objects across JavaScript files ---------------------------------

HEAD = "const express = require('express');\nconst app = express();\nconst part = require('./part');\n"
CLASS = "const outside = require('outside-kit');\nclass Box { %swipe(name) { return outside.run(name); } }\n"


@js
@pytest.mark.parametrize(
    "callback,risky",
    [
        ("(word) => { res.status(201).send('<b>' + word + '</b>'); }", True),
        ("(word) => { const next = word; return res.redirect(next); }", True),
        ("move", True),
        ("(word) => res.json({ word })", False),
        ("(word) => { res.status(201).send({ word }); }", False),
    ],
)
def test_promise_callbacks(tmp_path, callback, risky):
    route = (
        "app.get('/', (req, res) => {\n  const move = (to) => { res.redirect(to); };\n  part.work(req.query.word).then("
        + callback
        + ");\n});\n"
    )
    files = {"main.js": HEAD + route, "part.js": "exports.work = async (word) => String(word);\n"}
    assert held(tmp_path, files) == risky


@js
@pytest.mark.parametrize(
    "setup,receiver,part",
    [
        ("", "part.Box", CLASS % "static " + "module.exports = { Box };\n"),
        ("const box = part.open();\n", "box", CLASS % "" + "exports.open = () => {\n  const made = new Box();\n  return made;\n};\n"),
        ("const box = require('./part').open();\n", "box", CLASS % "" + "exports.open = () => new Box();\n"),
        ("", "part.tools", "const outside = require('outside-kit');\nexports.tools = { wipe(n) { return outside.run(n); } };\n"),
        ("", "require('./part')", "const outside = require('outside-kit');\nexports.wipe = (n) => outside.run(n);\n"),
    ],
    ids=["static", "factory", "inline-factory", "nested", "inline"],
)
def test_imported_objects_keep_review(tmp_path, setup, receiver, part):
    route = f"app.get('/', (req, res) => {{ res.json({{ r: {receiver}.wipe(req.query.name) }}); }});\n"
    assert held(tmp_path, {"main.js": HEAD + setup + route, "part.js": part})


@js
@pytest.mark.parametrize("field", ["constructor() { this.box = new part.Box(); }", "box = new part.Box();"])
def test_object_held_by_a_controller(tmp_path, field):
    code = (
        "class Desk {\n  " + field + "\n  show = (req, res) => { res.json({ r: this.box.wipe(req.query.name) }); };\n}\n"
        "const desk = new Desk();\napp.get('/', desk.show);\n"
    )
    assert held(tmp_path, {"main.js": HEAD + code, "part.js": CLASS % "" + "module.exports = { Box };\n"})


@js
@pytest.mark.parametrize(
    "extra,risky",
    [("", False), ("put(v) { this.words.a = v; }", True), ("all() { return this.words; }", True)],
)
def test_constant_table_of_a_class(tmp_path, extra, risky):
    part = (
        "class Words {\n  constructor() { this.words = { a: 'one' }; this.size = 3; }\n  "
        + extra
        + "\n  find(key) { return this.words[key] ?? 'none'; }\n}\nmodule.exports = { Words };\n"
    )
    route = "const words = new part.Words();\napp.get('/', (req, res) => { res.json({ r: words.find(req.query.key) }); });\n"
    assert held(tmp_path, {"main.js": HEAD + route, "part.js": part}) == risky


@js
@pytest.mark.parametrize("where,risky", [("{ title: String(v) }", False), ("v", True), ("{ title: v }", True)])
def test_prisma_count(tmp_path, where, risky):
    part = (
        "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
        "exports.total = async (v) => prisma.memo.count({ where: " + where + " });\n"
    )
    route = "app.get('/', async (req, res) => { res.json({ n: await part.total(req.query.title) }); });\n"
    assert held(tmp_path, {"main.js": HEAD + route, "part.js": part}) == risky


# -- Confirmed paths -------------------------------------------------------------


def confirmed(report):
    return [
        (f.rule_id, f.location.line)
        for f in report.findings
        if f.confidence == "confirmed" and "요청" in (f.evidence or "")
    ]


@js
@pytest.mark.parametrize(
    "body,rule",
    [
        ("fetch('https://' + req.query.host + '/x');", "KISA-JS-INPUT-12"),
        ("fetch('https://fixed.example/' + req.query.host);", None),
        ("fetch(`https://${NAME}/${req.query.host}`);", None),
        ("fetch(NAME + '/' + req.query.host);", None),
        ("res.redirect(req.query.to);", "KISA-JS-INPUT-07"),
        ("if (req.query.to) { res.redirect(req.query.to); } else { res.end(); }", "KISA-JS-INPUT-07"),
        ("if (!ok(req.query.to)) return res.end(); res.redirect(req.query.to);", None),
        ("cp.exec('ls ' + req.query.dir);", "KISA-JS-INPUT-05"),
    ],
)
def test_confirmed_paths_need_every_step(body, rule):
    code = (
        "const express = require('express');\nvar cp = require('child_process');\nconst app = express();\n"
        "const NAME = 'fixed.example';\napp.get('/', (req, res) => {\n  " + body + "\n});\n"
    )
    assert [r for r, _ in confirmed(scan_code(code, filename="main.js"))] == ([rule] if rule else [])


@js
@pytest.mark.parametrize(
    "layer,seen",
    [
        ("app.use(session({ secret: process.env.KEY, cookie: { secure: true } }));", True),
        ("app.use((req, res, next) => { if (!req.user) return res.sendStatus(401); next(); });", True),
        ("app.use((req, res, next) => { req.query.to = '/'; next(); });", False),
        ("app.use(require('unknown-kit')());", False),
    ],
)
def test_layers_before_a_route(tmp_path, layer, seen):
    code = (
        "const express = require('express');\nconst session = require('express-session');\nconst app = express();\n"
        + layer
        + "\napp.get('/', (req, res) => { res.redirect(req.query.to); });\n"
    )
    (tmp_path / "main.js").write_text(code, encoding="utf8")
    assert bool(confirmed(scan_path(tmp_path))) == seen


@js
def test_confirmed_path_does_not_lower_a_blocking_rule():
    code = (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/', (req, res) => { const n = eval(req.query.n); res.json({ n }); });\n"
    )
    [found] = [f for f in scan_code(code, filename="main.js").findings if "INPUT-02" in f.rule_id or "API-02" in f.rule_id]
    assert (found.decision.value, found.severity.value, found.confidence) == ("block", "critical", "confirmed")

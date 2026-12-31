"""Paired controls for 0.20.0. Every accepted shape has a risky twin. Fixtures are inert source text."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages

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


# -- A request that the handler takes apart ----------------------------------

APP = "import express from 'express';\nimport { leave } from './pages/leave';\nconst app = express();\napp.get('/leave', leave);\napp.listen(8080);\n"
TAKES = {
    "whole": ("req", "req.query.next"),
    "field": ("{ query }", "query.next"),
    "renamed": ("{ query: q }", "q.next"),
    "nested": ("{ query: { next: first } }", "first"),
    "default": ("{ query = {} }", "query.next"),
}
CHECKS = {
    "set": ("const PAGES = new Set(['/menu', '/help']);\nexport const known = (page) => PAGES.has(page);\n", False),
    "list": ("const PAGES = ['/menu', '/help'];\nexport function known (page) {\n  return PAGES.some((p) => p === page);\n}\n", False),
    "local": ("export const known = (page) => page.startsWith('/') && !page.startsWith('//');\n", False),
    "host": ("const HOSTS = ['pay.example.org'];\nexport const known = (page) => {\n  const host = new URL(page).hostname;\n  return HOSTS.includes(host);\n};\n", False),
    "part": ("const PAGES = ['/menu'];\nexport const known = (page) => PAGES.some((p) => page.includes(p));\n", True),
    "prefix": ("export const known = (page) => page.startsWith('https://pay.example.org');\n", True),
    "pattern": ("export const known = (page) => /pay\\.example/.test(page);\n", True),
    "suffix": ("export const known = (page) => new URL(page).hostname.endsWith('example.org');\n", True),
    "grows": ("const PAGES = ['/menu'];\nexport const learn = (page) => { PAGES.push(page); };\nexport const known = (page) => PAGES.includes(page);\n", True),
    "runs": ("import { exec } from 'node:child_process';\nconst PAGES = ['/menu'];\nexport const known = (page) => {\n  exec('touch ' + page);\n  return PAGES.includes(page);\n};\n", True),
    "hands": ("import { note } from './note';\nconst PAGES = ['/menu'];\nexport const known = (page) => {\n  note(page);\n  return PAGES.includes(page);\n};\n", True),
    "asks": ("import { ask } from './ask';\nexport const known = (page) => ask(page);\n", True),
}


def leave(take, use, act="res.redirect(page)", load="import { known } from '../rules';", call="known"):
    return (
        f"{load}\nimport path from 'node:path';\nexport const leave = ({take}, res) => {{\n  const page = {use};\n"
        f"  if (!{call}(page)) {{\n    return res.status(404).end();\n  }}\n  {act};\n}};\n"
    )


@js
@pytest.mark.parametrize("take,check", [("whole", c) for c in CHECKS] + [(t, c) for t in TAKES if t != "whole" for c in ("set", "part")])
def test_only_an_exact_check_settles_a_redirect(tmp_path, take, check):
    rules, risky = CHECKS[check]
    files = {"server.js": APP, "pages/leave.js": leave(*TAKES[take]), "rules.js": rules}
    assert held(tmp_path, files) == risky


@js
@pytest.mark.parametrize("take", TAKES)
@pytest.mark.parametrize("act", ["res.sendFile(path.join('/srv/docs', page))", "fetch('http://' + page).then(() => res.end())"])
def test_a_request_taken_apart_still_reaches_files_and_addresses(tmp_path, take, act):
    files = {"server.js": APP, "pages/leave.js": leave(*TAKES[take], act), "rules.js": CHECKS["part"][0]}
    assert held(tmp_path, files)


@js
@pytest.mark.parametrize("check", ["set", "part"])
def test_a_namespace_import_names_the_same_functions(tmp_path, check):
    rules, risky = CHECKS[check]
    page = leave(*TAKES["whole"], load="import * as rules from '../rules';", call="rules.known")
    assert held(tmp_path, {"server.js": APP, "pages/leave.js": page, "rules.js": rules}) == risky


@js
@pytest.mark.parametrize(
    "helper,risky",
    [
        ("res.sendFile(path.resolve('manuals', name));", True),
        ("res.json({ size: name.length });", False),
    ],
)
def test_a_value_is_followed_into_a_function_of_the_same_file(tmp_path, helper, risky):
    page = (
        "import path from 'node:path';\nexport function manual () {\n  return ({ params }, res) => {\n"
        "    const name = params.name;\n    if (!name.includes('/')) { give(name, res); } else { res.status(403).end(); }\n  };\n"
        "  function give (name, res) {\n    " + helper + "\n  }\n}\n"
    )
    app = "import express from 'express';\nimport { manual } from './pages/manual';\nconst app = express();\napp.get('/m/:name', manual());\napp.listen(8080);\n"
    assert held(tmp_path, {"server.js": app, "pages/manual.js": page}) == risky


@js
def test_a_component_with_similar_properties_is_not_a_handler(tmp_path):
    view = "import { useRouter } from './router';\nexport const Card = ({ body, params }, ref) => {\n  const router = useRouter();\n  router.redirect(params.next);\n  return body;\n};\n"
    assert not held(tmp_path, {"card.js": view, "router.js": "export const useRouter = () => ({ redirect: () => 1 });\n"})


# -- Findings that a file settles itself -------------------------------------

FIXED = {"KISA-JS-INPUT-07", "KISA-JS-INPUT-12", "GOV-SOURCE-REDIRECT", "GOV-SOURCE-OUTBOUND"}
STOP = "return res.status(404).end();"
GO = "res.redirect(req.query.page);"


def raised(top, body):
    code = (
        "const express = require('express');\nconst app = express();\n" + top + "\napp.get('/x', async (req, res) => {\n  "
        + body + "\n});\napp.listen(8080);\n"
    )
    return bool(FIXED & {f.rule_id for f in scan_code(code, filename="app.js").findings})


@js
@pytest.mark.parametrize(
    "top,body,risky",
    [
        ("const P = ['/menu', '/help'];", f"if (!P.includes(req.query.page)) {STOP}\n  {GO}", False),
        ("const P = new Set(['/menu']);", f"if (P.has(req.query.page)) {{ {GO} }} else {{ {STOP} }}", False),
        ("", f"if (req.query.page !== '/menu' && req.query.page !== '/help') {STOP}\n  {GO}", False),
        ("const P = ['/menu'];", f"if (P.includes(req.query.page)) {STOP}\n  {GO}", True),
        ("const P = ['/menu'];", f"if (!P.includes(req.query.page) && !req.query.any) {STOP}\n  {GO}", True),
        ("const P = ['/menu'];", f"if (!P.includes(req.query.page)) console.log('no');\n  {GO}", True),
        ("const P = ['/menu'];", f"if (!P.includes(req.query.other)) {STOP}\n  {GO}", True),
        ("const P = ['/menu'];", f"if (!P.includes(req.query.page)) {STOP}\n  req.query = req.body;\n  {GO}", True),
        ("const P = ['/menu'];", f"const P = req.query.list;\n  if (!P.includes(req.query.page)) {STOP}\n  {GO}", True),
        ("const P = ['/menu'];\nconst Q = P;\napp.post('/p', (req, res) => { Q.push(req.body.p); res.end(); });",
         f"if (!P.includes(req.query.page)) {STOP}\n  {GO}", True),
        ("let P = ['/menu'];\napp.post('/p', (req, res) => { P = req.body.p; res.end(); });",
         f"if (!P.includes(req.query.page)) {STOP}\n  {GO}", True),
        ("const P = '/menu,/help';", f"if (!P.includes(req.query.page)) {STOP}\n  {GO}", True),
    ],
)  # fmt: skip
def test_a_redirect_is_settled_only_by_fixed_text(top, body, risky):
    assert raised(top, body) == risky


NUMBER = "const id = Number(req.query.id);\n  "


@js
@pytest.mark.parametrize(
    "top,body,risky",
    [
        ("", NUMBER + "await fetch(`https://stock.example.org/items/${id}`);", False),
        ("const API = 'https://stock.example.org/items/';", NUMBER + "await fetch(API + id);", False),
        ("", "const w = encodeURIComponent(req.query.w);\n  await fetch(`https://stock.example.org/find?w=${w}`);", False),
        ("", "await fetch(`https://stock.example.org/find?w=${encodeURIComponent(req.query.w)}&n=5`);", False),
        ("const encodeURIComponent = (x) => x;",
         "await fetch(`https://stock.example.org/find?w=${encodeURIComponent(req.query.w)}`);", True),
        ("", "await fetch(`https://stock.example.org/${encodeURIComponent(req.query.w)}`);", True),
        ("", "await fetch(`https://stock.example.org/items/${req.query.id}`);", True),
        ("", NUMBER + "await fetch(`https://stock.example.org${id}`);", True),
        ("", NUMBER + "await fetch(`https://${req.query.h}/items/${id}`);", True),
        ("", "let id = Number(req.query.id);\n  id = req.query.id;\n  await fetch(`https://stock.example.org/items/${id}`);", True),
        ("const Number = (x) => x;", NUMBER + "await fetch(`https://stock.example.org/items/${id}`);", True),
        ("let API = 'https://stock.example.org/';\napp.post('/p', (req, res) => { API = req.body.p; res.end(); });",
         NUMBER + "await fetch(API + id);", True),
    ],
)  # fmt: skip
def test_a_number_cannot_choose_the_host(top, body, risky):
    assert raised(top, body + "\n  res.end();") == risky


# -- Objects in an application registry --------------------------------------

STORE = "import shutil\n\nclass Store:\n    def drop(self, name):\n        {body}\n\n    def init_app(self, app):\n        app.extensions['store'] = self\n"


@pytest.mark.parametrize("body,risky", [("shutil.rmtree('data/' + name)", True), ("return len(name)", False)])
@pytest.mark.parametrize(
    "setup,use",
    [
        ("app.extensions['store'] = Store()", "app.extensions['store'].drop({v})"),
        ("app.extensions.update(store=Store())", "current_app.extensions['store'].drop({v})"),
        ("app.extensions.setdefault('store', Store())", "table = current_app.extensions\n    table['store'].drop({v})"),
        ("from keys import NAME\napp.extensions[NAME] = Store()", "current_app.extensions['store'].drop({v})"),
        ("Store().init_app(app)", "store = current_app.extensions['store']\n    store.drop({v})"),
    ],
)
def test_an_object_in_the_registry_is_followed(tmp_path, body, risky, setup, use):
    use = use.format(v="request.args.get('name')")
    files = {
        "web.py": f"from flask import Flask, current_app, jsonify, request\napp = Flask(__name__)\n\n@app.post('/drop')\ndef drop():\n    {use}\n    return jsonify(ok=1)\n",
        "store.py": STORE.format(body=body),
        "boot.py": f"from store import Store\nfrom web import app\n{setup}\n",
        "keys.py": "NAME = 'store'\n",
    }
    assert held(tmp_path, files) == risky


# -- Sample settings ---------------------------------------------------------


@pytest.mark.parametrize(
    "value,sample",
    [
        ("mailbox-server-password", True),
        ("thisisanexamplesecret", True),
        ("9f1c4be07d2a6358c1e0b7a94d6f2358a0c7e1b4", False),
        ("Harbour2031!", False),
    ],
)
def test_only_a_self_evident_sample_is_lowered(value, sample):
    code = f"MAIL_PASSWORD={value}\n"
    rows = scan_code(code, filename=".env.example").findings
    assert rows and all((f.decision.value == "warn") == sample for f in rows)
    assert all(f.decision.value == "block" for f in scan_code(code, filename=".env").findings)

"""Independent synthetic source fixtures, never executed by this suite."""

import pytest

from gvskb.scanner import scan_path
from gvskb.gate import gate_status
from gvskb.scanners._ts_parse import load_languages


def inspect(root, files):
    for path, value in files.items():
        dst = root / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(value, encoding="utf8")
    report = scan_path(root)
    assert not report.engines.failed
    return report


ROUTE = """from flask import request, Flask, jsonify, make_response, Response, render_template_string
from markupsafe import escape, Markup
from logic import adapt
api = Flask(__name__)
@api.get('/label')
def label():
    field=request.args.get("label", "")
    """


@pytest.mark.parametrize(
    "stmt,risk",
    [
        ("return '<span>'+field+'</span>'", True),
        ("out='<b>'\n    out+=field\n    return out", True),
        ("if not field: return 'n/a'\n    return '<b>{}</b>'.format(field),200", True),
        ("return make_response('<b>%s</b>' % field)", True),
        ("return Response(''.join(['<i>',adapt(field),'</i>']))", True),
        ("return adapt(field)", True),
        ("return request.args['item']", True),
        ("unsafe=Markup(field)\n    return render_template_string('{{item}}',item=unsafe)", True),
        ("return render_template_string('{{item}}',item=Markup(request.args['x']))", True),
        ("return render_template_string('{{item}}',item=field)", False),
        ("return '<i>'+escape(adapt(field))+'</i>'", False),
        ("return Response(field, mimetype='text/plain')", False),
        ("return str(int(field))", False),
        ("return jsonify(item=field)", False),
    ],
)
def test_html_context(tmp_path, stmt, risk):
    report = inspect(tmp_path, {"views.py": ROUTE + stmt, "logic.py": "def adapt(label): return label.lower()"})
    assert any(f.rule_id == "KISA-PY-INPUT-04" for f in report.findings) == risk


@pytest.mark.parametrize(
    "stmt",
    [
        "for part in word.split():\n        custom(part)",
        "for i,part in enumerate(word.split()):\n        custom(part)",
        "items=[custom(token) for token in word.split()]",
        "a,b=word.split()\n    custom(b)",
        "with context(word) as obj:\n        custom(obj)",
        "alias=word.strip()\n    custom(alias)",
    ],
)
def test_iteration_keeps_unknown_boundary(tmp_path, stmt):
    report = inspect(
        tmp_path,
        {
            "views.py": ROUTE + "return jsonify(adapt(field))",
            "logic.py": "def adapt(word):\n    " + stmt + "\n    return 1",
        },
    )
    assert gate_status(report)["deployment_hold"]
    assert "logic.py" in gate_status(report)["coverage_gap"]


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize(
    "expression,danger",
    [("String(k).trim()", True), ("k.toLowerCase()", True), ("'/about'", False), ("Number(k)", False)],
)
def test_js_helper_return(tmp_path, expression, danger):
    report = inspect(
        tmp_path,
        {
            "api.js": "import clean from './tools';router.get('/view',(input,reply)=>{const choice=clean(input.query.page);reply.redirect(choice)})",
            "tools.js": "export default function clean(k){return " + expression + "}",
        },
    )
    assert any("REDIRECT" in f.rule_id or f.rule_id == "KISA-JS-INPUT-07" for f in report.findings) == danger


def test_activation_python_file_always_scanned(tmp_path):
    r = inspect(
        tmp_path,
        {
            "web.py": "pass",
            ".venv/pyvenv.cfg": "home = /opt/py\n",
            ".venv/bin/activate_this.py": "# virtualenv\nprint(42)\n",
        },
    )
    assert any("activate_this.py" in s for s in r.scanned_files)


@pytest.mark.parametrize(
    "statement,ok",
    [
        ("try:\n        x=int(arg)\n    except ValueError:\n        x=0\n    return x", True),
        ("try:\n        return call(arg)\n    except ValueError:\n        return 0", False),
        ("return {'data':arg.strip(),'n':len(arg)}", True),
        ("return {'data':remote(arg)}", False),
        ("return re.fullmatch('[a-z]+',arg) is not None", True),
        ("return json.loads(arg)", True),
        ("return datetime.strptime(arg,'%Y-%m-%d')", True),
        ("try:\n        return 0\n    finally:\n        log_unknown(arg)", False),
    ],
)
def test_python_branches(tmp_path, statement, ok):
    r = inspect(
        tmp_path,
        {
            "web.py": ROUTE + "return jsonify(adapt(field))",
            "logic.py": "import json, re\nfrom datetime import datetime\ndef adapt(arg):\n    " + statement,
        },
    )
    assert (gate_status(r)["verdict"] == "approved") == ok


@pytest.mark.parametrize(
    "expression,ok",
    [
        ("[tuple(item) for item in records]", True),
        ("[list(item) for item in records if len(item)]", True),
        ("[list(item) for item in records if other(item)]", False),
        ("[transform(item) for item in records]", False),
        ("[list(item) for item in other(records)]", False),
        ("[list(key) for key in records], other(key)", False),
    ],
)
def test_bound_result_scope(tmp_path, expression, ok):
    helper = """import sqlite3
LOOKUP = 'SELECT category FROM books WHERE isbn = ?'
def adapt(key):
    with sqlite3.connect('local.sqlite') as db:
        records = db.execute(LOOKUP, (key,)).fetchall()
    return """
    r = inspect(tmp_path, {"web.py": ROUTE + "return jsonify(adapt(field))", "logic.py": helper + expression})
    assert (gate_status(r)["verdict"] == "approved") == ok


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize(
    "statement,ok",
    [
        ("if (p.length>20) return ''; return {tag:p.trim()}", True),
        ("if (p.length>20) return ''; return {tag:unknown(p)}", False),
        ("try{return JSON.parse(p)}catch(err){return null}", True),
        ("try{return JSON.parse(p)}catch(err){return unknown(p)}", False),
        ("return catalog.filter(x=>x.key===p).map(x=>x.key)", True),
        ("return catalog.filter(x=>unknown(p)).map(x=>x.key)", False),
        ("return names[p] ?? 'default'", True),
    ],
)
def test_js_branches(tmp_path, statement, ok):
    r = inspect(
        tmp_path,
        {
            "api.js": "import get from './data';router.get('/records',(req,res)=>res.json(get(req.query.key)))",
            "data.js": "const names={open:'new'};const catalog=[{key:'x'}];export default function pick(p){"
            + statement
            + "}",
        },
    )
    assert (gate_status(r)["verdict"] == "approved") == ok


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize(
    "stmt,rule",
    [
        ("const store='sessionToken';localStorage.setItem(store,data.value)", "BROWSER-TOKEN"),
        ("const dest=sessionStorage.getItem('destination');link.href=dest", "CONTEXT"),
        ("const cond={email:req.body.email};users.findOne(cond)", "SCALAR-QUERY"),
        ("const output={name:user.name,passwordHash:user.hash};res.json(output)", "ACCOUNT-OUTPUT"),
        ("const filter={$where:'field '+req.query.expr};users.find(filter)", "QUERY"),
        ("req.session.user_id=actor.id", "SESSION-ID"),
        ("const verificationCode=Math.random()", "WEAK-TOKEN"),
    ],
)
def test_named_values(tmp_path, stmt, rule):
    r = inspect(
        tmp_path, {"web.js": "const session=require('express-session'); app.post('/save',(req,res)=>{" + stmt + "})"}
    )
    assert any(x.rule_id == "GOV-SOURCE-" + rule for x in r.findings)


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize(
    "stmt,flag",
    [
        (
            "if(!enabled)return; const key=String(req.params.code).trim();db.query('select title from a where id='+key)",
            True,
        ),
        ("const key=req.header('key');db.query('select title from a where id='+key)", True),
        ("if(!valid(req.params.code))return;db.query('select '+req.params.code)", False),
        ("const key=Number(req.params.code);db.query('select '+key)", False),
        ("const key=String(req.params.code);db.query('select * from a where key=?',[key])", False),
    ],
)
def test_direct_proof_with_conversion(tmp_path, stmt, flag):
    r = inspect(tmp_path, {"web.js": "app.post('/save',(req,res)=>{" + stmt + "})"})
    assert (
        any(
            x.rule_id == "KISA-JS-INPUT-01" and x.confidence == "confirmed" and "요청" in x.evidence for x in r.findings
        )
        == flag
    )


@pytest.mark.parametrize(
    "tail,safe",
    [
        ("finally:\n        handle.close()", True),
        ("finally:\n        other.close()", False),
        ("finally:\n        if ok: handle.close()", False),
        ("finally:\n        handle=other\n        handle.close()", False),
    ],
)
def test_finally_closes_same_connection(tmp_path, tail, safe):
    r = inspect(
        tmp_path,
        {
            "web.py": "import sqlite3\ndef load():\n    handle=sqlite3.connect('tmp.db')\n    try:\n        return 3\n    "
            + tail
        },
    )
    assert any(x.rule_id == "KISA-PY-CODE-02" for x in r.findings) != safe


@pytest.mark.parametrize("target,flag", [("app", False), ("another", True)])
def test_csrf_protection_belongs_to_route_app(tmp_path, target, flag):
    r = inspect(
        tmp_path,
        {
            "app.py": "from flask import Flask,session\nfrom flask_wtf.csrf import CSRFProtect\napp=Flask('a')\nanother=Flask('b')\nshield=CSRFProtect()\nshield.init_app("
            + target
            + ")\n@app.post('/change')\ndef change():\n db.save(session['user_id'])"
        },
    )
    assert any(x.rule_id == "GOV-SOURCE-INPUT-11" for x in r.findings) == flag


@pytest.mark.parametrize(
    "code,rule,risk",
    [
        ("otp=random.choice(digits)", "WEAK-TOKEN", True),
        ("verification_code=random.randint(1,999)", "WEAK-TOKEN", True),
        ("otp=secrets.choice(digits)", "WEAK-TOKEN", False),
        ("bundle=zipfile.ZipFile(file)\n    bundle.extractall(folder,members=['notes.txt'])", "ARCHIVE-OUTPUT", False),
        ("bundle=zipfile.ZipFile(file)\n    bundle.extractall(folder,members=[item])", "ARCHIVE-OUTPUT", True),
        ("info={'password_hash':user.digest}\n    return jsonify(info)", "ACCOUNT-OUTPUT", True),
    ],
)
def test_python_flag_pairs(tmp_path, code, rule, risk):
    r = inspect(tmp_path, {"view.py": "def process():\n    " + code})
    expected = {"GOV-SOURCE-" + rule}
    if rule == "WEAK-TOKEN":
        expected.update({"KISA-PY-SEC-08", "GOV-SOURCE-SEC-08"})
    assert any(x.rule_id in expected for x in r.findings) == risk


@pytest.mark.parametrize(
    "expr,flag", [("escape_filter_chars(request.args['id'])", False), ("request.args['id']", True)]
)
def test_ldap_variable(tmp_path, expr, flag):
    r = inspect(
        tmp_path,
        {
            "view.py": "from flask import request\nfrom ldap.filter import escape_filter_chars\ndef view():\n    key="
            + expr
            + "\n    connection.search('dc=x','(uid='+key+')')"
        },
    )
    assert any(x.rule_id.endswith("INPUT-10") for x in r.findings) == flag


@pytest.mark.parametrize(
    "path,text",
    [
        ("job.go", "package worker"),
        ("main.rs", "fn main(){}"),
        ("root.py", "from flask import Flask\napp=Flask(__name__)\napp.run(debug=True)"),
    ],
)
def test_console_keeps_json(tmp_path, path, text):
    from gvskb.gate import action_message

    gate = gate_status(inspect(tmp_path, {"base.py": "pass", path: text}))
    original = gate.copy()
    message = action_message(gate)
    assert gate == original and gate["reason"] and gate["deployment_reason"]
    assert message.count("검토 이유 — ") == 1
    if path.endswith(".py"):
        assert "근거 확인" in message
    else:
        assert message.count("기관 허용 개발 언어는") == 1
        assert all("기관 허용 개발 언어는" in gate[k] for k in ("reason", "deployment_reason"))

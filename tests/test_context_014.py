"""Paired controls: do not promote a pattern to a flow, or trust an unsafe lookalike."""

import pytest
from gvskb.scanner import scan_code
from gvskb.scanners._ts_parse import load_languages

js = pytest.mark.skipif(not load_languages(), reason="optional JS parser")


def check(text, path):
    report = scan_code(text, filename=path)
    assert not report.engines.failed
    return report.findings


@pytest.mark.parametrize(
    "value,safe",
    [
        ('"$(cat /run/config/service)"', True),
        ('"$(cat "$CONFIG_FILE")"', True),
        ('"$(aws secretsmanager get-secret-value --secret-id svc)"', True),
        ('"\x60vault kv get service\x60"', True),
        ('"$SERVICE_CREDENTIAL"', True),
        ('"\x24{SERVICE_CREDENTIAL}"', True),
        ('"$(echo DemoWrongChoice348)"', False),
        ('"\x24{PRIVATE:-DemoWrongChoice348}"', False),
        ("'$(cat /run/config/literal)'", False),
        ('"$(cat $SECRET_FILE);DemoWrongChoice348"', False),
        ('"$(cat \x24{NAME:-DemoWrongChoice348})"', False),
        ('"DemoWrongChoice348"', False),
    ],
)
@pytest.mark.parametrize("path", ["run.sh", "activate"])
def test_shell_value(path, value, safe):
    rows = check("#!/usr/bin/env bash\nexport API_TOKEN=" + value + "\n", path)
    assert any(f.rule_id == "GOV-SECRET-APIKEY-001" for f in rows) != safe
    assert not any("DemoWrongChoice348" in f.evidence for f in rows)


def test_no_command_substitution_in_python():
    assert any(f.rule_id == "GOV-SECRET-APIKEY-001" for f in check('API_TOKEN="$(cat /run/config/service)"', "site.py"))


@pytest.mark.parametrize(
    "first,expected",
    [
        ("PAGE", False),
        ("'<p>{{x}}</p>'", False),
        ("'<p>{{x|safe}}</p>'", True),
        ("request.args['t']", True),
        ("PAGE+request.args['t']", True),
    ],
)
def test_first_argument_only(first, expected):
    rows = check(
        "from flask import request,render_template_string\nPAGE='<b>{{x}}</b>'\ndef page():\n return render_template_string("
        + first
        + ", x=request.args['q'])",
        "site.py",
    )
    assert any(f.rule_id == "KISA-PY-INPUT-04" for f in rows) == expected


@pytest.mark.parametrize(
    "statement,safe",
    [
        ("return redirect(ROUTES.get(q,'/home'))", True),
        ("return redirect(ROUTES.get(q,q))", False),
        ("return send_file(ROUTES[request.args['id']])", True),
        ("return send_file(request.args['id'])", False),
        ("conn.search('dc=local','(uid='+escape_filter_chars(request.args['name'])+')')", True),
        ("conn.search('dc=local','(uid='+request.args['name']+')')", False),
    ],
)
def test_proven_guards(statement, safe):
    rows = check(
        "from ldap3.utils.conv import escape_filter_chars\nfrom flask import Flask,redirect,request,send_file\napp=Flask(__name__)\nROUTES={'a':'/a'}\n@app.get('/path')\ndef see():\n q=request.args['key']\n "
        + statement,
        "site.py",
    )
    assert any(f.rule_id in {"KISA-PY-INPUT-10", "KISA-PY-INPUT-03", "KISA-PY-INPUT-07"} for f in rows) != safe


@js
@pytest.mark.parametrize("path", ["route.js", "route.ts"])
@pytest.mark.parametrize(
    "stmt,key",
    [
        ("db.query('SELECT label FROM t WHERE k='+input.query.k)", "01"),
        ("const who=input.body.who;\nconst query='SELECT label FROM t WHERE id='+who;\nreturn db.execute(query)", "01"),
        ("const {v:entry}=input.params;\nreturn db.raw('select name from t where id='+entry)", "01"),
        ("return proc.exec('report '+input.body.option)", "05"),
        ("return reply.redirect(input.query.target)", "07"),
        ("return reply.sendFile(input.params.name)", "03"),
    ],
)
def test_show_local_data_path(path, stmt, key):
    rows = check("const proc=require('child_process');\napp.get('/r',(input,reply)=>{\n" + stmt + "\n})", path)
    found = [r for r in rows if r.rule_id == "KISA-JS-INPUT-" + key and r.confidence == "confirmed"]
    assert len(found) == 1
    row = found[0]
    assert "요청 " in row.evidence and "3행 →" in row.evidence and "인수" in row.evidence
    assert "SELECT" not in row.evidence
    assert row.decision.value == "warn"
    if "const " in stmt:
        assert "대입" in row.evidence


@js
@pytest.mark.parametrize(
    "stmt",
    [
        "db.query('select * from t where id=?',[input.body.k])",
        "const k=Number(input.query.k); db.query('select * from t where id='+k)",
        "if(allowed(input.query.target))reply.redirect(input.query.target)",
        "reply.redirect('/reports/'+input.query.id)",
        "reply.sendFile(input.params.name,{root:'/opt/reports'})",
        "let k=input.body.k;k=4;db.query('select * from t where id='+k)",
        "if(typeof input.body.code!=='string')return; return Model.findOne({code:input.body.code})",
    ],
)
def test_no_inflated_confidence(stmt):
    rows = check("router.get('/r',(input,reply)=>{" + stmt + "})", "r.js")
    assert not any(f.confidence == "confirmed" for f in rows)
    assert not any(f.rule_id in {"GOV-NOSQL-INJECTION-001", "GOV-SOURCE-QUERY", "KISA-JS-INPUT-03"} for f in rows)


@js
@pytest.mark.parametrize(
    "stmt,control,key",
    [
        ("reply.render('summary',req.body)", "reply.render('summary',{name:req.body.name})", "VIEW-OPTIONS"),
        ("Account.create({password:req.body.pw})", "Account.create({password:hash(req.body.pw)})", "PLAIN-PASSWORD"),
        ("reply.json({passwordHash:user.passwordHash})", "reply.json({name:user.name})", "ACCOUNT-OUTPUT"),
        ("Doc.findById(req.params.key)", "Doc.findOne({id:req.params.key,owner:req.session.uid})", "RECORD-SCOPE"),
        ("const otp=Date.now()", "const lastUpdated=Date.now()", "WEAK-TOKEN"),
        (
            "const resetToken=crypto.createHash('sha256').update(user.email).digest('hex')",
            "const resetToken=crypto.randomBytes(32)",
            "WEAK-TOKEN",
        ),
        (
            "localStorage.setItem('accessToken',data.token)",
            "localStorage.setItem('language',data.language)",
            "BROWSER-TOKEN",
        ),
        ("link.href=sessionStorage.getItem('back')", "link.textContent=sessionStorage.getItem('back')", "CONTEXT"),
        (
            "if(targetUrl.includes('site.example'))allow()",
            "if(['https://site.example'].includes(targetUrl))allow()",
            "PARTIAL-URL",
        ),
        ("req.session.userId=account.id", "req.session.regenerate(cb);req.session.userId=account.id", "SESSION-ID"),
    ],
)
def test_review_pairs(stmt, control, key):
    for source, expected in [(stmt, True), (control, False)]:
        rows = check(
            "const session=require('express-session');\nrouter.post('/save',(req,reply)=>{" + source + "})", "routes.js"
        )
        assert any(f.rule_id == "GOV-SOURCE-" + key and f.confidence != "confirmed" for f in rows) == expected


@js
@pytest.mark.parametrize(
    "output,risk",
    [
        ("target.innerHTML=body", True),
        ("target.textContent=body", False),
        ("target.innerHTML=purify(body)", False),
        ("target.html(body)", True),
    ],
)
def test_embedded_callback(output, risk):
    rows = check("<script>fetch('/data').then(body=>{" + output + "})</script>", "review.ejs")
    assert any(f.rule_id == "KISA-JS-INPUT-04" for f in rows) == risk


@pytest.mark.parametrize("verb", ["insert_one", "delete_one", "update_one"])
@pytest.mark.parametrize("guard,expected", [("validate_csrf(request.form['csrf'])", False), ("pass", True)])
def test_per_endpoint_csrf(verb, guard, expected):
    code = (
        "from flask import Flask,request,session\napp=Flask(__name__)\n"
        "def other(): validate_csrf(request.form['csrf'])\n"
        "@app.post('/records')\ndef edit():\n " + guard + "\n db.collection." + verb + "({'owner':session['id']})"
    )
    assert any(f.rule_id == "GOV-SOURCE-INPUT-11" for f in check(code, "routes.py")) == expected


@pytest.mark.parametrize(
    "text,key,expected",
    [
        ("archive.extractall(folder)", "ARCHIVE-OUTPUT", True),
        ("archive.extractall(folder,filter='data')", "ARCHIVE-OUTPUT", False),
        ("return jsonify({'password_hash':record.password_hash})", "ACCOUNT-OUTPUT", True),
        ("return jsonify({'handle':record.handle})", "ACCOUNT-OUTPUT", False),
        ("session['uid']=user.id", "SESSION-ID", True),
        ("session.regenerate();session['uid']=user.id", "SESSION-ID", False),
        ("return Entry.query.get(request.args['id'])", "RECORD-SCOPE", True),
        ("return Entry.query.filter_by(owner=session['uid']).first()", "RECORD-SCOPE", False),
    ],
)
def test_python_contexts(text, key, expected):
    code = "from flask import request,session,jsonify\nfrom flask_session import Session\ndef route():\n " + text
    assert any(f.rule_id == "GOV-SOURCE-" + key for f in check(code, "app.py")) == expected


@pytest.mark.parametrize(
    "stmt",
    [
        "PAGE='<b>{{x}}</b>'\ndef view(PAGE):\n return render_template_string(PAGE,x=request.args['x'])",
        "PAGE='<b>{{x}}</b>'\nPAGE=request.args['t']\nrender_template_string(PAGE,x=request.args['x'])",
        "render_template_string('fixed',x=request.args['x']);render_template_string(request.args['t'])",
        "MAP={'x':'/x'}\ncopy=MAP\ncopy['x']=request.args['next']\nredirect(MAP[request.args['x']])",
    ],
)
def test_no_filter_for_shadowing_or_mixed_calls(stmt):
    rows = check("from flask import render_template_string,request,redirect\n" + stmt, "routes.py")
    assert any(f.rule_id in {"KISA-PY-INPUT-04", "KISA-PY-INPUT-07"} for f in rows)


@js
@pytest.mark.parametrize(
    "statement,guarded,key",
    [
        (
            "jwt.verify(req.headers.token,key)",
            "jwt.verify(req.headers.token,key,{algorithms:['RS256']})",
            "JWT-ALGORITHM",
        ),
        ("Accounts.update({password:req.query.pw})", "Accounts.update({password:hash(req.body.pw)})", "CREDENTIAL-URL"),
        (
            "Items.findByIdAndUpdate(req.params.key,changes)",
            "Items.updateOne({key:req.params.key,owner:currentId},changes)",
            "RECORD-SCOPE",
        ),
    ],
)
def test_sensitive_operations(statement, guarded, key):
    for value, want in [(statement, True), (guarded, False)]:
        rows = check("const jwt=require('jsonwebtoken');\napp.post('/save',(req,res)=>{" + value + "})", "src.js")
        assert any(f.rule_id == "GOV-SOURCE-" + key for f in rows) == want


@js
@pytest.mark.parametrize("stmt", ["return res.json(Model.findAll())", "return Model.deleteMany(filter)"])
def test_privileged_route(stmt):
    for guard in ("", "permissionCheck,"):
        rows = check("router.post('/admin/records'," + guard + "(req,res)=>{" + stmt + "})", "route.js")
        assert any(f.rule_id == "GOV-SOURCE-ADMIN-SCOPE" for f in rows) == (not guard)


@pytest.mark.parametrize("guarded", [True, False])
def test_issue_controls(guarded):
    credential = "json.dumps(profile)"
    if guarded:
        credential = "sign(" + credential + ")"
    prefix = "from flask import Flask, jsonify\napp=Flask(__name__)\n@app.post('/credential')\n"
    code = (
        prefix
        + ("@limiter.limit('3/minute')\n" if guarded else "")
        + "def issue():\n response.set_cookie('session',"
        + credential
        + ")\n return jsonify(api_key=secrets.token_hex(32))"
    )
    rows = check(code, "service.py")
    for key in ["KEY-ISSUE", "SESSION-COOKIE"]:
        assert any(f.rule_id == "GOV-SOURCE-" + key for f in rows) == (not guarded)

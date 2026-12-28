"""Independent positive and near-miss controls for source review signals."""
import pytest

from gvskb.mois_table import mois_result_table
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages
from gvskb.scanners.source_review import CHECKS, PREFIX, review_source


PYTHON = [
    ("INPUT-10", "client.search_s(base, scope, f'(cn={request.args.get(\"name\")})')",
     "client.search_s(base, scope, escape_filter_chars(request.args['name']))"),
    ("INPUT-17", "layout = request.args.get('layout')\nreturn layout.format_map(fields)",
     "layout = 'Hi {name}'\nreturn layout.format_map(fields)"),
    ("SEC-05", "db.execute('UPDATE users SET value=?', [request.form['rrn']])",
     "db.execute('UPDATE users SET value=?', [protect(request.form['rrn'])])"),
    ("SEC-08", "return random.getrandbits(128)", "return secrets.randbits(128)"),
    ("SEC-09", "if len(request.form['new_password']) <= 5: raise ValueError()",
     "if len(request.form['new_password']) < 12: raise ValueError()"),
    ("SEC-13", "# login: demo / test123!", "return '# login: demo / test123!'"),
    ("TIME-02", "return make_token(n - 1)", "return make_token(n-1) if n else 0"),
    ("ERR-02", "try: result = parse(data)\nexcept Exception: pass",
     "try: result = parse(data)\nexcept Exception: raise"),
    ("ERR-03", "try: process()\nexcept Exception: raise Exception('failed')",
     "try: process()\nexcept Exception as cause: raise RuntimeError('failed') from cause"),
    ("CODE-01", "found = re.search(pattern, value)\nreturn found.groups()",
     "found = re.search(pattern, value)\nif not found: return []\nreturn found.groups()"),
    ("CODE-03", "stream=open(p)\nstream.close()\nreturn stream.read()",
     "stream=open(p)\nstream.close()\nstream=open(q)\nreturn stream.read()"),
    ("CODE-04", "if n: answer=1\nreturn answer", "answer=0\nif n: answer=1\nreturn answer"),
    ("ENCAP-01", "global latest\nlatest=request.json['user']", "latest=request.json['user']"),
]


@pytest.mark.parametrize("key,bad,good", PYTHON)
def test_python_controls(key, bad, good):
    def findings(body):
        source = "def make_token(n):\n    " + body.replace("\n", "\n    ") + "\n    pass"
        return [f.rule_id for f in review_source(source, "service.py")]
    assert PREFIX + key in findings(bad)
    assert not findings(good)


JS = [
    ("INPUT-11", "api.patch('/p',(r,s)=>{if(r.session.id) users.save(r.body)})",
     "const csrf=require('csurf');const csrfProtection=csrf();api.patch('/p',csrfProtection,(r,s)=>{if(r.session.id) users.save(r.body)})"),
    ("INPUT-15", "if(r.cookies.role==='admin') allow()", "if(r.session.role==='admin') allow()"),
    ("INPUT-17", "util.format(r.body.layout, env)", "util.format('%s',r.body.layout)"),
    ("SEC-05", "sessionStorage.setItem('password',pwd)", "sessionStorage.setItem('lang',pref)"),
    ("SEC-13", "// account: demo / demo1234!", "const msg='// account: demo / demo1234!'"),
    ("SEC-14", "crypto.createHash('sha256').update(rawPassword)", "crypto.createHash('sha256').update(file)"),
    ("SEC-15", "https.get(u,resp=>resp.pipe(fs.createWriteStream('asset.js')).on('close',()=>require('asset.js')))",
     "https.get(u,resp=>resp.pipe(fs.createWriteStream('asset.js')).on('close',()=>verify('asset.js')))"),
    ("SEC-16", "app.post('/auth/signin',(r,s)=>bcrypt.compare(r.body.pw,hash))",
     "const rate=require('express-rate-limit');const loginLimiter=rate();app.post('/auth/signin',loginLimiter,(r,s)=>bcrypt.compare(r.body.pw,hash))"),
    ("TIME-01", "if(fs.existsSync(name)) fs.openSync(name,'r')", "if(fs.existsSync(name)) fs.openSync(other,'r')"),
    ("ERR-03", "try{work()}catch(cause){throw new Error('bad')}",
     "try{work()}catch(cause){throw new Error('bad',{cause})}"),
    ("CODE-01", "function f(){let a=list.find(v=>v.ok);return a.id}",
     "function f(){let a=list.find(v=>v.ok);return a?.id}"),
    ("CODE-02", "function f(){const h=fs.openSync(p,'r');return fs.readFileSync(h)}",
     "function f(){const h=fs.openSync(p,'r');try{read(h)}finally{fs.closeSync(h)}}"),
    ("CODE-03", "function f(db){db.release();db.execute(q)}",
     "function f(db){db.release();db=acquire();db.execute(q)}"),
    ("CODE-04", "let amount;for(const r of rows)amount+=r.value", "let amount=0;for(const r of rows)amount+=r.value"),
    ("ENCAP-01", "let cache;api.put('/p',(r,s)=>{cache=r.body.data})",
     "let cache;api.put('/p',(r,s)=>{const cache=r.body.data})"),
    ("API-01", "dns.reverse(ip,(e,a)=>{if(a[0]===host) next()})",
     "dns.reverse(ip,(e,a)=>{if(a[0]===host) log(a)})"),
    ("API-02", "const bytes=new Buffer(size)", "const bytes=Buffer.alloc(size)"),
]


@pytest.mark.skipif(not load_languages(), reason="optional JS/TS parser unavailable")
@pytest.mark.parametrize("ext", ["js", "ts"])
@pytest.mark.parametrize("key,bad,good", JS)
def test_script_controls(key, bad, good, ext):
    def findings(body):
        return [f.rule_id for f in review_source(body, "service." + ext)]
    assert PREFIX + key in findings(bad)
    assert not findings(good)
    assert not findings("const doc = " + repr(bad) + ";")


def test_login_compound_condition():
    code = "def signin():\n    if account and check_password_hash(digest, request.form['pw']): return True"
    for prefix, expected in [("", True), ("@limiter.limit('3/minute')\n", True), ("from flask_limiter import Limiter\nlimiter=Limiter()\n@limiter.limit('3/minute')\n", False)]:
        report = scan_code(prefix + code, filename="auth.py")
        assert any("CWE-307" in f.cwe for f in report.findings) == expected


def test_expired_handle_not_native_memory(tmp_path):
    (tmp_path / "service.py").write_text("def load(p):\n    h=open(p)\n    h.close()\n    return h.read()")
    report = scan_path(tmp_path)
    row = next(f for f in report.findings if f.rule_id == PREFIX + "CODE-03")
    assert row.cwe == ["CWE-672"] and row.location.line == 4 and row.confidence == "pattern-only"
    guide = {i["id"]: i for i in mois_result_table(report)["items"]}
    assert guide["MOIS-49-CODE-03"]["findings"] == 1
    for key in CHECKS:
        assert PREFIX + key in guide["MOIS-49-" + key]["rules"]


def test_comment_never_copied_to_evidence():
    code = "# 운영 계정: fixture / NeverCopy321!\nprint(1)"
    report = scan_code(code, filename="service.py")
    assert any(f.rule_id == PREFIX + "SEC-13" for f in report.findings)
    assert "NeverCopy321!" not in report.model_dump_json()

@pytest.mark.skipif(not load_languages(), reason="optional JS/TS parser unavailable")
@pytest.mark.parametrize("extra", [
    "other.use(csrfProtection);", "api.use('/unrelated',csrfProtection);",
    "// api.use(csrfProtection);\n", "const label='csrfProtection';",
])
def test_unrelated_protection_does_not_hide_handler(extra):
    route = "api.post('/user',(ctx: Request,res: Response)=>{if(ctx.session.uid) users.update(ctx.body)})"
    assert any(f.rule_id == PREFIX + "INPUT-11" for f in review_source(extra + route, "api.ts"))
    assert not list(review_source("const csrf=require('csurf');const csrfProtection=csrf();api.use(csrfProtection);" + route, "api.ts"))


def test_parser_loss_is_visible(tmp_path, monkeypatch):
    from gvskb.scanners import js_source_review
    from gvskb.gate import gate_status
    monkeypatch.setattr(js_source_review, "parse", lambda *args: None)
    (tmp_path / "service.ts").write_text("const data: Buffer = Buffer.alloc(24)")
    report = scan_path(tmp_path)
    assert not gate_status(report)["complete"]
    assert any(s.engine == "js-source-review" for s in report.engines.analysis_skips)

def test_default_credential_control_with_and_without_throttling():
    # Keep testing the original P22 negative for default credentials. A password
    # hash check alone supplies no evidence that repeated attempts are limited.
    from pathlib import Path
    folder = Path(__file__).resolve().parents[1] / "eval_corpus/projects/l_remote_unauth_2026/n_py"
    protected = (folder / "P22_default_credentials.py").read_text(encoding="utf8")
    original = "\n".join(line for line in protected.splitlines() if not line.startswith(
        ("from flask_limiter", "limiter =", "@limiter.limit")))
    for source, expected in [(original, True), (protected, False)]:
        report = scan_code(source, filename="login.py")
        ids = {f.rule_id for f in report.findings}
        assert "GOV-AUTH-DEFAULT-CREDENTIALS-001" not in ids
        assert ("GOV-PY-LOGIN-LIMIT" in ids) == expected

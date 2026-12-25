"""Paired positive and adverse controls for limited-scope review signals."""
import pytest
from gvskb.scanner import scan_code


def signals(code, name="app.js"):
    return {x.rule_id: x for x in scan_code(code, filename=name).findings}


def test_sql_boundary_is_only_a_review_hint():
    rule = "GOV-SQL-INJECTION-001"
    row = signals('String sql = "select name from people where name = " + term;', "Example.java")[rule]
    assert row.confidence == "pattern-only" and row.decision.value == "warn"
    assert "people" not in row.evidence
    for text in ['String sql = "SELECT id FROM x WHERE id=?";',
                 '/* String sql = "SELECT * FROM x WHERE id=" + id; */',
                 'String sql = "SELECT id FROM x " + "WHERE id=?";',
                 'String msg = "not a query" + term;']:
        assert rule not in signals(text, "Example.java")


@pytest.mark.parametrize("statement", [
    "frame.srcdoc = location.hash;",
    "$('#memo').append('<b>' + location.hash);",
    "jQuery('#memo').before(location.hash);",
    "$('#memo').after(location.hash);",
])
def test_dynamic_html_and_safe_counterparts(statement):
    assert "KISA-JS-INPUT-04" in signals(statement)
    assert "KISA-JS-INPUT-04" not in signals(statement.replace("location.hash", "'fixed'"))
    assert "KISA-JS-INPUT-04" not in signals(statement.replace("location.hash", "DOMPurify.sanitize(location.hash)"))
    assert "KISA-JS-INPUT-04" not in signals("// " + statement)


def test_manual_review_does_not_raise_unknown_values_to_confirmed():
    assert signals("frame.srcdoc = item.note;")["KISA-JS-INPUT-04"].confidence != "confirmed"
    assert "GOV-JS-NAVIGATION" in signals("location.href = next;")
    assert "GOV-JS-NAVIGATION" not in signals("location.href = '/home';")
    assert "GOV-JS-STATIC-ROOT" in signals("app.use(express.static(__dirname));")
    assert "GOV-JS-STATIC-ROOT" not in signals("app.use(express.static(publicDir));")
    assert "GOV-JS-STATIC-ROOT" not in signals("/* app.use(express.static(__dirname)); */")


def test_append_text_and_message_checks():
    assert "KISA-JS-INPUT-04" not in signals("element.append(location.hash);")
    assert "GOV-JS-MESSAGE-ORIGIN" not in signals(
        "window.addEventListener('message', e => { if(e.origin !== 'https://example.org'){return;} draw(e.data); });")
    assert "GOV-JS-MESSAGE-ORIGIN" in signals(
        "window.addEventListener('message', e => { if(busy){return;} draw(e.data); });")
    assert "GOV-JS-MESSAGE-ORIGIN" in signals(
        "window.addEventListener('message', e => { /* if(e.origin !== 'https://example.org') return; */ draw(e.data); });")


@pytest.mark.parametrize("source,rule,safe", [
    ("app.config['WTF_CSRF_ENABLED']=False", "GOV-PY-CSRF-DISABLED", "app.config['WTF_CSRF_ENABLED']=True"),
    ("def get():\n    n=request.args.get('region')\n    return db.query('SELECT * FROM logs WHERE tenant_id=?', (n,))",
     "GOV-PY-OBJECT-SCOPE", "def get():\n    n=session['tenant']\n    return db.query('SELECT * FROM logs WHERE tenant_id=?', (n,))"),
    ("def get():\n    n=request.args['id']\n    return db.query('SELECT x FROM files WHERE id=?', (n,))",
     "GOV-PY-OBJECT-SCOPE", "def get():\n    n=request.args['id']\n    return db.query('SELECT x FROM files WHERE id=? AND owner_id=?', (n,session['user']))"),
    ("def patch():\n    values=request.get_json()\n    for key, val in values.items():\n        setattr(obj,key,val)",
     "GOV-PY-UNFILTERED-FIELDS", "def patch():\n    values=request.get_json()\n    for key,val in values.items():\n        if key in allowed:\n            setattr(obj,key,val)"),
])
def test_python_scope_hints(source, rule, safe):
    hit = signals(source, "views.py")[rule]
    assert hit.confidence != "confirmed"
    assert rule not in signals(safe, "views.py")
    assert rule not in signals(repr(source), "views.py")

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

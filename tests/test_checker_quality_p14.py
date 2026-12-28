"""Paired regression controls for source locations, review boundaries and repeated scans."""
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from gvskb.scanner import scan_code
from gvskb.scanners import _ts_parse
from gvskb.scanners.html_sink_context import sanitizer_name_ok, use_file


def test_line_index_is_one_based_at_utf8_and_crlf_boundaries():
    row = _ts_parse.LineIndex("한글\r\n\n끝".encode())
    assert [row(SimpleNamespace(start_byte=i)) for i in (0, 6, 7, 8, 9, 12)] == [1, 1, 1, 2, 3, 3]


@pytest.mark.skipif(not _ts_parse.load_languages(), reason="optional JS parser")
def test_large_module_repeated_collection_survives_in_subprocess():
    # A native parser crash must fail one test, not terminate the whole runner.
    script = r"""
import gc
from gvskb.scanners.js_module_trace import summarize
for k in range(4):
    text = "export function render(out, rows) {\r\n" + "".join(
        f'const v{i} = "한글 {k}";\r\nout.innerHTML = rows[{i}].title;\r\n' for i in range(650)
    ) + "}"
    summary = summarize(text, "render.js")
    rows = [op[1] for op in summary.bodies["render"][1] if op[0] == "sink"]
    assert rows == list(range(3, 1302, 2))
    del summary
    gc.collect()
"""
    src = Path(__file__).resolve().parents[1] / "src"
    proc = subprocess.run([sys.executable, "-X", "faulthandler", "-c", script],
                          env=dict(os.environ, PYTHONPATH=str(src), PYTHONUTF8="1"),
                          capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")


def test_sanitizer_binding_never_leaks_between_files():
    def accepted():
        return sanitizer_name_ok("DOMPurify.sanitize", set(), set(), None)

    with use_file("view.js", "out.innerHTML=DOMPurify.sanitize(value);"):
        assert accepted()
        with use_file("view.js", "const DOMPurify = userDefined;"):
            assert not accepted()
        assert accepted()


@pytest.mark.parametrize("example, rule, real", [
    ('"app.use(express.static(__dirname))"', "GOV-JS-STATIC-ROOT", "app.use(express.static(__dirname));"),
    ('"location.href=next"', "GOV-JS-NAVIGATION", "location.href=next;"),
    ('"catch {}"', "KISA-JS-ERR-03", "try { work(); } catch {}"),
    ("""'addEventListener("message", e=>{ draw(e.data) })'""", "GOV-JS-MESSAGE-ORIGIN",
     """addEventListener("message", e=>{ draw(e.data) });"""),
])
@pytest.mark.parametrize("fallback", [False, True])
def test_literal_does_not_hide_following_action(example, rule, real, fallback, monkeypatch):
    if fallback:
        monkeypatch.setattr(_ts_parse, "parse", lambda *_: None)
    prefix = "const helpText=" + example + "; "
    for suffix, expected in [("", []), (real, [1]), ("\r\n" + real, [2])]:
        hits = scan_code(prefix + suffix, filename="page.js").findings
        assert [h.location.line for h in hits if h.rule_id == rule] == expected


@pytest.mark.skipif(not _ts_parse.load_languages(), reason="optional JS parser")
def test_live_template_expressions_and_literal_guards():
    code = """
const guide = `location.href=next`;
const label = `경로 ${location.href=next}`;
window.addEventListener("message", e => { draw("e.data"); });
window.addEventListener("message", e => { "if (e.origin !== 'https://example.org') return;"; draw(e.data); });
"""
    hits = scan_code(code, filename="page.js").findings
    assert [h.location.line for h in hits if h.rule_id == "GOV-JS-NAVIGATION"] == [3]
    assert [h.location.line for h in hits if h.rule_id == "GOV-JS-MESSAGE-ORIGIN"] == [5]


def test_parameterless_handler_still_analyzed():
    code = "from flask import request\nimport requests\ndef load():\n    return requests.get(request.args['url'])"
    hits = scan_code(code, filename="app.py").findings
    assert any("SSRF" in h.rule_id or "SSRF" in h.title for h in hits)


LOGIN = """def sign_in():
    # @limiter.limit("1/minute")
    if verify_password(request.form.get("pw")):
        return True
"""
BALANCE = """def process(customer, amount):
    if amount <= bank.get_balance(customer):
        return bank.debit(customer, amount)
"""
ORDER = """def purchase():
    cost = Decimal(request.form.get('unit_price'))
    units = int(request.json['quantity'])
    due = units * cost
    return billing.pay(due)
"""


@pytest.mark.parametrize("code, rule, line, control", [
    (LOGIN, "GOV-PY-LOGIN-LIMIT", 3, 'from flask_limiter import Limiter\nlimiter=Limiter()\n@limiter.limit("5/minute")\n' + LOGIN),
    (LOGIN, "GOV-PY-LOGIN-LIMIT", 3, LOGIN.replace("request.form.get", "settings.get")),
    (BALANCE, "GOV-PY-BALANCE-UPDATE", 2, BALANCE.replace("debit(customer", "debit(other")),
    (BALANCE, "GOV-PY-BALANCE-UPDATE", 2, BALANCE.replace("debit(", "atomic_debit(")),
    (ORDER, "GOV-PY-ORDER-TOTAL", 4, ORDER.replace("request.form", "catalog")),
    (ORDER, "GOV-PY-ORDER-TOTAL", 4, ORDER.replace("return billing", "due = server_total()\n    return billing")),
    (ORDER, "GOV-PY-ORDER-TOTAL", 4, ORDER.replace("billing.pay", "preview")),
])
def test_business_signals_require_local_evidence(code, rule, line, control):
    def matches(text):
        return [h for h in scan_code(text, filename="view.py").findings if h.rule_id == rule]

    hit, = matches(code)
    assert hit.engine == "python-ast"
    assert (hit.location.line, hit.confidence, hit.decision.value) == (line, "pattern-only", "warn")
    assert not matches(control)
    assert not matches(repr(code))

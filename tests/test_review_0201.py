"""Independent route and response pairs. The source strings are never executed."""

import pytest
from gvskb.scanner import scan_path
from gvskb.gate import gate_status
from gvskb.scanners._ts_parse import load_languages


def cases():
    for num, (req, res) in enumerate([("req", "res"), ("incoming", "reply"), ("request", "response")]):
        for label, pre, check, post, hold in [
            ("exact", "", "if (v !== '/list') return END;", "GO", False),
            ("scope", "", "if (v !== '/list') return END;", "{ const v = R.query.other; GO }", True),
            ("fixed", "const ok = ['/list'];", "if (!ok.includes(v)) return END;", "GO", False),
            (
                "changed",
                "const ok = ['/list'];",
                "ok.push(R.query.other); if (!ok.includes(v)) return END;",
                "GO",
                True,
            ),
            (
                "indirect",
                "const ok = ['/list']; const options = {ok};",
                "options.ok.push(R.query.other); if (!ok.includes(v)) return END;",
                "GO",
                True,
            ),
            ("unrelated", "", "if (R.query.other !== '/list') return END;", "GO", True),
            ("different", "", "if (v !== '/list') return END;", "S.redirect(R.query.other);", True),
            ("same_recheck", "", "if (!['/list','/read'].includes(v)) return END;", "GO", False),
        ]:
            text = """const express=require('express');
const app=express();
%s
app.get('/screen',(R,S)=>{
 const v=R.query.path;
 %s
 %s
});
app.listen(8080);
""" % (pre, check, post)
            text = (
                text.replace("END", "S.sendStatus(400)")
                .replace("GO", "S.redirect(v);")
                .replace("R.", req + ".")
                .replace("S.", res + ".")
                .replace("(R,S)", f"({req},{res})")
            )
            yield (f"js-{label}-{num}", {"api.js": text}, hold)
    for num, field in enumerate(["title", "word", "label"]):
        for label, pattern, body, hold in [
            ("slug", "slug", "'<b>' + FIELD + '</b>'", False),
            ("path", "path", "'<b>' + FIELD + '</b>'", True),
            ("format", "path", "format_html('<b>{}</b>',FIELD)", False),
            ("mixed", "path", "format_html('<b>{}</b>',FIELD) + FIELD", True),
            ("escaped", "path", "escape(FIELD)", False),
            ("unrelated", "path", "escape('title') + FIELD", True),
            ("plain", "path", "FIELD, content_type='text/plain'", False),
            ("both", "slug", "'<b>' + FIELD + '</b>'", True),
        ]:
            urls = (
                "from django.urls import path\nimport pages\nurlpatterns=[path('index/<"
                + pattern
                + ":FIELD>/',pages.show)"
                + (",path('extra/<path:FIELD>/',pages.show)" if label == "both" else "")
                + "]\n"
            )
            py = (
                "from django.http import HttpResponse\nfrom django.utils.html import format_html,escape\ndef show(request,FIELD):\n    return HttpResponse("
                + body
                + ")\n"
            )
            yield (
                f"py-{label}-{num}",
                {"urls.py": urls.replace("FIELD", field), "pages.py": py.replace("FIELD", field)},
                hold,
            )
    for direct in (True, False):
        for typ in ["module", "local", "inline"]:
            for k, cond, hold in [
                ("return_if_false", "if (!ok(v)) return stop; go;", False),
                ("return_if_true", "if (ok(v)) return stop; go;", True),
                ("inside_true", "if (ok(v)) {go;} else {return stop;}", False),
                ("inside_false", "if (!ok(v)) {go;} else {return stop;}", True),
                ("both", "if (!ok(v) || !ready) return stop; go;", False),
                ("one", "if (!ok(v) && !ready) return stop; go;", True),
                ("callback", "if (ok(v)) {go;} return stop;", False),
                ("unused", "const result = ok(v); go;", True),
            ]:
                files = {}
                fun = "const ok = (val) => ['/green','/blue'].includes(val);"
                if typ == "module":
                    files["colors.js"] = "export " + fun
                    pre = "import {ok} from './colors';"
                elif typ == "local":
                    pre = fun
                else:
                    pre = ""
                    cond = cond.replace("ok(v)", "['/green','/blue'].includes(v)")
                files["main.js"] = """import express from 'express';
%s
const app=express();
app.get('/screen',(req,res)=>{
 const ready = req.query.ready==='yes';
 const v=req.query.route;
 %s
});
app.listen(8080);
""" % (pre, cond.replace("stop", "res.sendStatus(400)").replace("go;", "res.redirect(v);"))
                if direct:
                    files["main.js"] = (
                        files["main.js"]
                        .replace(" const v=req.query.route;", "")
                        .replace("ok(v)", "ok(req.query.route)")
                        .replace("includes(v)", "includes(req.query.route)")
                        .replace("redirect(v)", "redirect(req.query.route)")
                    )
                yield (("direct-" if direct else "alias-") + typ + "-" + k, files, hold)


@pytest.mark.parametrize("files,hold", [pytest.param(files, hold, id=key) for key, files, hold in cases()])
def test_review_pairs(tmp_path, files, hold):
    if any(name.endswith(".js") for name in files) and not load_languages():
        pytest.skip("optional parser")
    for name, src in files.items():
        (tmp_path / name).write_text(src, encoding="utf8")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert not report.engines.failed and len(report.scanned_files) == len(files)
    assert gate["deployment_hold"] == hold and gate["verdict"] == ("conditional" if hold else "approved")
    if hold:
        for row in report.findings:
            if row.rule_id == "KISA-JS-INPUT-07":
                assert not any(
                    other.rule_id == "GOV-SOURCE-REDIRECT" and other.location.line == row.location.line
                    and other.location.file == row.location.file for other in report.findings
                )
        assert report.findings or gate["coverage_gap"]
    else:
        assert not report.findings

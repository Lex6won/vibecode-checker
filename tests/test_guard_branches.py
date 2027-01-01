"""Regression pairs for checks that must constrain the actual destination."""

import pytest

from gvskb.gate import gate_status
from gvskb.scanner import scan_path
from gvskb.scanners._ts_parse import load_languages


def inspect_case(tmp_path, files, entry, line, rules, risk):
    if entry.endswith((".ts", ".js")) and not load_languages():
        pytest.skip("optional JS/TS parser")
    for name, code in files.items():
        (tmp_path / name).write_text(code, encoding="utf8")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    rows = [(r.rule_id, str(r.location.file), r.location.line) for r in report.findings]
    assert len(report.scanned_files) == len(files) and not report.engines.failed
    if risk:
        assert gate["deployment_hold"] and gate["verdict"] != "approved", (rows, gate)
        assert any(r in rules and f == entry and n == line for r, f, n in rows), rows
    else:
        assert gate["complete"] and not gate["deployment_hold"] and gate["verdict"] == "approved", (rows, gate)
        assert not rows
    return report


def redirects():
    fixed = "const choices=['/a','/b'];"
    deny = "return res.sendStatus(400);"
    for ts, split in [(False, False), (True, False), (True, True), (False, True)]:
        ext = "ts" if ts else "js"
        name = "dest" if ts else "value"
        for kind, setup, expr, bad in [
            ("await", "async function valid(q){return choices.includes(q)}", "await valid(V)", "valid(V)"),
            (
                "awaited-flag",
                "const valid=async q=>choices.includes(q);",
                "const chosen=await valid(V);!chosen",
                "const chosen=valid(V);!chosen",
            ),
            ("index-zero", "", ";choices.indexOf(V)", ";!choices.indexOf(V)"),
            ("index", "", "choices.indexOf(V)!==-1", "choices.indexOf(V)===-1"),
            ("zero", "", "0<=choices.indexOf(V)", "0>=choices.indexOf(V)"),
            (
                "boolean",
                "",
                "const accepted=choices.includes(V);!accepted",
                "const accepted=choices.includes(V);accepted",
            ),
            ("aliases", "const valid=q=>choices.includes(q);", "valid(twin)", "valid(other)"),
            ("set", "const options=new Set(choices);", "options.has(V)", "options.has(other)"),
            ("frozen", "const options=Object.freeze(choices);", "options.includes(V)", "options.includes(other)"),
            (
                "type",
                "function valid(x){if(typeof x!=='string')return false;return choices.includes(x)}",
                "valid(V)",
                "valid(other)",
            ),
            ("switch", "", "case '/a':case '/b':", "case '/a':default:"),
            ("fallthrough", "", "choices.includes(V)", "choices.includes(V)"),
            ("changed", "", "choices.includes(V)", "choices.includes(V)"),
            ("mutable", "", "choices.includes(V)", "choices.includes(V)"),
        ]:
            for risk in [False, True]:
                files = {}
                check = bad if risk else expr
                head = fixed + setup
                if split and kind in {"boolean", "index-zero", "switch", "fallthrough", "changed", "mutable"}:
                    files["guard." + ext] = "export const reject=r=>r.sendStatus(400);"
                    head += "import {reject} from './guard';"
                if split and kind in {"await", "awaited-flag", "type", "aliases"}:
                    files["guard." + ext] = fixed + "export " + setup
                    head = "import {valid} from './guard';"
                if split and kind in {"index", "zero", "set", "frozen"}:
                    files["guard." + ext] = (
                        head + "export const valid=q=>" + check.replace("V", "q").replace("other", "'/a'") + ";"
                    )
                    head = "import {valid} from './guard';"
                    check = "valid(V)"
                body = "let V=req.query.to;" if kind == "changed" else "const V=req.query.to;"
                body += "const twin=req.query.to;const other=req.query.from;"
                if kind == "mutable" and risk:
                    body += "choices.push(req.query.extra);"
                if kind == "switch":
                    body += "switch(V){" + check
                elif kind in {"boolean", "awaited-flag", "index-zero"}:
                    decl, cond = check.split(";")
                    body += f"{decl};if({cond}){deny}"
                else:
                    stop = "res.sendStatus(400);" if kind == "fallthrough" and risk else deny
                    body += f"if(!({check})){stop}" if not ts else f"if(({check}) === false){stop}"
                if kind == "changed" and risk:
                    body += "V=req.query.other;"
                entry = "main." + ext
                files[entry] = (
                    "import express from 'express';\n" + head + "\nconst app=express();\n"
                    "app.get('/pick',async (req,res)=>{\n"
                    + body.replace("V", name).replace(
                        "res.sendStatus(400)", "reject(res)" if "{reject}" in head else "res.sendStatus(400)"
                    )
                    + f"\nreturn res.redirect({name});\n"
                    + ("}" if kind == "switch" else "")
                    + "});"
                )
                yield pytest.param(files, entry, risk, id=f"{kind}-{ext}-{split}-{risk}")


@pytest.mark.parametrize("files,entry,risk", list(redirects()))
def test_redirect(tmp_path, files, entry, risk):
    inspect_case(tmp_path, files, entry, 6, {"GOV-SOURCE-REDIRECT", "KISA-JS-INPUT-07"}, risk)

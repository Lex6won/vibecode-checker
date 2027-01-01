"""The branch supplying the destination matters, as does the response format."""

import pytest

from test_guard_branches import inspect_case


def cases():
    for ext in ("js", "ts"):
        value = "choice" if ext == "js" else "destination"
        for split in (False, True):
            guard = "const accept=start=>['/green','/blue'].includes(start);"
            files = {}
            setup = guard
            if split:
                files["policy." + ext] = "export " + guard
                setup = "import {accept} from './policy';"
            for risk in (False, True):
                for kind in ("arm", "inverted", "alias", "container", "write", "rewrite", "conditional-call"):
                    field = "req.query.next" if kind != "rewrite" else "req.query.returnTo"
                    body = f"const {value}={field};"
                    condition = f"accept({value})"
                    reverse = kind == "inverted"
                    if reverse:
                        condition = "!" + condition
                    first, second = (value, "'/blue'") if reverse == risk else ("'/blue'", value)
                    expr = f"{condition}?{first}:{second}"
                    if kind == "alias":
                        body += f"const page={expr};"
                        expr = "page"
                    if kind == "container":
                        body += f"const fields=req.query;if(!accept({field}))return res.end();"
                        body += "fields.next=fields.other;" if risk else "fields.old=fields.other;"
                        expr = field
                    if kind in {"write", "rewrite"}:
                        body += f"if (!accept({field})) return res.end();"
                        if risk:
                            body += (
                                f"{field}=req.query.other;"
                                if kind == "write"
                                else "req.query={returnTo:req.query.other};"
                            )
                        else:
                            body += "const copy=req.query.other;"
                        expr = field
                    call = f"res.redirect({expr})"
                    if kind == "conditional-call":
                        call = f"{condition}?res.redirect({first}):res.redirect({second})"
                    name = "main." + ext
                    code = (
                        "import express from 'express';\n" + setup + "\nconst app=express();\n"
                        "app.get('/choose',(req,res)=>{\n" + body + "\nreturn " + call + ";\n});"
                    )
                    yield pytest.param(
                        {**files, name: code},
                        name,
                        6,
                        {"KISA-JS-INPUT-07", "GOV-SOURCE-REDIRECT"},
                        risk,
                        id=f"{ext}-{split}-{kind}-{risk}",
                    )
        for kind in ("plain", "alias", "async", "format"):
            for risk in (False, True):
                term = "word" if risk or kind == "format" else "'fixed'"
                head = "async " if kind == "async" else ""
                code = f"export {head}function render(word){{\n return '<strong>'+{term}+'</strong>';\n}}"
                expr = ("await " if head else "") + "render(req.query.title)"
                setup = ""
                if kind == "alias":
                    setup = f"const page={expr};"
                    expr = "page"
                method = "json" if kind == "format" and not risk else "send"
                name = "main." + ext
                main = (
                    "import express from 'express';\nimport {render} from './view';\nconst app=express();\n"
                    "app.get('/choose',async (req,res)=>{\n" + setup + f"\nreturn res.{method}({expr});\n}});"
                )
                yield pytest.param(
                    {name: main, "view." + ext: code},
                    name,
                    6,
                    {"KISA-JS-INPUT-13"},
                    risk,
                    id=f"{ext}-html-{kind}-{risk}",
                )


@pytest.mark.parametrize("files,name,line,rules,risk", list(cases()))
def test_response(tmp_path, files, name, line, rules, risk):
    report = inspect_case(tmp_path, files, name, line, rules, risk)
    if risk and "KISA-JS-INPUT-13" in rules:
        matches = [f for f in report.findings if f.rule_id in rules]
        assert len(matches) == 1 and "view." + name.split(".")[-1] + " 2행" in matches[0].evidence


@pytest.mark.parametrize("ext", ["js", "ts"])
@pytest.mark.parametrize("risk", [False, True])
@pytest.mark.parametrize("variant", ["positive", "negative", "different"])
def test_site_relative(tmp_path, ext, risk, variant):
    page = "path" if ext == "js" else "landing"
    second = "other" if variant == "different" and risk else page
    if variant == "negative":
        cond = f"{second}.startsWith('//') || !{page}.startsWith('/')"
        first = risk
    else:
        cond = f"!{second}.startsWith('//') && {page}.startsWith('/')"
        first = not risk or variant == "different"
    target = f"{page} : '/index'" if first else f"'/index' : {page}"
    code = f"""import express from 'express';
const app=express();
app.get('/choose',(req,res)=>{{
 const {page}=String(req.query.pick || '/index'), other=String(req.query.alt);
 return res.redirect(({cond}) ? {target});
}});
"""
    entry = "home." + ext
    inspect_case(tmp_path, {entry: code}, entry, 5, {"GOV-SOURCE-REDIRECT", "KISA-JS-INPUT-07"}, risk)

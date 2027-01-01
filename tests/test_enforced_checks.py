"""The branch and the exact request value must both match the protected use."""

import pytest

from test_guard_branches import inspect_case


def cases():
    for label, sink, rule in [
        ("path", "send_file(V)", "KISA-PY-INPUT-03"),
        ("redirect", "redirect(V)", "KISA-PY-INPUT-07"),
        ("outbound", "requests.get(V)", "KISA-PY-INPUT-12"),
    ]:
        for mode in ("inline", "renamed", "split"):
            value = "destination" if mode == "inline" else "selection"
            helper = "def eligible(item):\n    return item in permitted\n"
            policy = "permitted=['https://example.org/report', 'https://example.org/index']\n"
            files = {}
            if mode == "split":
                files["policy.py"] = policy + helper
                helper = "from policy import eligible\n"
            test = "eligible(V)" if mode == "split" else "V in permitted"
            negative = "V not in permitted" if mode == "inline" else f"not ({test})"
            for variant, good, bad in [
                ("bypass", f"if {negative} or flag: abort(400)", f"if {test} or flag:\n    USE"),
                ("other", f"if {test} and alt in permitted:\n    USE", f"if {test} or alt in permitted:\n    USE"),
                (
                    "cached",
                    "ok=eligible(V)\nif not ok: abort(400)",
                    "ok=eligible(V)\nV=request.args.get('second')\nif not ok: abort(400)",
                ),
                ("unused", "if not eligible(V): abort(400)", "eligible(V)"),
                ("log", f"if {negative}: abort(400)", f"if {negative}: print('invalid')"),
                ("reverse", f"if {test}:\n    USE", f"if {test}: abort(400)"),
                (
                    "alias",
                    "cache=permitted\nif V not in permitted: abort(400)",
                    "cache=permitted\ncache.append(alt)\nif V not in permitted: abort(400)",
                ),
                ("pair", f"if {negative}: abort(400)", f"if {negative} and alt not in permitted: abort(400)"),
            ]:
                for risk, branch in [(False, good), (True, bad)]:
                    if "USE" not in branch:
                        branch += "\nUSE"
                    prefix = (
                        "from flask import Flask, request, abort, send_file, redirect\nimport requests\n"
                        + policy
                        + helper
                        + "app=Flask(__name__)\n@app.get('/item')\ndef show():\n"
                        "    V=request.args.get('key')\n    alt=request.args.get('alt')\n    flag=alt=='a'\n    "
                    )
                    source = (
                        (prefix + branch.replace("\n", "\n    ")).replace("USE", "return " + sink).replace("V", value)
                    )
                    yield pytest.param(
                        {**files, "app.py": source + "\n"},
                        source.count("\n") + 1,
                        rule,
                        risk,
                        id=f"{label}-{mode}-{variant}-{risk}",
                    )


@pytest.mark.parametrize("files,line,rule,risk", list(cases()))
def test_python_checks(tmp_path, files, line, rule, risk):
    inspect_case(tmp_path, files, "app.py", line, {rule}, risk)

"""Version impact check. Use the same driver with each version on PYTHONPATH."""

import argparse
import hashlib
import json
import os
import platform
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path


# Synthetic input only. No submitted code or field evidence belongs here.
def cases():
    route = "from flask import Flask, request\nfrom html import escape\napp=Flask(__name__)\n@app.get('/')\ndef ui():\n    item=request.args.get('label')\n    return "
    yield "plain", "safe", {"ui.py": route + "escape(item)\n"}
    yield "markup", "risk", {"ui.py": route + "'<b>'+item+'</b>'\n"}
    yield "opaque", "review", {"ui.py": "from package import transform\n" + route + "transform(item)\n"}
    for name, kind in (("authorCount", "safe"), ("customerAuth", "risk")):
        yield (
            name,
            kind,
            {
                "ui.py": "import random\n"
                + route.replace("return ", name + " = random.randint(1, 50000)\n    return ")
                + "'done'\n"
            },
        )
    for ext in ("js", "ts"):
        for converted in (False, True):
            arg = "String(term)" if converted else "term"
            yield (
                f"{ext}-{converted}",
                "safe" if converted else "review",
                {
                    "index."
                    + ext: "const express=require('express'); const app=express(); const db=require('./lookup');\napp.get('/',async (req,res)=>res.json(await db.read(req.query.title)));\n",
                    "lookup."
                    + ext: "const {PrismaClient}=require('@prisma/client'); const db=new PrismaClient();\nexports.read=async(term)=>{ const text="
                    + arg
                    + "; return db.book.findMany({where:{text}}); };\n",
                },
            )


def route_cases():
    for safe in (False, True):
        kind = "safe" if safe else "review"
        annotation = "int" if safe else "str"
        yield (
            "parameter-" + annotation,
            kind,
            {
                "api.py": "from fastapi import FastAPI\nfrom service import select\napi=FastAPI()\n@api.get('/page')\ndef show(item:"
                + annotation
                + "):\n    return select(item)\n",
                "service.py": "def select(term): return external(term)\n",
            },
        )
        action = "json" if safe else "redirect"
        yield (
            "callback-" + action,
            "safe" if safe else "risk",
            {
                "api.js": "const express=require('express'); const site=express(); const lookup=require('./lookup');\nsite.get('/',(req,res)=>lookup.load(req.query.q).then(({target})=>res."
                + action
                + "(target)));\n",
                "lookup.js": "exports.load=async(term)=>({target:String(term)});\n",
            },
        )


def handler_cases():
    for safe in (False, True):
        kind = "safe" if safe else "risk"
        yield (
            "url-table-" + kind,
            kind,
            {
                "views.py": "from django.http import HttpResponse\ndef page(request, label):\n    return HttpResponse('<b>' + label + '</b>')\n",
                "urls.py": "from django.urls import path\nimport views\nurlpatterns=[path('p/<"
                + ("slug" if safe else "path")
                + ":label>', views.page)]\n",
            },
        )
        check = "@app.before_request" if safe else "@app.get('/check')"
        yield (
            "other-route-" + kind,
            kind,
            {
                "ui.py": "import os\nfrom flask import Flask, request, abort\napp=Flask(__name__)\n"
                + check
                + "\ndef first():\n    if request.args.get('label') not in ('a','b'): abort(400)\n"
                "@app.get('/')\ndef ui():\n    os.remove('store/'+request.args.get('label'))\n    return 'done'\n",
            },
        )


def variants():
    """Repeat equivalent scans after an independent naming and layout change."""
    for name, kind, files in (*cases(), *route_cases(), *handler_cases()):
        yield name, kind, files
        renamed = {}
        for path, text in files.items():
            for word, replacement in (
                ("term", "phrase"),
                ("item", "entry"),
                ("text", "filterValue"),
                ("lookup", "records"),
            ):
                text = text.replace(word, replacement)
            renamed[path.replace("lookup", "records")] = "\n\n" + text
        yield name + "-variant", kind, renamed


def snapshot():
    from precision_gate import take_snapshot
    import gvskb

    with tempfile.TemporaryDirectory() as tmp:
        roots, labels = [], {}
        for name, kind, files in variants():
            root = Path(tmp) / name
            root.mkdir()
            roots.append(str(root))
            labels[name] = kind
            for path, body in files.items():
                (root / path).write_bytes(body.encode())
        result = take_snapshot(roots)
        for name, tree in result["trees"].items():
            tree["kind"] = labels[name]
            del tree["root"]
        result["environment"] = platform.python_version()
        result["corpus"] = hashlib.sha256(json.dumps(list(variants()), sort_keys=True).encode()).hexdigest()
        result["engine"] = gvskb.__version__
        result["engine_path"] = str(Path(gvskb.__file__).resolve())
        return result


def benchmark():
    # Measure warmed scans separately. Tracing Python allocations changes wall time.
    from gvskb.scanner import scan_path

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for n in range(12):
            for name, _, files in cases():
                for file, body in files.items():
                    p = root / str(n) / name / file
                    p.parent.mkdir(exist_ok=True, parents=True)
                    p.write_bytes(body.encode())
        scan_path(root)
        samples = []
        for _ in range(5):
            start = time.perf_counter()
            report = scan_path(root)
            samples.append(time.perf_counter() - start)
        tracemalloc.start()
        try:
            scan_path(root)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        return {
            "seconds": statistics.median(samples),
            "slowest": max(samples),
            "peak_python_bytes": peak,
            "files": len(report.scanned_files),
        }


def compare(before, after):
    failures = []
    if not before["trees"] or set(before["trees"]) != set(after["trees"]):
        return ["case inventory changed"]
    if any(before[k] != after[k] for k in ("environment", "corpus")):
        return ["environment or corpus changed"]
    for name, a in before["trees"].items():
        b = after["trees"][name]

        def fail(message):
            failures.append(f"{name}: {message}")

        if any(a[k] != b[k] for k in ("kind", "source", "profile", "rules")):
            fail("inputs changed")
        expected_limit = b["kind"] == "review" and b["hold_reasons"] == ["unsupported_scope"] and b["coverage_gap"]
        if (
            (not b["complete"] and not expected_limit)
            or not b["scanned"]
            or b["scanned"] < a["scanned"]
            or b["skipped"] != a["skipped"]
        ):
            fail("coverage")
        if b["kind"] == "safe":
            if b["deployment_hold"] or b["verdict"] != "approved" or b["rows"]:
                fail("new alert or hold on control")
        else:
            if not b["deployment_hold"] or b["verdict"] not in {"conditional", "blocked"}:
                fail("wrong disposition")
            if b["kind"] == "risk" and not b["rows"]:
                fail("missing finding")
            if b["kind"] == "review" and not (b["rows"] or b["coverage_gap"]):
                fail("missing reason")

            def evidence(t):
                return {(r["file"], r["line"], r["rule"], r["confidence"], r["decision"]) for r in t["rows"]}

            if evidence(a) - evidence(b):
                fail("finding lost or changed")
    if "performance" in before or "performance" in after:
        if not all("performance" in s for s in (before, after)):
            failures.append("missing performance data")
        else:
            a, b = before["performance"], after["performance"]
            if a["files"] != b["files"] or not b["files"]:
                failures.append("benchmark coverage")
            for k in ("seconds", "peak_python_bytes"):
                if b[k] > a[k] * 1.10:
                    failures.append("remeasure " + k)
    return failures


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--baseline", action="append", type=Path, default=[])
    cli.add_argument("--performance", action="store_true")
    args = cli.parse_args()
    current = snapshot()
    if args.performance:
        current["performance"] = benchmark()
        print(current["engine"], current["performance"])
    failures = []
    if (
        Path(current["engine_path"]).parent.parent
        != Path(os.environ.get("PYTHONPATH", "src").split(os.pathsep)[0]).resolve()
    ):
        raise RuntimeError("Scanner was loaded from an unexpected location")
    for p in args.baseline:
        old = json.loads(p.read_text(encoding="utf8"))
        if args.out.resolve() == p.resolve():
            raise ValueError("baseline and candidate must be separate files")
        for k, a in old["trees"].items():
            b = current["trees"].get(k, {})
            print(p.name, k, a["verdict"], "->", b.get("verdict"), len(a["rows"]), len(b.get("rows", [])))
        failures.extend(f"{p.name}: {error}" for error in compare(old, current))
    args.out.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf8")
    for error in failures:
        print(error)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())

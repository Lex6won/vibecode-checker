"""Independent quality controls with inert inputs and paired negative cases."""

import base64
import hashlib

import pytest
from gvskb.gate import gate_status
from gvskb.scanner import scan_path
from gvskb.scanners._ts_parse import load_languages


def inspect_files(root, files):
    for name, value in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(value if isinstance(value, bytes) else value.encode())
    report = scan_path(root)
    assert not report.engines.failed
    return report


@pytest.mark.parametrize("manager", ["uv = 1", "version = 3.12"])
def test_environment_inventory(tmp_path, manager):
    lib = ".dev/Lib/site-packages/"
    code = b"count = 6\n"
    token = base64.urlsafe_b64encode(hashlib.sha256(code).digest()).decode().rstrip("=")
    rows = "".join(
        f"{name},sha256={token},{len(code)}\n"
        for name in ["same.py", "edited.py", "../../../app.py", "../../Scripts/launch.py"]
    )
    r = inspect_files(
        tmp_path,
        {
            "app.py": code,
            ".dev/pyvenv.cfg": "home = /opt/bin\n" + manager,
            lib + "util.dist-info/RECORD": rows + "no_hash.py,,\n",
            lib + "same.py": code,
            lib + "edited.py": code.replace(b"6", b"9"),
            lib + "no_hash.py": code,
            lib + "extra.py": code,
            ".dev/Scripts/launch.py": code,
        },
    )
    names = {str(p).replace("\\", "/").split("/")[-1] for p in r.scanned_files}
    assert {"app.py", "edited.py", "no_hash.py", "extra.py"} <= names
    assert not {"same.py", "launch.py"} & names


@pytest.mark.parametrize(
    "file,data",
    [
        ("asset.dat", b"7z\xbc\xaf\x27\x1c"),
        ("packed.img", b"\xfd7zXZ\x00"),
        ("dist/app.bin", b"Rar!\x1a\x07\x00"),
        ("mod.pyx", "x=0"),
        ("mod.pxd", "cdef int n"),
        ("prog.cr", "puts 0"),
    ],
)
def test_material_kept_for_review(tmp_path, file, data):
    g = gate_status(inspect_files(tmp_path, {"core.py": "pass", file: data}))
    assert g["deployment_hold"] and file.split("/")[-1] in g["reason"]


@pytest.mark.parametrize(
    "body,expected",
    [
        ("return str(v).casefold().strip()", "approved"),
        ("return process(v)", "conditional"),
        ("str = transform\n return str(v)", "conditional"),
        ("return int(v) + 2", "approved"),
        ("return db.execute(SQL, (v,)).fetchone()", "approved"),
        ("return repo.query.filter_by(name=v).first()", "conditional"),
    ],
)
def test_identify_helper_operations(tmp_path, body, expected):
    r = inspect_files(
        tmp_path,
        {
            "api.py": "from flask import request, jsonify\nfrom util import norm\ndef endpoint(): return jsonify(norm(request.args['s']))",
            "util.py": "SQL='SELECT id FROM entries WHERE name=?'\ndef norm(v):\n " + body,
        },
    )
    assert gate_status(r)["verdict"] == expected


@pytest.mark.parametrize(
    "expression,flag",
    [
        ("INDEX.get(dest, '/home')", False),
        ("INDEX.get(dest, dest)", True),
        ("INDEX.get(dest, dest.strip())", True),
        ("tidy(dest)", True),
    ],
)
def test_untrusted_redirect_fallback(tmp_path, expression, flag):
    r = inspect_files(
        tmp_path,
        {
            "api.py": "from flask import Flask, request, redirect\nfrom util import tidy\napp=Flask(__name__)\nINDEX={'help':'/help'}\n@app.get('/next')\ndef forward():\n dest=request.args['dest']\n return redirect("
            + expression
            + ")",
            "util.py": "def tidy(value): return value.strip().lower()",
        },
    )
    assert any(x.rule_id == "KISA-PY-INPUT-07" for x in r.findings) == flag


@pytest.mark.skipif(not load_languages(), reason="optional JS parser")
@pytest.mark.parametrize(
    "src,ok",
    [
        ("export default v=> Math.ceil(Number(v)/5)", True),
        ("export default v=> String(v).trim().toUpperCase()", True),
        ("const String=convert; export default v=> String(v).trim()", False),
        ("export default v=> custom(v).trim()", False),
        (
            "export default async v=>{const {rows}=await db.query('select * from a where k=?',[Number(v)]);return rows}",
            True,
        ),
        ("export default v=>{unknown(v); return 1}", False),
    ],
)
def test_js_typed_and_opaque(tmp_path, src, ok):
    r = inspect_files(
        tmp_path,
        {
            "api.js": "import pick from './items'; router.get('/list',(req,res)=>res.json(pick(req.query.item)))",
            "items.js": src,
        },
    )
    assert (gate_status(r)["verdict"] == "approved") == ok

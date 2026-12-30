"""Public synthetic regression cases. Fixture text is parsed only."""

import hashlib
import json
import sqlite3

import pytest

from gvskb import cli, field_labels
from gvskb.gate import gate_status
from gvskb.report import render_html, render_markdown, render_sarif
from gvskb.scanner import scan_code, scan_path
from gvskb.scanners._ts_parse import load_languages

js = pytest.mark.skipif(not load_languages(), reason="optional JS parser")


@pytest.mark.parametrize(
    "name,code,why",
    [
        ("README.md", "hello", "README"),
        ("manual.md", "notes", "문서"),
        ("info.json", "{}", "설정"),
        ("app.py", "def broken(:\n    pass", "문법 오류"),
        ("package.json", "{}", "패키지 명세"),
        ("types.d.ts", "declare const n:number", "선언"),
    ],
)
def test_unusable_project(tmp_path, name, code, why):
    (tmp_path / name).write_text(code)
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert gate["verdict"] == "undetermined" and gate["deployment_hold"] and not gate["complete"]
    assert why in gate["reason"] and why in render_html(report) and why in render_markdown(report)
    if why != "패키지 명세":
        assert not report.coverage.complete
    if why == "문법 오류":
        assert "1행" in gate["reason"] and "열" in gate["reason"] and "def broken" not in gate["reason"]


@js
@pytest.mark.parametrize("name", ["service.mjs", "service.ts", "page.tsx"])
def test_bad_parse_takes_precedence_over_partial_review(tmp_path, name):
    (tmp_path / name).write_text("function bad( {")
    (tmp_path / "run.sh").write_text("echo hello")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert gate["verdict"] == "undetermined" and name in gate["reason"] and "문법 오류" in gate["reason"]


@pytest.mark.parametrize("name,reason", [("app.rs", "보류"), ("go.go", "배포 제한"), ("app.java", "배포 제한")])
def test_policy_is_separate(tmp_path, name, reason):
    (tmp_path / "app.py").write_text("print(123)")
    (tmp_path / name).write_text("xyz")
    report = scan_path(tmp_path)
    gate = gate_status(report)
    assert gate["verdict"] == "conditional" and not gate["complete"] and gate["deployment_hold"]
    assert reason in gate["deployment_reason"] and "Python" in gate["reason"]
    assert cli._scan_exit_code(report, "block") != 0
    assert sum(row["bytes"] for row in report.coverage.languages) == 13
    assert "개발 언어와 파일 구성" in render_html(report)


@pytest.mark.parametrize(
    "name,text,rule",
    [
        ("Dockerfile", "FROM base:latest", "DOCKER-TAG"),
        ("Dockerfile.prod", "USER root", "DOCKER-USER"),
        ("db.sql", "GRANT ALL ON orders TO PUBLIC;", "SQL-PUBLIC"),
        ("run.sh", "chmod 777 output", "SHELL-PERM"),
    ],
)
def test_partial_coverage_has_real_checks(tmp_path, name, text, rule):
    (tmp_path / name).write_text(text)
    (tmp_path / "app.py").write_text("x=1")
    report = scan_path(tmp_path)
    assert any(f.rule_id == "GOV-DEPLOY-" + rule and f.location.line == 1 for f in report.findings)
    gate = gate_status(report)
    assert gate["deployment_hold"] and name in gate["reason"] and not gate["complete"]
    properties = render_sarif(report)["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
    assert "security" in properties["tags"] and float(properties["security-severity"]) > 0


@js
@pytest.mark.parametrize(
    "source,rule,loc",
    [
        ("node.createServer((req,res)=>{\nfetch(req.url)\n})", "OUTBOUND", 2),
        ("node.createServer((req,res)=>{\nconst cmd=req.url;\nexec(cmd)\n})", "COMMAND", 3),
        (
            "function paint(x){\nview.innerHTML = " + chr(96) + '<a href="${escapeText(x)}">open</a>' + chr(96) + "}",
            "CONTEXT",
            2,
        ),
        (
            "function paint(x){\nview.innerHTML = "
            + chr(96)
            + '<p onclick="${escapeText(x)}">open</p>'
            + chr(96)
            + "}",
            "CONTEXT",
            2,
        ),
        ("function run(r,s){\nconst query=r.body;\ndb.findOne(query)}\napp.post('/',run)", "QUERY", 3),
        (
            "const throttle=(r,s,next)=>next();\napp.post('/access',throttle,(r,s)=>bcrypt.compare(r.body.pw,h))",
            "SEC-16",
            2,
        ),
    ],
)
def test_context_matches_type_and_line(source, rule, loc):
    for suffix in (".js", ".ts"):
        report = scan_code(source, filename="api" + suffix)
        assert any(f.rule_id == "GOV-SOURCE-" + rule and f.location.line == loc for f in report.findings)


@js
def test_original_password_check_still_requires_throttle():
    from pathlib import Path

    path = Path("eval_corpus/projects/l_remote_unauth_2026/n_js/J21_default_credentials.js")
    original = "\n".join(s for s in path.read_text("utf8").splitlines() if "rateLimit" not in s)
    assert any(f.rule_id == "GOV-SOURCE-SEC-16" for f in scan_code(original, filename="server.js").findings)


@js
def test_safe_pairs_and_message_origin():
    for code in (
        "node.createServer((req,res)=>fetch('https://example.invalid'))",
        "function render(x){view.textContent=x}",
        "function update(btn){\n const old=btn.innerHTML;\n btn.textContent='busy';\n setTimeout(()=>{btn.innerHTML=old;},50);\n}",
        "window.addEventListener('message', e=>{if(e.origin!==location.origin)return; output.textContent=e.data;});",
        "function f(){\ntry { ping(); } catch(err) { console.warn('work',err); }\n}",
    ):
        assert not scan_code(code, filename="view.js").findings
    changed = "function update(btn,x){\n const old=btn.innerHTML;\n btn.textContent='busy';\n setTimeout(()=>{btn.innerHTML=x;},50);\n}"
    assert any(f.rule_id == "KISA-JS-INPUT-04" for f in scan_code(changed, filename="view.js").findings)


def test_python_fields_and_method_scope():
    code = "def update():\n    for key,val in request.json.items():\n        setattr(obj,key,val)"
    assert any(
        f.rule_id == "GOV-SOURCE-FIELDS" and f.location.line == 3 for f in scan_code(code, filename="api.py").findings
    )
    safe = code.replace("setattr(obj,key,val)", "obj.title = str(val)")
    assert not any(f.rule_id == "GOV-SOURCE-FIELDS" for f in scan_code(safe, filename="api.py").findings)
    py = "def fmt(x):return str(x)\nclass A:\n    def fmt(self,x):return fmt(x)"
    for target, expected in [(py, False), (py.replace("return fmt(x)", "return self.fmt(x)"), True)]:
        assert any(f.rule_id == "GOV-SOURCE-TIME-02" for f in scan_code(target, filename="fmt.py").findings) == expected


def test_literal_module_with_ambiguous_copy(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import request\nfrom helper import title\ndef show():return title(request.args.get('lang'))"
    )
    (tmp_path / "helper.py").write_text("def title(v):return 'Yes' if v=='en' else 'OK'")
    assert not any(s.engine == "python-module-boundary" for s in scan_path(tmp_path).engines.analysis_skips)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub/helper.py").write_text("def title(v):return v")
    # Python loads the module next to the importing file first. A copy elsewhere is not a candidate.
    assert not any(s.engine == "python-module-boundary" for s in scan_path(tmp_path).engines.analysis_skips)
    (tmp_path / "other").mkdir()
    (tmp_path / "helper.py").rename(tmp_path / "other/helper.py")
    assert any(s.engine == "python-module-boundary" for s in scan_path(tmp_path).engines.analysis_skips)


def test_npm_baseline_and_tampering(tmp_path, monkeypatch):
    from gvskb.installed_tree import installed_reason

    project = tmp_path / "project"
    tree = project / "node_modules"
    entry = tree / "sample"
    entry.mkdir(parents=True)
    (entry / "package.json").write_text('{"name":"sample","version":"1.0.0"}')
    lock = project / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "packages": {
                    "node_modules/sample": {
                        "version": "1.0.0",
                        "resolved": "https://example.invalid/example.tgz",
                        "integrity": "sha512-example",
                    }
                }
            }
        )
    )
    assert installed_reason(tree, project)
    pin = tmp_path / "reference.json"
    pin.write_text(
        json.dumps(
            {
                "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
                "files": {"sample/package.json": hashlib.sha256((entry / "package.json").read_bytes()).hexdigest()},
            }
        )
    )
    monkeypatch.setenv("GVSKB_NPM_BASELINE", str(pin))
    assert not installed_reason(tree, project)
    (entry / "extra.js").write_text("export const a=1")
    assert installed_reason(tree, project)


@pytest.mark.parametrize("indent", [None, 2])
def test_translation_does_not_hide_nearby_secret(indent):
    values = {"MANDATORY_PASSWORD": "Please enter password", "LABEL_PASSWORD": "Password Required"}

    def blocked():
        return any(
            f.decision.value == "block"
            for f in scan_code(json.dumps(values, indent=indent), filename="i18n/en.json").findings
        )

    assert not blocked()
    values["LABEL_PRIVATE_KEY"] = "Bv75demo83x4"
    assert blocked()


def test_feedback_book_and_rollback(tmp_path):
    r = scan_code(
        "def update():\n    for key,val in request.json.items():\n        setattr(obj,key,val)", filename="svc.py"
    )
    src = tmp_path / "report.json"
    src.write_text(r.model_dump_json(), encoding="utf8")
    sheet, archive, db, dash = [tmp_path / n for n in ("review.html", "reviews.json", "book.db", "dash.html")]
    base = ["feedback", str(src), "--book", str(db)]
    assert cli.main([*base, "--sheet", str(sheet)]) == 0
    binding = hashlib.sha256(src.read_bytes()).hexdigest()
    assert binding in sheet.read_text("utf8")
    item = dict(index=1, vote="fp", reason="guard", action="open")

    def save(rows):
        archive.write_text(json.dumps(dict(binding=binding, rows=rows)), encoding="utf8")
        return cli.main([*base, "--ingest", str(archive), "--project", "agency01_app02"])

    assert save([item]) == save([item]) == 0
    assert save([dict(item, vote="tp"), item]) != 0
    assert save([dict(item, vote="hold")]) == 0
    with sqlite3.connect(db) as conn:
        assert conn.execute("select vote,prior from reviews order by id").fetchall() == [("fp", None), ("hold", 1)]
    src.write_bytes(src.read_bytes() + b" ")
    assert save([item]) != 0
    assert cli.main(["feedback", "--book", str(db), "--dashboard", str(dash)]) == 0
    assert "표본 부족" in dash.read_text("utf8") and "svc.py" not in dash.read_text("utf8")


def test_bad_label_never_replaces_existing_data(tmp_path):
    src = tmp_path / "report.json"
    src.write_text(json.dumps({"findings": [{"id": "abc"}, {"id": "abd"}]}))
    labels = tmp_path / "labels"
    with pytest.raises(LookupError):
        field_labels.add_label(src, "ab", "fp", path=labels)
    gate = tmp_path / "gate"
    gate.write_bytes(b"[")
    with pytest.raises(ValueError):
        field_labels.add_label(src, "R@svc.py:1", "fn", gate_labels=gate, path=labels)
    assert gate.read_bytes() == b"[" and not labels.exists()

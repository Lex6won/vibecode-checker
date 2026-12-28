"""Offline checks for scope, AI handoff and evidence quality."""
import pytest
from gvskb.scanner import scan_code, scan_file, scan_path
from gvskb.gate import gate_status
from gvskb.report import render_markdown, _rule_groups, _fix_prompt_text
from gvskb.deps_check import attach_dependency_check
from gvskb.cli import _scan_exit_code


@pytest.mark.parametrize("name", [
    "Main.java", "index.jsp", "view.ejs", "page.php", "a.go", "a.CS", "a.kt", "a.c", "a.rs",
    "test.ps1", "deploy.sh", "Dockerfile", "compose.yaml", "infra.tf", "index.vue", "page.svelte",
    "pom.xml", "build.gradle.kts", "Go.mod", "composer.lock", "a.csproj", "Gemfile", "Cargo.toml",
])
def test_incomplete_across_inputs(tmp_path, name):
    source = "example"
    folder = tmp_path / "nested"
    folder.mkdir()
    p = folder / name
    p.write_text(source)
    (tmp_path / "main.py").write_text("print(42)")
    for r in [scan_code(source, filename=name), scan_file(p), scan_path(tmp_path)]:
        attach_dependency_check(r, mode="local", requested="local", audit=None)
        g = gate_status(r)
        # Mixed projects can be reviewed, but must still stop a deployment job.
        mixed = r.coverage.input_scope == "directory"
        assert g["verdict"] == ("conditional" if mixed else "undetermined") and not g["complete"]
        assert g["deployment_hold"] and _scan_exit_code(r, "block") != 0
        assert not r.coverage.complete and name in g["coverage_gap"]
        assert _scan_exit_code(r, "warn") == (1 if mixed else 3)
        if name in {"pom.xml", "Go.mod", "build.gradle.kts", "a.csproj", "composer.lock", "Gemfile", "Cargo.toml"}:
            assert "패키지 매니페스트 없음" not in render_markdown(r)
            assert r.coverage.unsupported_manifests


def test_clean_sources_and_partial_inputs(tmp_path):
    assert not gate_status(scan_path(tmp_path))["complete"]
    assert gate_status(scan_code("x = 1", language="java"))["verdict"] == "undetermined"
    assert gate_status(scan_code("x = 1", filename="main.py"))["scope"] == "snippet"
    (tmp_path / "notes.md").write_text("Notes")
    assert gate_status(scan_path(tmp_path))["scope"] == "limited"
    (tmp_path / "main.py").write_text("x = 1")
    g = gate_status(scan_path(tmp_path))
    assert g["verdict"] == "approved" and g["complete"] and g["scope"] == "project"


def test_unsupported_not_hidden_by_caps_or_suffix_filter(tmp_path):
    (tmp_path / "app.py").write_text("x = 1")
    for i in range(24):
        (tmp_path / f"module{i}.csproj").write_text("<Project />")
    r = scan_path(tmp_path, include_exts={".py"}, max_files=1)
    assert not gate_status(r)["complete"]
    assert r.coverage.unsupported_manifest_count == 24


def test_untrusted_prompt_is_not_an_instruction():
    r = scan_code('x = eval(value)  # NOTE_MARK_91', filename="PATH_MARK_91.py")
    group = _rule_groups(r.findings)[0]
    prompt = _fix_prompt_text(group)
    assert "PATH_MARK_91" not in prompt and "NOTE_MARK_91" not in prompt
    assert "PATH_MARK_91" in render_markdown(r)


def test_mcp_keeps_review_keys_but_not_raw_evidence():
    from gvskb.server import _mcp_scan_data
    r = scan_code("x = eval(value)  # MARK_774", filename="app.py")
    assert r.findings and r.findings[0].evidence
    data = _mcp_scan_data(r)
    assert "findings" in data["data_policy"]["untrusted"]
    assert all(not f["evidence"] for f in data["findings"])
    assert r.findings[0].evidence
    assert data["review_index"][0]["file_ref"] in render_markdown(r)


def test_inspection_id_and_incomplete_sbom(tmp_path):
    from gvskb.sbom import to_cyclonedx
    (tmp_path / "pom.xml").write_text("<project />")
    r = scan_path(tmp_path)
    assert r.inspection_id and r.inspection_id != scan_path(tmp_path).inspection_id
    assert r.inspection_id in render_markdown(r)
    bom = to_cyclonedx(None, inspection_id=r.inspection_id,
                       unsupported_manifest_count=r.coverage.unsupported_manifest_count)
    props = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert props["gvskb:inspection_id"] == r.inspection_id
    assert props["gvskb:unsupported_manifest_count"] == "1"

"""Cost savings that must not change results: the shared tree walk, dropped records and one cache read."""

import ast
from pathlib import Path

import pytest

import gvskb
from gvskb import scanner
from gvskb.scanners._ast_walk import walk_tree
from gvskb.scanners._ts_parse import load_languages
from gvskb.scanners.html_sink_context import ProjectSanitizers


def test_same_nodes_in_the_same_order() -> None:
    for path in sorted(Path(gvskb.__file__).parent.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert [id(n) for n in walk_tree(tree)] == [id(n) for n in ast.walk(tree)], path.name


def test_node_without_its_fields_is_accepted() -> None:
    bare = ast.Name()
    assert list(walk_tree(bare)) == list(ast.walk(bare)) == [bare]


@pytest.mark.skipif(not load_languages(), reason="optional parser")
def test_file_added_after_the_route_index_is_refused() -> None:
    project = ProjectSanitizers()
    project.add_file("module.exports = { a: 1 };\n", "a.js")
    project.route_index = {}
    with pytest.raises(RuntimeError):
        project.add_file("module.exports = { b: 1 };\n", "b.js")


def test_folder_scan_reads_the_cache_dates_once(tmp_path, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(scanner, "_intel_freshness", lambda: calls.append(1) or {"kev": "2026-12-01"})
    for n in range(4):
        (tmp_path / f"m{n}.py").write_text("x = 1\n", encoding="utf-8")
    assert scanner.scan_path(tmp_path).intel_freshness == {"kev": "2026-12-01"}
    assert len(calls) == 1
    assert scanner.scan_code("x = 1\n", filename="m.py").intel_freshness == {"kev": "2026-12-01"}

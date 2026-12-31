"""The shared walk replaces `ast.walk` in every scanner, so it must visit the same nodes in the same order."""

import ast
from pathlib import Path

import gvskb
from gvskb import scanner
from gvskb.scanners._ast_walk import walk_tree


def test_same_nodes_in_the_same_order() -> None:
    for path in sorted(Path(gvskb.__file__).parent.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert [id(n) for n in walk_tree(tree)] == [id(n) for n in ast.walk(tree)], path.name


def test_node_without_its_fields_is_accepted() -> None:
    bare = ast.Name()
    assert list(walk_tree(bare)) == list(ast.walk(bare)) == [bare]


def test_folder_scan_reads_the_cache_dates_once(tmp_path, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(scanner, "_intel_freshness", lambda: calls.append(1) or {"kev": "2026-12-01"})
    for n in range(4):
        (tmp_path / f"m{n}.py").write_text("x = 1\n", encoding="utf-8")
    assert scanner.scan_path(tmp_path).intel_freshness == {"kev": "2026-12-01"}
    assert len(calls) == 1
    assert scanner.scan_code("x = 1\n", filename="m.py").intel_freshness == {"kev": "2026-12-01"}

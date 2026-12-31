"""A faster `ast.walk`. Scans visit every tree many times, so the walk itself is a measurable cost."""

import ast


def walk_tree(node):
    """Yield the same nodes in the same order as `ast.walk`."""
    todo = [node]
    for node in todo:  # The list grows while it is read.
        for name in node._fields:
            value = getattr(node, name, None)
            if isinstance(value, ast.AST):
                todo.append(value)
            elif isinstance(value, list):
                todo.extend([item for item in value if isinstance(item, ast.AST)])
        yield node

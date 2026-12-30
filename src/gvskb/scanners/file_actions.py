"""File operations that take a path. Single-file and cross-file checks share this list."""

import ast

#: Dotted name -> positions of the arguments that name a file or folder.
FILE_CALLS = {
    **dict.fromkeys(
        (
            "open",
            "io.open",
            "codecs.open",
            "builtins.open",
            "os.open",
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "os.removedirs",
            "os.listdir",
            "os.scandir",
            "os.truncate",
            "os.chmod",
            "shutil.rmtree",
            "gzip.open",
            "bz2.open",
            "lzma.open",
            "tarfile.open",
            "zipfile.ZipFile",
        ),
        (0,),
    ),
    **dict.fromkeys(
        (
            "os.rename",
            "os.renames",
            "os.replace",
            "os.link",
            "os.symlink",
            "shutil.move",
            "shutil.copy",
            "shutil.copy2",
            "shutil.copyfile",
            "shutil.copytree",
        ),
        (0, 1),
    ),
}
_KEYWORDS = {"file", "path", "src", "dst", "name", "filename"}
#: Methods that only a path object has.
PATH_ONLY = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "iterdir", "rmdir", "touch"}
#: Methods other objects also have. The receiver must be visibly a path.
PATH_SHARED = {"open", "rename", "replace", "mkdir", "glob", "rglob", "symlink_to", "hardlink_to", "chmod"}
PATH_CLASSES = {"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"}


def file_arguments(call, name):
    """The expressions naming files in a call whose dotted name was resolved."""
    if name in FILE_CALLS:
        found = []
        for index in FILE_CALLS[name]:
            if index < len(call.args):
                if any(isinstance(a, ast.Starred) for a in call.args[: index + 1]):
                    break
                found.append(call.args[index])
        return found + [k.value for k in call.keywords if k.arg in _KEYWORDS]
    return []


def is_path(node, bound=lambda name: None, depth=0):
    """`Path(x)`, `BASE / x` and names or path methods built from them."""
    if node is None or depth > 6:
        return False
    if isinstance(node, ast.Name):
        return is_path(bound(node.id), bound, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        last = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        if last in PATH_CLASSES:
            return True
        return isinstance(func, ast.Attribute) and is_path(func.value, bound, depth + 1)
    return isinstance(node, ast.Attribute) and node.attr == "parent" and is_path(node.value, bound, depth + 1)

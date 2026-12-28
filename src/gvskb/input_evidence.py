"""Bounded, non-executing input classification before source filtering."""

from pathlib import Path
import re
import os
import stat
import zlib
import tarfile
import zipfile
import struct

from .project_policy import language

BINARY = set(
    ".jar .war .ear .aar .apk .class .exe .dll .so .dylib .pyd .node .wasm .pyc .com .msi .scr .aab .o".split()
)
MAGIC = (b"\x7fELF", b"\x00asm", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
ARCHIVE = (".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".rar", ".xz", ".bz2", ".gz", ".zst", ".lzma", ".tbz2", ".txz")
PACKED = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\xfd7zXZ\x00", b"\x1f\x8b", b"BZh", b"\x28\xb5\x2f\xfd")
ZIP_HEADERS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
RUNTIMES = {
    "python": "Python",
    "pypy": "Python",
    "node": "JavaScript",
    "nodejs": "JavaScript",
    "deno": "TypeScript",
    "ts-node": "TypeScript",
    "ruby": "Ruby",
    "perl": "Perl",
    "php": "PHP",
    "lua": "Lua",
    **dict.fromkeys(["sh", "zsh", "ksh", "bash", "dash", "fish"], "Shell"),
}


def link_or_special(p, directory=False):
    s = p.stat(follow_symlinks=False)
    return not (stat.S_ISDIR if directory else stat.S_ISREG)(s.st_mode) or bool(
        getattr(s, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def runtime(line):
    if not line.startswith("#!"):
        return None
    args = line[2:].strip().split()
    if not args:
        return None
    command = Path(args[0]).name
    if command == "env":
        command = next((Path(arg).name for arg in args[1:] if not arg.startswith("-") and "=" not in arg), "")
    return RUNTIMES.get(re.sub(r"\d+(?:\.\d+)*$", "", command.lower()), "미확인 인터프리터")


def archive_has_code(path, *, is_zip=False):
    def candidate(name):
        return (
            len(name) > 512 or language(name) or Path(name).suffix.lower() in BINARY or name.lower().endswith(ARCHIVE)
        )

    try:
        if path.stat().st_size > 64_000_000:
            return True
        if is_zip or path.suffix.lower() == ".zip":
            with path.open("rb") as f:
                f.seek(max(0, path.stat().st_size - 65557))
                end = f.read()
                offset = end.rfind(b"PK\x05\x06")
                if offset < 0 or len(end) - offset < 22:
                    return True
                count, size = struct.unpack_from("<HI", end, offset + 10)
                if count > 4096 or size > 2_000_000:
                    return True
            with zipfile.ZipFile(path) as z:
                return any(
                    i >= 4096 or candidate(info.filename) for i, info in enumerate(z.infolist()) if not info.is_dir()
                )
        # Stream headers only. Stop before tarfile can expand a large member.
        import gzip

        with (gzip.open if path.name.lower().endswith((".tgz", ".gz")) else open)(path, "rb") as f:
            for _ in range(4096):
                block = f.read(512)
                if not block or not block.strip(b"\0"):
                    return False
                item = tarfile.TarInfo.frombuf(block, "utf-8", "replace")
                if not (item.isfile() or item.isdir()) or candidate(item.name) or item.size < 0:
                    return True
                length = (item.size + 511) // 512 * 512
                if f.tell() + length > 8_000_000 or len(f.read(length)) != length:
                    return True
        return True
    except (
        zlib.error,
        OSError,
        ValueError,
        EOFError,
        tarfile.TarError,
        zipfile.BadZipFile,
        struct.error,
        NotImplementedError,
    ):
        return True


def embedded(text):
    if re.search(r"<\?(?:php\b|=)", text, re.I):
        return "PHP"
    if re.search(r"<%@\s*page\b", text, re.I):
        return "Java"


def needs_inventory(folder, onerror):
    # Never trust an output directory name as evidence of its contents.
    for base, dirs, files in os.walk(folder, onerror=onerror):
        if any(link_or_special(Path(base) / d, True) for d in dirs):
            return True
        for name in files:
            p = Path(base) / name
            try:
                if language(name) or not p.suffix or link_or_special(p) or probe(p):
                    return True
            except (OSError, ValueError):
                return True
    return False


def probe(p):
    """Return an additional language. Never read an unbounded unknown file."""
    ext = p.suffix.lower()
    if ext in BINARY or re.search(r"\.so(?:\.\d+)+$", p.name.lower()):
        return "컴파일 실행 파일"
    with p.open("rb") as stream:
        raw = stream.read(8192 if ext in (".html", ".htm", ".inc", ".txt", "") or not language(p) else 32)
    if raw.startswith(ZIP_HEADERS) or ext == ".zip":
        return "압축 파일" if archive_has_code(p, is_zip=True) else None
    if p.name.lower().endswith((".tar.gz", ".tgz", ".tar")):
        return "압축 파일" if archive_has_code(p) else None
    if raw.startswith(PACKED) or p.name.lower().endswith(ARCHIVE):
        return "압축 파일"
    if ext in {".md", ".mdx", ".rst", ".adoc"}:
        return None
    if raw.startswith(MAGIC) or raw.startswith(b"MZ") and (len(raw) == 2 or b"\0" in raw or not language(p)):
        return "컴파일 실행 파일"
    if b"\0" in raw:
        return None
    head = raw.decode("utf-8-sig", "replace")
    if not ext or not language(p):
        name = runtime(head.partition("\n")[0])
        if name:
            return name
    if ext in (".html", ".htm", ".inc", ".txt", ".xhtml", "") or not language(p):
        return embedded(head)


def newer_syntax(code, exc):
    import sys

    if sys.version_info >= (3, 12):
        return False
    line = (exc.text or "").strip()
    return bool(
        re.match(r"(?:type\s+\w+(?:\[.*?\])?\s*=|(?:async\s+)?(?:def|class)\s+\w+\[)", line)
        or ("f-string" in exc.msg and re.search(r"""[fF][rR]?(['"]).*\{.*\1""", line))
    )

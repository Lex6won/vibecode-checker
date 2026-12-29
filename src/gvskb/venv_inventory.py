"""File-level venv accounting. Never open a path supplied by package metadata."""

import base64
import csv
import hashlib
import io
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from pathlib import Path
import re

from .input_evidence import link_or_special

_DIRS = {"lib", "lib64", "scripts", "bin", "include", "share"}
_BOOT = {
    "activate",
    "activate.bat",
    "activate.csh",
    "activate.fish",
    "activate.nu",
    "activate.ps1",
    "deactivate.bat",
    "pydoc.bat",
    "activate.xsh",
}
_RUNTIME = {"python.exe", "pythonw.exe", "python3.exe", "python", "python3", "pythonw"}


def _record_paths(site, root, records):
    for dist in site.iterdir():
        if not dist.name.endswith(".dist-info") or link_or_special(dist, True):
            continue
        record = dist / "RECORD"
        try:
            if link_or_special(record) or record.stat().st_size > 4_000_000:
                continue
            rows = csv.reader(io.StringIO(record.read_text("utf-8-sig"), newline=""), strict=True)
            for row in rows:
                if len(records) >= 150_000:
                    return
                if len(row) != 3 or not row[0] or len(row[0]) > 1024 or ":" in row[0] or "\0" in row[0]:
                    continue
                name, checksum, size = row
                name = name.replace("\\", "/")
                if name.startswith("/") or not (size.isdecimal() and len(size) < 12):
                    continue
                key = Path(os.path.normpath(site / name))
                if not key.is_relative_to(root):
                    continue
                if not key.is_relative_to(site) and key.parent not in {root / "Scripts", root / "bin"}:
                    continue
                algo, _, digest = checksum.partition("=")
                if algo not in {"sha256", "sha384", "sha512"} or not digest:
                    continue
                value = (algo, digest.rstrip("="), int(size))
                records[key] = value if records.get(key, value) == value else None
        except (OSError, UnicodeError, csv.Error, ValueError):
            continue


class Environment:
    def __init__(self, root):
        self.root = root
        self.records = {}
        self.matched = self.generated = self.unverified = 0
        # Independent budgets: package binaries must not exhaust source verification.
        # Oversize or mismatched artifacts still go through normal inventory review.
        self.remaining = {"binary": 8_000_000_000, "other": 2_000_000_000}
        self.lock = Lock()

    @classmethod
    def inspect(cls, root):
        marker = root / "pyvenv.cfg"
        try:
            if link_or_special(marker):
                return None
            with marker.open("rb") as stream:
                if not re.search(rb"(?im)^home\s*=\s*\S", stream.read(4096)):
                    return None
            ctx = cls(root)
            for lib in root.iterdir():
                if lib.name.lower() not in {"lib", "lib64"} or link_or_special(lib, True):
                    continue
                parents = [lib] + [
                    p for p in lib.iterdir() if p.name.startswith("python") and not link_or_special(p, True)
                ]
                for base in parents:
                    site = base / "site-packages"
                    if site.is_dir() and not link_or_special(site, True):
                        _record_paths(site, root, ctx.records)
            return ctx
        except (OSError, ValueError):
            return None

    def skip(self, path):
        try:
            info = path.stat(follow_symlinks=False)
            if (
                not stat.S_ISREG(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                return False
            if path.name.lower() == "activate_this.py":
                with self.lock:
                    self.unverified += 1
                return False
            item = self.records.get(path)
            if item:
                algo, expected, size = item
                group = (
                    "binary"
                    if path.suffix.lower() in {".pyd", ".dll", ".so", ".dylib", ".a", ".lib", ".exe", ".bin"}
                    else "other"
                )
                if size == info.st_size:
                    with self.lock:
                        if size > self.remaining[group]:
                            self.unverified += 1
                            return False
                        self.remaining[group] -= size
                    with path.open("rb") as f:
                        if size < 128_000:
                            digest = hashlib.new(algo, f.read(size + 1)).digest()
                        else:
                            digest = hashlib.file_digest(f, algo).digest()
                    if base64.urlsafe_b64encode(digest).decode().rstrip("=") == expected:
                        with self.lock:
                            self.matched += 1
                        return True
            elif path.parent.parent == self.root and path.parent.name.lower() in {"scripts", "bin"}:
                name = path.name.lower()
                if name in _BOOT or name in _RUNTIME:
                    with path.open("rb") as f:
                        head = f.read(32768)
                    if (
                        name in _BOOT
                        and re.search(rb"(?i)virtual_env|virtualenv|pyvenv\.cfg|sys\.prefix", head)
                        or name in _RUNTIME
                        and head.startswith((b"MZ", b"\x7fELF"))
                    ):
                        with self.lock:
                            self.generated += 1
                        return True
        except OSError:
            pass
        with self.lock:
            self.unverified += 1
        return False


def installation_walk(root, onerror, environments):
    with ThreadPoolExecutor(max_workers=16) as pool:
        for directory, dirs, files in os.walk(root, onerror=onerror):
            yield directory, dirs, filter_installation(directory, files, environments, pool)


def _verify_batch(ctx, base, names):
    # A future per tiny file costs more than hashing many installed modules.
    # Each file still passes the no-follow, size, budget and digest checks.
    return [name for name in names if not ctx.skip(base / name)]


def filter_installation(directory, files, environments, pool):
    base = Path(directory)
    if "pyvenv.cfg" in files:
        ctx = Environment.inspect(base)
        if ctx:
            environments[base] = ctx
    if not environments:
        return files
    for parent in base.parents:
        if parent in environments:
            ctx = environments[parent]
            if base.relative_to(parent).parts[0].lower() in _DIRS:
                if len(files) < 2:
                    return [name for name in files if not ctx.skip(base / name)]
                result = []
                for start in range(0, len(files), 512):
                    batch = files[start : start + 512]
                    size = min(8, max(1, len(batch) // 32))
                    jobs = [pool.submit(_verify_batch, ctx, base, batch[i : i + size])
                            for i in range(0, len(batch), size)]
                    for job in jobs:
                        result.extend(job.result())
                return result
            break
    return files

"""Check excluded npm installations against an operator-pinned clean install."""

import hashlib
import json
import os
from pathlib import Path
import stat


def _regular(path, directory=False):
    meta = path.stat(follow_symlinks=False)
    if getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(meta.st_mode):
        raise ValueError
    return meta.st_size


def _metadata(path):
    if _regular(path) > 8_000_000:
        raise ValueError
    obj = json.loads(path.read_text("utf-8-sig"))
    if not isinstance(obj, dict):
        raise ValueError
    return obj


UNVERIFIED = "설치된 파일의 내용은 대조하지 않았습니다. node_modules를 제외하고 package-lock.json과 함께 소스를 다시 제출하거나 설치본 지문을 대조하세요."


def _tree(path, pinned=None, *, hash_files=True):
    remaining = 128_000_000
    stack = [path]
    result = {}
    count = 0
    while stack:
        folder = stack.pop()
        _regular(folder, True)
        for item in folder.iterdir():
            count += 1
            if count > 10000:
                raise ValueError
            name = item.relative_to(path).as_posix()
            if pinned is not None:
                parent = name.rpartition("/")[0]
                component = parent.rsplit("/", 1)[-1]
                if (
                    not parent
                    or component == "node_modules"
                    or component.startswith("@")
                    and ("/" not in parent or parent.rpartition("/")[0].endswith("/node_modules"))
                ):
                    if (
                        name not in pinned
                        and not (item.name.startswith("@") and any(k.startswith(name + "/") for k in pinned))
                        and not (
                            item.name == ".package-lock.json"
                            and item.is_file()
                            or item.name == ".bin"
                            and item.is_dir()
                        )
                    ):
                        raise ValueError("unexpected entry")
            if (
                pinned is not None
                and component == ".bin"
                and (item.is_dir() or item.suffix.lower() in {".js", ".ts", ".py", ".exe", ".jar", ".wasm"})
            ):
                raise ValueError("unexpected executable in npm shims")
            if stat.S_ISDIR(item.stat(follow_symlinks=False).st_mode):
                _regular(item, True)
                stack.append(item)
            else:
                remaining -= _regular(item)
                if remaining < 0:
                    raise ValueError
                result[name] = hashlib.sha256(item.read_bytes()).hexdigest() if hash_files else None
    return result


def installed_reason(path, root):
    """An npm archive SRI is not a hash of the installed files."""
    try:
        _regular(path, True)
        lock = path.parent / "package-lock.json"
        packages = _metadata(lock).get("packages")
        if not isinstance(packages, dict):
            raise ValueError
        pinned = {k[13:]: v for k, v in packages.items() if k.startswith("node_modules/")}
        if not pinned or len(pinned) > 5000:
            raise ValueError
        baseline = Path(os.environ.get("GVSKB_NPM_BASELINE") or ".")
        trusted = baseline.is_absolute() and not baseline.resolve().is_relative_to(root.resolve())
        files = _tree(path, pinned, hash_files=trusted)
        for name, pkg in pinned.items():
            rel = name + "/package.json"
            if rel not in files or not isinstance(pkg, dict):
                return "잠금 명세와 설치 목록이 다릅니다. 누락된 패키지와 설치 환경을 확인하세요."
            local = _metadata(path / rel)
            if (
                local.get("name") != name.split("/node_modules/")[-1]
                or not pkg.get("version")
                or local.get("version") != pkg["version"]
            ):
                return "설치한 패키지 이름·버전이 잠금 명세와 다릅니다. 설치 출처를 확인하세요."
            from urllib.parse import urlsplit

            url = urlsplit(str(pkg.get("resolved", "")))
            if (
                not url.hostname
                or url.scheme != "https"
                or url.username
                or any(k in local and local[k] != pkg.get(k[1:]) for k in ("_resolved", "_integrity"))
            ):
                return "패키지의 설치 출처가 잠금 명세와 다르거나 확인되지 않습니다."
            if not str(pkg.get("resolved", "")).startswith("https://") or not str(pkg.get("integrity", "")).startswith(
                ("sha512-", "sha384-", "sha256-")
            ):
                return "패키지 이름·버전만으로는 설치 출처와 무결성을 확인할 수 없습니다. 잠금 명세를 확인하세요."
        if not trusted:
            return UNVERIFIED
        ref = _metadata(baseline)
        if ref.get("lock_sha256") != hashlib.sha256(lock.read_bytes()).hexdigest() or ref.get("files") != files:
            return "관리자가 확인한 잠금 명세 또는 설치본과 다릅니다. 추가·누락·변경 파일을 점검하세요."
        return ""
    except (OSError, ValueError, RecursionError, RuntimeError):
        return "설치 폴더 검증 미완료. 잠금 명세·파일 지문·링크·분석 한도를 확인하세요."

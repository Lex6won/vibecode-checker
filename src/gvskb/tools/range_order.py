"""Offline OSV event ordering. An unknown boundary must survive as unknown."""
from functools import lru_cache
import re

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(
    r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.ASCII
)


@lru_cache(maxsize=32768)
def order(version: str, npm: bool):
    if len(version) > 256:
        return None
    if not npm:
        try:
            return Version(version)
        except (InvalidVersion, ValueError):
            return None
    match = _SEMVER.fullmatch(version)
    if not match:
        return None
    pre = match[4]
    parts = []
    for token in pre.split(".") if pre else []:
        if token.isdigit():
            if len(token) > 1 and token.startswith("0"):
                return None
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (int(match[1]), int(match[2]), int(match[3]), not pre, tuple(parts))


def affected(entry: dict, version: str) -> bool | None:
    package = entry.get("package")
    ecosystem = (package.get("ecosystem") if isinstance(package, dict) else None) or entry.get("ecosystem", "")
    npm = ecosystem.lower() == "npm"
    if not ecosystem:
        version = version.partition("+")[0]
    target = order(version, npm)
    versions = entry.get("versions") or []
    if version in versions:
        return True
    if target is None:
        return None
    if any(order(str(v), npm) == target for v in versions):
        return True
    ranges = entry.get("ranges") or []
    uncertain = not (ranges or versions)
    for group in ranges:
        if group.get("type") not in ("SEMVER", "ECOSYSTEM"):
            uncertain = True
            continue
        events = []
        active = False
        malformed = False
        for event in group.get("events") or []:
            if not isinstance(event, dict) or len(event) != 1:
                malformed = True
                continue
            action, value = next(iter(event.items()))
            if action == "introduced" and str(value) == "0":
                active = True
                continue
            marker = order(str(value), npm)
            if marker is None or action not in ("introduced", "fixed", "last_affected", "limit"):
                malformed = True
                continue
            events.append((marker, action))
        if malformed:
            uncertain = True
            continue
        if not active and not any(k == "introduced" for _, k in events):
            uncertain = True
        for marker, action in sorted(events):
            if marker > target or (marker == target and action == "last_affected"):
                break
            active = action == "introduced"
        if active:
            return True
    return None if uncertain else False

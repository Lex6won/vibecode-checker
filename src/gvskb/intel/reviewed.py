"""Release-reviewed upstream advisories for gaps in the OSV snapshot.

Only package-specific, versioned upstream bulletins qualify. Never infer a
range from NVD score/product names. Do not edit the verified cache at lookup.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

# Reviewed 2026-12-23. Retire entries on upstream withdrawal or supersession.
_BULLETINS = {
    ("pypi", "starlette"): (
        ("GHSA-g2cf-gvmv-xqv6", "CVE-2026-155725", "0.12.5", "1.11.0", "HIGH", "Multipart charset decoding"),
        ("GHSA-r9ph-x68w-rx5r", "CVE-2026-155940", "0.1.3", "1.11.1", "MODERATE", "Route path validation"),
        ("GHSA-c375-xmjr-3hg8", "CVE-2026-156195", "0.8.5", "1.11.2", "MODERATE", "Compound route matching"),
        ("GHSA-x93w-7jmp-whwp", "CVE-2026-152758", "0.1.8", "1.11.2", "LOW", "Windows StaticFiles"),
    )
}


def missing_bulletins(name: str, ecosystem: str, entries: list[dict]) -> list[dict]:
    records = _BULLETINS.get((ecosystem.lower(), name.lower()))
    if not records:
        return []
    seen = {key for v in entries for key in (v.get("id"), *(v.get("aliases") or []))
            if any((a.get("package") or {}).get("name", "").lower() == name.lower()
                   and (a.get("package") or {}).get("ecosystem", "").lower() == ecosystem.lower()
                   for a in v.get("affected") or [])}
    return [
        {"id": ghsa, "aliases": [cve], "summary": title, "source": "maintainer-reviewed-2026-12-23",
         "database_specific": {"severity": severity},
         "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/" + ghsa}],
         "affected": [{"package": {"name": name.lower(), "ecosystem": ecosystem},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": start}, {"fixed": fix}]}]}]}
        for ghsa, cve, start, fix, severity, title in records
        if ghsa not in seen and cve not in seen
    ]


def _reviewed_range(spec: str) -> list[dict]:
    """Only accept stable numeric intervals. Unsupported syntax stays unknown."""
    match = re.fullmatch(r"\s*(?:>=\s*(\d+(?:\.\d+){0,3})\s*,\s*)?(<|<=)\s*(\d+(?:\.\d+){0,3})\s*", spec)
    if not match:
        return []
    start, op, end = match.groups()
    return [{"type": "ECOSYSTEM",
             "events": [{"introduced": start or "0"}, {"fixed" if op == "<" else "last_affected": end}]}]


def supplement_recent(client, entries: list[dict], ecosystems: tuple[str, ...]) -> list[dict]:
    """Cross-check recent reviewed advisories during the external bundle build only.

    No dependency names leave the machine. A partial download fails the update
    so the existing last-good cache is retained by the update service.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=14)).date().isoformat()
    records = {item["id"]: item for item in entries}
    for eco in ecosystems:
        channel = {"PyPI": "pip", "npm": "npm"}[eco]
        params = {"ecosystem": channel, "type": "reviewed", "modified": ">=" + since, "per_page": 100}
        for _ in range(20):
            response = client.get("https://api.github.com/advisories", params=params)
            response.raise_for_status()
            batch = response.json()
            if not isinstance(batch, list):
                raise ValueError("Invalid advisory response")
            for item in batch:
                key = item["ghsa_id"]
                if not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", key):
                    raise ValueError("Invalid advisory ID")
                if key in records and not item.get("withdrawn_at"):
                    continue
                affected = []
                for target in item["vulnerabilities"]:
                    pkg = target["package"]
                    if pkg["ecosystem"] != channel:
                        continue
                    spec = target.get("vulnerable_version_range") or ""
                    affected.append({"package": {"name": pkg["name"], "ecosystem": eco},
                                     "ranges": _reviewed_range(spec), "reviewed_spec": spec})
                if item.get("withdrawn_at"):
                    records.pop(key, None)
                    # Never re-introduce a withdrawn item through the emergency catalog.
                    if any(key == row[0] for group in _BULLETINS.values() for row in group):
                        raise ValueError("Withdrawn advisory in release catalog: " + key)
                    continue
                if affected:
                    records[key] = {"id": key, "aliases": [item["cve_id"]] if item.get("cve_id") else [],
                                    "affected": affected, "modified": item["updated_at"],
                                    "summary": item.get("summary", ""), "source": "github-reviewed",
                                    "database_specific": {"severity": str(item.get("severity", "")).upper()},
                                    "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/" + key}]}
            nxt = response.links.get("next")
            if not nxt:
                break
            params["after"] = parse_qs(urlsplit(nxt["url"]).query)["after"][0]
        else:
            raise ValueError("GitHub advisory pagination limit exceeded")
    return list(records.values())

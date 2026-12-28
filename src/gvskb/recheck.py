"""Compare local evidence. Never infer remediation or approval from absence."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from .schema import ScanReport


def load_evidence(path, digest=None):
    with Path(path).open("rb") as fp:
        raw = fp.read(64 * 1024 * 1024 + 1)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("size")
    if digest is not None and (not re.fullmatch(r"[a-fA-F0-9]{64}", digest)
                               or hashlib.sha256(raw).hexdigest() != digest.lower()):
        raise ValueError("digest")
    return json.loads(raw.decode("utf-8-sig"))


def verify_pair(report, expected, sbom=None, sbom_digest=None):
    data = ScanReport.model_validate(load_evidence(report, expected))
    if not data.inspection_id or not data.gate:
        raise ValueError("missing identity")
    if sbom is not None:
        if not sbom_digest:
            raise ValueError("missing digest")
        bom = load_evidence(sbom, sbom_digest)
        props = bom["metadata"]["properties"]
        ids = [p["value"] for p in props if p["name"] == "gvskb:inspection_id"]
        if bom.get("bomFormat") != "CycloneDX" or ids != [data.inspection_id]:
            raise ValueError("inspection mismatch")
    elif sbom_digest is not None:
        raise ValueError("missing sbom")
    return data.inspection_id


def compare_reports(previous, current):
    from .gate import gate_status
    if not previous.target or previous.target != current.target:
        raise ValueError("different target")
    def keys(report):
        return Counter((f.rule_id, f.match_fingerprint) for f in report.findings if f.match_fingerprint)
    before, after = keys(previous), keys(current)
    old_files, new_files = (set(r.scanned_files) for r in (previous, current))
    reasons = []
    for key in ("engine_version", "ruleset_digest", "profile_digest", "declared_scope", "scenario"):
        if getattr(previous, key) != getattr(current, key):
            reasons.append(key)
    if not all(r.inspection_id and r.profile_digest and r.ruleset_digest and r.engine_version
               and r.coverage and r.coverage.input_scope == "directory" and gate_status(r)["complete"]
               and gate_status(r)["scope"] == "project" for r in (previous, current)):
        reasons.append("coverage")
    if old_files != new_files:
        reasons.append("file_set")
    if any(f.suppressed or not f.match_fingerprint for r in (previous, current) for f in r.findings):
        reasons.append("missing_or_suppressed")
    if any(any((r.suppression_summary or {}).get(k) for k in ("applied", "inline_ignored", "invalid", "unbound"))
           for r in (previous, current)):
        reasons.append("exceptions")
    missing = sum((before-after).values())
    return {"baseline_id": previous.inspection_id, "comparable": not reasons, "reasons": reasons,
            "new": sum((after-before).values()), "retained": sum((before & after).values()),
            "not_observed": 0 if reasons else missing, "unverified": missing if reasons else 0,
            "missing_fingerprints": sum(not f.match_fingerprint for r in (previous, current) for f in r.findings)}

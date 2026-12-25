"""Offline quality check for independently reviewed findings, using pseudonymous IDs.
Usage: python scripts/field_review.py adjudicated.json [baseline.json]
Input is a JSON list. One row per distinct matched or missed finding.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys


def measure(rows):
    splits, keys = {}, set()
    counters = Counter()
    levels = defaultdict(Counter)
    for row in rows:
        app, split = row["app"], row["split"]
        if not app or split not in {"dev", "eval"} or splits.setdefault(app, split) != split:
            raise ValueError("업무 앱은 한 표본에만 포함하세요.")
        key = (app, row["snapshot"], row["scope"], row["id"])
        if key in keys:
            raise ValueError("중복된 원발견 ID")
        keys.add(key)
        if split != "eval":
            continue
        counters["total"] += 1
        votes = row.get("votes", [])
        valid = [v for v in votes if v.get("reviewer") and v.get("ref")
                 and v.get("label") in ("defect", "safe")
                 and v.get("snapshot") == row["snapshot"] and v.get("scope") == row["scope"]]
        if not (row["scope"] and re.fullmatch("[a-f0-9]{64}", row["snapshot"]) and
                len(valid) in (2, 3) and len({v["reviewer"] for v in valid}) == len(valid)
                and isinstance(row.get("detected"), bool)):
            counters["pending"] += 1
            continue
        label = valid[0]["label"]
        if valid[1]["label"] != label:
            if len(valid) != 3 or valid[2].get("role") != "arbiter":
                counters["disputed"] += 1
                continue
            label = valid[2]["label"]
        bucket = ("tp" if row["detected"] else "fn") if label == "defect" else (
            "fp" if row["detected"] else "tn")
        counters[bucket] += 1
        levels[row.get("confidence", "unrated")][bucket] += 1
        if row.get("approved") and label == "defect":
            counters["unsafe_approval"] += 1
    return {"counts": dict(counters), "confidence": {
        k: {**v, "precision": v["tp"]/(v["tp"]+v["fp"]) if v["tp"]+v["fp"] else None}
        for k, v in levels.items()}}


def release_ok(result, previous):
    c = Counter(result["counts"])
    b = Counter(previous["counts"])
    return bool(c["total"] and c["tp"]+c["fn"] and not (
        c["pending"] or c["disputed"] or c["unsafe_approval"] or c["fn"] > b["fn"]
        or c["fp"] > b["fp"] or c["total"] != b["total"]))


if __name__ == "__main__":
    result = measure(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if len(sys.argv) < 3 or not release_ok(result, json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))):
        raise SystemExit(1)

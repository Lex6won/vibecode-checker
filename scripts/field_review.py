"""Offline quality check for independently reviewed findings, using pseudonymous IDs.
Usage: python scripts/field_review.py adjudicated.json [baseline.json]
Input is a JSON list. One row per distinct matched or missed finding.
"""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys


def measure(rows):
    splits, keys = {}, set()
    counters = Counter()
    levels = defaultdict(Counter)
    population = []
    outcomes = {}
    for row in rows:
        app, split = row["app"], row["split"]
        if any(not isinstance(x,str) or not x.strip() for x in (app,row["scope"],row["id"])):
            raise ValueError("사업·범위·표본 ID가 필요합니다.")
        if not app or split not in {"dev", "eval"} or splits.setdefault(app, split) != split:
            raise ValueError("업무 앱은 한 표본에만 포함하세요.")
        key = (app, row["snapshot"], row["scope"], row["id"])
        if key in keys:
            raise ValueError("중복된 원발견 ID")
        keys.add(key)
        if split != "eval":
            continue
        counters["total"] += 1
        if row.get("complete") is not True:
            counters["incomplete"] += 1
        votes = row.get("votes")
        if not isinstance(votes, list):
            counters["pending"] += 1
            continue
        valid = [v for v in votes if isinstance(v, dict) and isinstance(v.get("reviewer"), str) and v["reviewer"].strip()
                 and isinstance(v.get("ref"),str) and v["ref"].strip()
                 and v.get("label") in ("defect", "safe")
                 and v.get("snapshot") == row["snapshot"] and v.get("scope") == row["scope"]]
        if not (row["scope"] and re.fullmatch("[a-f0-9]{64}", row["snapshot"]) and
                len(valid) == len(votes) and len(valid) in (2, 3)
                and len({v["reviewer"].strip().casefold() for v in valid}) == len(valid)
                and all(isinstance(row.get(k), bool) for k in ("detected", "approved", "complete"))):
            counters["pending"] += 1
            continue
        label = valid[0]["label"]
        if len(valid) == 3 and valid[1]["label"] == label:
            counters["disputed"] += 1
            continue
        if valid[1]["label"] != label:
            if len(valid) != 3 or valid[2].get("role") != "arbiter":
                counters["disputed"] += 1
                continue
            label = valid[2]["label"]
        bucket = ("tp" if row["detected"] else "fn") if label == "defect" else (
            "fp" if row["detected"] else "tn")
        population.append((*key,label))
        case = hashlib.sha256(json.dumps(key).encode()).hexdigest()
        outcomes[case] = [bucket, row["approved"]]
        if label=="safe" and not row["approved"]:
            counters["safe_hold"] += 1
        counters[bucket] += 1
        levels[row.get("confidence", "unrated")][bucket] += 1
        if row.get("approved") and label == "defect":
            counters["unsafe_approval"] += 1
    # Bind evaluations to the same applications, inputs, scope and settled labels.
    cohort = hashlib.sha256(json.dumps(sorted(population), ensure_ascii=False,
                                      separators=(",", ":")).encode("utf8")).hexdigest()
    def fraction(num, denom):
        return round(num / denom, 5) if denom else None

    total = counters["total"]
    return {"outcomes": outcomes, "cohort_sha256": cohort, "rates": {
        "recall": fraction(counters["tp"], counters["tp"] + counters["fn"]),
        "false_positive_rate": fraction(counters["fp"], counters["fp"] + counters["tn"]),
        "incomplete_rate": fraction(counters["incomplete"], total),
        "safe_hold_rate": fraction(counters["safe_hold"], counters["fp"] + counters["tn"]),
        "adjudicated": fraction(total - counters["pending"] - counters["disputed"], total),
    }, "counts": dict(counters), "confidence": {
        k: {**v, "precision": v["tp"]/(v["tp"]+v["fp"]) if v["tp"]+v["fp"] else None}
        for k, v in levels.items()}}


def release_ok(result, previous):
    c = Counter(result["counts"])
    b = Counter(previous["counts"])
    if not result.get("cohort_sha256") or result["cohort_sha256"] != previous.get("cohort_sha256"):
        return False
    old, new = previous.get("outcomes"), result.get("outcomes")
    if not old or not new or old.keys() != new.keys():
        return False
    for case, (bucket, approved) in old.items():
        current, passed = new[case]
        if (bucket in ("tp", "tn") and current != bucket) or (bucket == "tn" and approved and not passed):
            return False
    if any(b[k] for k in ("pending","disputed","incomplete")):
        return False
    return bool(c["total"] and c["tp"]+c["fn"] and not (
        c["incomplete"] or c["safe_hold"] > b["safe_hold"] or
        c["pending"] or c["disputed"] or c["unsafe_approval"] or c["fn"] > b["fn"]
        or c["fp"] > b["fp"] or c["total"] != b["total"]))


if __name__ == "__main__":
    result = measure(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if len(sys.argv) < 3 or not release_ok(result, json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))):
        raise SystemExit(1)

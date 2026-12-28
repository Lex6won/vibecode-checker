"""Offline quality check for independently reviewed findings, using pseudonymous IDs.
Usage: python scripts/field_review.py adjudicated.json [baseline.json]
Aggregate-only comparison: python scripts/field_review.py --private before.json after.json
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
    grades = {}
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
        population.append((*key,label,row.get("profile"),row.get("test_id")))
        case = hashlib.sha256(json.dumps(key).encode()).hexdigest()
        outcomes[case] = [bucket, row["approved"]]
        grades[case] = [row.get(k) for k in ("confidence","severity","decision")]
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
    return {"grades": grades, "outcomes": outcomes, "cohort_sha256": cohort, "rates": {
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
        if bucket == "tp":
            prior = previous.get("grades", {}).get(case)
            latest = result.get("grades", {}).get(case)
            if not prior or not latest:
                return False
            for a, z, levels in zip(prior, latest, (("pattern-only","pattern","inferred","likely","confirmed"),
                                      ("low","medium","high","critical"), ("allow","warn","block"))):
                if a and a != z and (a not in levels or z not in levels or levels.index(z) < levels.index(a)):
                    return False
        if (bucket in ("tp", "tn") and current != bucket) or (bucket == "tn" and approved and not passed):
            return False
    if any(b[k] for k in ("pending","disputed","incomplete")):
        return False
    return bool(c["total"] and c["tp"] and c["tn"]+c["fp"] and not (
        c["incomplete"] or c["safe_hold"] > b["safe_hold"] or
        c["pending"] or c["disputed"] or c["unsafe_approval"] or c["fn"]
        or c["fp"] > b["fp"] or c["total"] != b["total"]))


def private_check(before, after):
    """Compare offline dev/evaluation bundles. Only aggregate data leaves the review store."""
    all_rows = [*before,*after]
    development = {r["app"] for r in all_rows if r["split"]=="dev"}
    evaluation = {r["app"] for r in all_rows if r["split"]=="eval"}
    if development & evaluation:
        raise ValueError("개발·평가 사업이 겹칩니다.")
    old, new = measure(before), measure(after)
    ready = release_ok(new,old)
    unresolved = new["counts"].get("fn",0)
    return dict(release=ready, remaining_misses=unresolved,
                cohort=new["cohort_sha256"], counts=new["counts"], rates=new["rates"])


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--private":
        try:
            summary = private_check(*(json.loads(Path(f).read_text(encoding="utf-8-sig")) for f in sys.argv[2:]))
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            print("비공개 검증 입력 또는 표본 분리가 잘못되었습니다.", file=sys.stderr)
            raise SystemExit(2)
        print(json.dumps(summary,ensure_ascii=False))
        raise SystemExit(0 if summary["release"] else 1)
    result = measure(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if len(sys.argv) < 3 or not release_ok(result, json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))):
        raise SystemExit(1)

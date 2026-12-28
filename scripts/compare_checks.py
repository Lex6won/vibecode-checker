"""Compare two frozen evaluation sets. Reads data only, never imports benchmark code.
Usage: python scripts/compare_checks.py before.json after.json
Inputs: labelled scope rows or app -> {rows, verdict} with strict type matches.
"""
import json
from pathlib import Path
import sys

VERDICTS = {"approved", "conditional", "blocked", "undetermined"}


def _index(data):
    result = {}

    def put(key, identity, row, verdict, match, located):
        if not all(isinstance(x, str) and x.strip() for x in key) or key in result:
            raise ValueError("missing or duplicate case")
        if verdict not in VERDICTS or row.get("error") or row.get("complete") is False and verdict == "approved":
            raise ValueError(f"invalid run: {key}")
        result[key] = (identity, verdict, match, located, row.get("complete"), row.get("confidence"))

    if isinstance(data, list):
        for row in data:
            status = row["status"]
            if status not in {"탐지", "반응 있음", "다른 지적만", "무반응"}:
                raise ValueError("missing execution")
            match = status == "탐지"
            if match and not row.get("match_rules"):
                raise ValueError("missing typed evidence")
            put((row["id"],), (row["group"], row["title"], row.get("snapshot")), row, row["verdict"],
                match, bool(row.get("findings")))
    elif isinstance(data, dict):
        for app, report in data.items():
            if report.get("error") or not report["rows"] or report.get("gt", len(report["rows"])) != len(report["rows"]):
                raise ValueError("incomplete app")
            for row in report["rows"]:
                hit = row["status"] == "적중"
                strict = row.get("strict", False if not hit else None)
                if row["status"] not in ("적중", "놓침") or not isinstance(strict, bool) or strict and not hit:
                    raise ValueError("missing or inconsistent strict score")
                put((app, row["file"], row["desc"]), (row["line"], row["cls"], report.get("snapshot")),
                    row, report["verdict"], strict, hit)
    if not result:
        raise ValueError("empty cohort")
    return result


def compare(before, after):
    a, b = _index(before), _index(after)
    if a.keys() != b.keys():
        raise ValueError("case IDs changed")
    losses = []
    for key in sorted(a):
        identity, old, typed, _, complete, confidence = a[key]
        current, new, matched, _, done, level = b[key]
        if identity != current:
            raise ValueError(f"case changed: {key}")
        if (typed and not matched or old == "blocked" and new != old or
                old != "approved" and new == "approved" or complete is True and done is not True or
                typed and confidence == "confirmed" and level != "confirmed"):
            losses.append(key)
    return {"cases": len(a), ("rows_with_findings" if isinstance(after, list) else "location_hits"): sum(x[3] for x in b.values()),
            "typed_hits": sum(x[2] for x in b.values()), "review_required": losses}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    result = compare(*(json.loads(Path(p).read_text(encoding="utf-8-sig")) for p in sys.argv[1:]))
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(bool(result["review_required"]))

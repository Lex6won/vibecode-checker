"""실측 트리 정밀도 게이트 — "고쳤더니 다른 데가 깨졌다"를 기계가 잡는다 (3층-최소, 2026-10-14).

기관 제출 소스는 공개 저장소에 넣지 않는다. 그래서 이 스크립트는 **이 PC 의 실측 트리**와 그 발견에
사람이 붙인 라벨(저장소 밖 JSON)을 읽어, 릴리스 전후 스냅샷을 비교하고 라벨과 어긋나면 실패한다.

    # 1) 스냅샷 (소스 룰만, 의존성 검사 없음)
    python scripts/precision_gate.py snapshot --out before.json "C:/…/실측 사례" "C:/…/실측 사례"
    # 2) 수정 뒤 다시 스냅샷하고 비교 + 라벨 대조
    python scripts/precision_gate.py compare before.json after.json --labels "C:/…/labels.json"

라벨 파일 형식(목록):
    {"tree": "sample-tree_점검_20261013", "file": "sample_db.py", "line": 242,
     "rule": "GOV-SQL-INJECTION-001", "verdict": "fp", "note": "바인딩만 쓰는 SQL",
     "fingerprint": "v1:3f9c…"}
  verdict: tp = 반드시 발견돼야 한다(사라지면 미탐 후퇴) · fp = 발견되면 안 된다(오탐 재발)
           · fp-block = 발견은 남아도 되나 차단(block)이면 안 된다(정화·숫자 값 등)
  tree 는 스냅샷 루트 경로의 마지막 폴더 이름이다.
  fingerprint(0.10, 선택) 가 있으면 **지문으로 먼저** 대조하고, 없으면 file·line·rule 로 대조한다.
  지문은 줄 번호에 묶이지 않아 소스에 줄이 끼어도 라벨이 어긋나지 않는다(gvskb.fingerprint).

    # 3) 옛 라벨(file·line·rule 만)에 지문 채우기 — 소스 트리를 읽어 발견이 없는 자리(fp)도 만든다
    python scripts/precision_gate.py migrate-labels after.json --labels labels.json --out labels.json

종료 코드: 0 = 위반 없음 · 1 = 라벨 위반 · 2 = 사용법 오류.
"""
from __future__ import annotations

import os as _os

_os.environ.setdefault("GVSKB_AUDIT_DIR", "off")  # 말뭉치·실측 점검은 기관 감사 기록이 아니다(0.8 기본 켬 대응)

import argparse
import json
import sys
import time
from pathlib import Path

ROW_KEYS = ("file", "line", "rule", "decision", "severity", "confidence", "fingerprint")


def _tree_name(root: str) -> str:
    return Path(root).name


def take_snapshot(roots: list[str]) -> dict:
    """루트마다 scan_path 를 돌려 발견 행·제외 목록·소요 시간을 모은다."""
    from gvskb import __version__
    from gvskb.scanner import scan_path
    from gvskb.gate import gate_status

    out: dict = {"engine_version": __version__, "trees": {}}
    for root in roots:
        t0 = time.perf_counter()
        report = scan_path(root)
        rows = sorted(
            (
                {
                    "file": str(f.location.file).replace("\\", "/"),
                    "line": f.location.line or 0,
                    "rule": f.rule_id,
                    "decision": f.decision.value,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "fingerprint": f.match_fingerprint or "",
                }
                for f in report.findings
            ),
            key=lambda r: (r["file"], r["line"], r["rule"]),
        )
        if _tree_name(root) in out["trees"]:
            raise ValueError("동일한 이름의 사업이 있습니다.")
        gate = gate_status(report)
        out["trees"][_tree_name(root)] = {
            "deployment_hold": gate["deployment_hold"],
            "hold_reasons": gate.get("conditional_criteria") or [],
            "coverage_gap": gate.get("coverage_gap") or "",
            "verdict": gate["verdict"],
            "complete": bool(report.coverage.complete and report.scanned_files),
            "source": getattr(report.source_snapshot, "content_tree_hash", None),
            "profile": report.profile_digest, "rules": report.ruleset_digest,
            "root": root,
            "rows": rows,
            "skipped": sorted(({"path": s.path, "reason": s.reason} for s in report.skipped_files),
                              key=lambda x: x["path"]),
            "seconds": round(time.perf_counter() - t0, 2),
            "scanned": len(report.scanned_files),
        }
    return out


def _key(row: dict) -> tuple:
    return (row["file"], row["line"], row["rule"])


def _fp_key(row: dict) -> tuple:
    """지문 키 — 같은 룰·같은 자리(줄이 밀려도)를 한 발견으로 본다. 지문이 없는 행은 위치 키로 돌아간다."""
    return (row["rule"], row["fingerprint"]) if row.get("fingerprint") else _key(row)


def _all_fingerprinted(*row_lists: list[dict]) -> bool:
    rows = [r for rows in row_lists for r in rows]
    return bool(rows) and all(r.get("fingerprint") for r in rows)


def _find_hit(index: dict, lab: dict) -> tuple[dict | None, str | None]:
    """라벨에 맞는 행과 맞춘 방법('fingerprint' | 'location'). 지문이 없을 때만 file·line·rule."""
    fp = lab.get("fingerprint")
    if fp:
        key = (lab.get("rule"), fp)
        hit = index["fp"].get(key)
        if key in index["fp"] and hit is None:
            return None,"changed"
        if hit is not None:
            if lab.get("file") and hit["file"] != str(lab["file"]).replace(chr(92),"/"):
                return None, "changed"
            return hit, "fingerprint"
        return None, "changed" if (lab.get("file"),lab.get("line"),lab.get("rule")) in index["loc"] else None
    if lab.get("file") is not None and lab.get("line") is not None:
        hit = index["loc"].get((str(lab["file"]).replace("\\", "/"), int(lab["line"]), lab.get("rule")))
        if hit is not None:
            return hit, "location"
    return None, None


def _index(tree: dict) -> dict:
    rows = tree.get("rows", [])
    fp = {}
    for r in rows:
        if r.get("fingerprint"):
            key = (r["rule"],r["fingerprint"])
            fp[key] = r if key not in fp else None
    return {
        "fp": fp,
        "loc": {(r["file"], r["line"], r["rule"]): r for r in rows},
    }


def diff_snapshots(before: dict, after: dict) -> dict:
    """트리별 {added, removed, changed, seconds_before, seconds_after}.

    두 스냅샷 모두 지문이 있으면 지문으로 짝을 맞춘다(줄이 밀린 발견은 '같은 발견'). 한쪽이라도 지문이 없는
    옛 스냅샷이면 file·line·rule 로 맞춘다.
    """
    out: dict = {}
    for tree in sorted(set(before.get("trees", {})) | set(after.get("trees", {}))):
        a = before.get("trees", {}).get(tree, {})
        b = after.get("trees", {}).get(tree, {})
        key = _fp_key if _all_fingerprinted(a.get("rows", []), b.get("rows", [])) else _key
        ra = {key(r): r for r in a.get("rows", [])}
        rb = {key(r): r for r in b.get("rows", [])}
        added = [rb[k] for k in sorted(rb.keys() - ra.keys())]
        removed = [ra[k] for k in sorted(ra.keys() - rb.keys())]
        changed = [
            {"before": ra[k], "after": rb[k]}
            for k in sorted(ra.keys() & rb.keys())
            if (ra[k]["decision"], ra[k]["confidence"]) != (rb[k]["decision"], rb[k]["confidence"])
        ]
        out[tree] = {
            "added": added, "removed": removed, "changed": changed,
            "hold_before": a.get("deployment_hold"), "hold_after": b.get("deployment_hold"),
            "hold_removed": a.get("deployment_hold") is True and b.get("deployment_hold") is False,
            "seconds_before": a.get("seconds"), "seconds_after": b.get("seconds"),
            "count_before": len(ra), "count_after": len(rb),
        }
    return out


def evaluate_labels(snapshot: dict, labels: list[dict]) -> list[dict]:
    """라벨과 스냅샷을 대조해 위반 목록을 돌려준다(비어 있으면 통과)."""
    violations: list[dict] = []
    indexes: dict[str, dict] = {}
    for lab in labels:
        tree = snapshot.get("trees", {}).get(lab["tree"])
        if tree is None:
            continue    # 이 PC 에 없는 트리는 판정하지 않는다(라벨이 틀린 것이 아니다)
        index = indexes.setdefault(lab["tree"], _index(tree))
        hit, how = _find_hit(index, lab)
        verdict = lab["verdict"]
        where = {"matched_by": how} if how else {}
        if how == "changed":
            violations.append({**lab, **where, "problem": "같은 위치의 근거가 변경됨. 재판정 필요"})
        elif verdict == "tp" and hit is None:
            violations.append({**lab, "problem": "미탐 후퇴 — 참 양성으로 라벨된 발견이 사라짐"})
        elif verdict == "fp" and hit is not None:
            violations.append({**lab, **where, "hit_line": hit["line"],
                               "problem": f"오탐 재발 — {hit['decision']}/{hit['confidence']} 로 다시 보고됨"})
        elif verdict == "fp-block" and hit is not None and hit["decision"] == "block":
            violations.append({**lab, **where, "hit_line": hit["line"], "problem": "차단 재발 — 정화·안전 값인데 다시 차단됨"})
        elif verdict == "tp-block" and (hit is None or hit["decision"] != "block"):
            violations.append({**lab, **where, "problem": "차단 후퇴 — 차단이어야 할 발견이 사라지거나 경고로 내려감"})
    return violations


def _tally(snapshot: dict, labels: list[dict], key_of) -> dict[str, dict]:
    """라벨을 `key_of(label)` 로 묶어 **탐지 지표와 정책 지표를 따로** 센다(36차, 2026-10-15).

    - 탐지: `tp`(있어야 하고 있음) · `fn`(있어야 하는데 없음) · `fp_reported`(없어야 하는데 있음) ·
      `fp_suppressed`(없어야 하고 없음). **`tp`·`tp-block`·`fp` 라벨만** 쓴다.
    - 정책: `block_overreach`(fp-block 인데 차단) · `block_regression`(tp-block 인데 차단이 아니거나 없음).
      `fp-block` 은 "경고는 남아도 된다"는 라벨이라 **탐지의 진위를 말하지 않는다** — 예전에는 이것을 FP 로
      세어 위반 0건인데 정밀도 0.0 이 찍혔다.
    - `unevaluated`: 이 PC 에 없는 트리의 라벨 수(분모에서 빠진다 — 빈 집계를 평가 완료로 읽지 않도록).
    `recall` 은 라벨된 회귀 사례의 **보존율**이다. 한 번도 탐지된 적 없는 취약 사례는 라벨에 없으므로 전체
    미탐률이 아니다.
    """
    out: dict[str, dict] = {}

    def slot_for(k: str) -> dict:
        return out.setdefault(k, {"labels": 0, "unevaluated": 0, "tp": 0, "fn": 0, "fp_reported": 0,
                                  "fp_suppressed": 0, "block_overreach": 0, "block_regression": 0})

    indexes: dict[str, dict] = {}
    for lab in labels:
        slot = slot_for(key_of(lab))
        slot["labels"] += 1
        tree = snapshot.get("trees", {}).get(lab["tree"])
        if tree is None:
            slot["unevaluated"] += 1
            continue
        hit, _how = _find_hit(indexes.setdefault(lab["tree"], _index(tree)), lab)
        if _how == "changed":
            slot["unevaluated"] += 1
            continue
        v = lab["verdict"]
        if v in ("tp", "tp-block"):
            slot["tp" if hit is not None else "fn"] += 1
            if v == "tp-block" and (hit is None or hit["decision"] != "block"):
                slot["block_regression"] += 1
        elif v == "fp":
            slot["fp_reported" if hit is not None else "fp_suppressed"] += 1
        elif v == "fp-block":
            if hit is not None and hit["decision"] == "block":
                slot["block_overreach"] += 1
    for slot in out.values():
        denom = slot["tp"] + slot["fp_reported"]
        slot["precision"] = round(slot["tp"] / denom, 3) if denom else None
        denom_r = slot["tp"] + slot["fn"]
        slot["recall"] = round(slot["tp"] / denom_r, 3) if denom_r else None
    return out


def precision_by_rule(snapshot: dict, labels: list[dict]) -> dict[str, dict]:
    """룰별 탐지·정책 지표 — `_tally` 참조."""
    return _tally(snapshot, labels, lambda lab: lab["rule"])


_LANG_EXT = {
    ".py": "python",
    ".js": "js-ts", ".jsx": "js-ts", ".mjs": "js-ts", ".cjs": "js-ts",
    ".ts": "js-ts", ".tsx": "js-ts", ".mts": "js-ts", ".cts": "js-ts",
}


def _language_of(file: str) -> str:
    """라벨의 파일 경로 → 언어 묶음(python / js-ts / other). 검토서 T1: 언어별로 따로 낸다."""
    return _LANG_EXT.get(Path(file).suffix.lower(), "other")


def precision_by_language(snapshot: dict, labels: list[dict]) -> dict[str, dict]:
    """언어 묶음별 탐지·정책 지표 — Python 과 JS/TS 의 성적을 한 숫자로 섞지 않는다."""
    return _tally(snapshot, labels, lambda lab: _language_of(lab["file"]))


def _print_diff(diff: dict) -> None:
    for tree, d in diff.items():
        flag = "SAME" if not (d["added"] or d["removed"] or d["changed"]) else "DIFF"
        print(f"{flag}  {d['count_before']}→{d['count_after']}  "
              f"{d['seconds_before']}s→{d['seconds_after']}s  {tree}")
        for r in d["removed"]:
            print(f"   - {r['file']}:{r['line']} {r['rule']} {r['decision']}/{r['confidence']}")
        for r in d["added"]:
            print(f"   + {r['file']}:{r['line']} {r['rule']} {r['decision']}/{r['confidence']}")
        for c in d["changed"]:
            b, a = c["before"], c["after"]
            print(f"   ~ {a['file']}:{a['line']} {a['rule']} {b['decision']}/{b['confidence']} → {a['decision']}/{a['confidence']}")


def migrate_labels(snapshot: dict, labels: list[dict], *, overwrite: bool = False) -> dict:
    """옛 라벨(file·line·rule)에 지문을 채운다. 스냅샷에 그 자리 발견 행이 있으면 그 행의 지문을, 없으면(오탐 라벨처럼
    지금은 발견이 없는 자리) 스냅샷 루트의 **소스 파일을 읽어** 같은 규칙으로 만든다. 라벨 목록을 제자리에서 고치고
    {filled_from_rows, filled_from_source, already, unmatched: [...]} 를 돌려준다.
    """
    from gvskb.fingerprint import fingerprint_from_source
    from gvskb.scanner import read_source_text

    out = {"filled_from_rows": 0, "filled_from_source": 0, "already": 0, "unmatched": []}
    indexes: dict[str, dict] = {}
    texts: dict[tuple[str, str], str | None] = {}
    for lab in labels:
        if lab.get("fingerprint") and not overwrite:
            out["already"] += 1
            continue
        tree = snapshot.get("trees", {}).get(lab.get("tree"))
        if tree is None:
            out["unmatched"].append({**lab, "why": "스냅샷에 없는 트리"})
            continue
        file = str(lab.get("file", "")).replace("\\", "/")
        row = indexes.setdefault(lab["tree"], _index(tree))["loc"].get((file, int(lab.get("line") or 0), lab.get("rule")))
        if row is not None and row.get("fingerprint"):
            lab["fingerprint"] = row["fingerprint"]
            out["filled_from_rows"] += 1
            continue
        key = (lab["tree"], file)
        if key not in texts:
            p = Path(tree.get("root", "")) / file
            texts[key] = read_source_text(p)[0] if p.is_file() else None
        text = texts[key]
        if text is None:
            out["unmatched"].append({**lab, "why": "소스 파일을 읽을 수 없음"})
            continue
        lab["fingerprint"] = fingerprint_from_source(text, lab["rule"], file, int(lab.get("line") or 0))
        out["filled_from_source"] += 1
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s1 = sub.add_parser("snapshot", help="실측 트리들을 검사해 스냅샷 JSON 으로")
    s1.add_argument("--out", required=True)
    s1.add_argument("roots", nargs="+")
    s2 = sub.add_parser("compare", help="두 스냅샷 비교 + 라벨 대조")
    s2.add_argument("before")
    s2.add_argument("after")
    s2.add_argument("--labels", help="라벨 JSON(저장소 밖)")
    s2.add_argument("--json", action="store_true")
    s2.add_argument("--expect-hold", action="append", default=[], metavar="TREE",
                     help="위험 대조군의 폴더명. 배포 보류가 없으면 비교 실패. 여러 번 지정 가능")
    s3 = sub.add_parser("check", help="스냅샷 하나를 라벨과 대조")
    s3.add_argument("snapshot")
    s3.add_argument("--labels", required=True)
    s3.add_argument("--json", action="store_true")
    s4 = sub.add_parser("migrate-labels", help="라벨에 지문(fingerprint)을 채운다 — 스냅샷 행 또는 소스 트리에서")
    s4.add_argument("snapshot", help="루트 경로가 적힌 스냅샷(지문이 있는 새 스냅샷)")
    s4.add_argument("--labels", required=True)
    s4.add_argument("--out", required=True, help="결과 라벨 JSON(같은 파일을 주면 덮어쓴다)")
    s4.add_argument("--overwrite", action="store_true", help="이미 지문이 있는 라벨도 다시 만든다")
    args = ap.parse_args(argv)

    if args.cmd == "snapshot":
        snap = take_snapshot(args.roots)
        Path(args.out).write_text(json.dumps(snap, ensure_ascii=False, indent=1), encoding="utf-8")
        for tree, t in snap["trees"].items():
            print(f"{t['seconds']:7.2f}s  findings={len(t['rows']):4d}  scanned={t['scanned']:4d}  {tree}")
        return 0
    if args.cmd == "migrate-labels":
        snap = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        labs = json.loads(Path(args.labels).read_text(encoding="utf-8"))
        res = migrate_labels(snap, labs, overwrite=args.overwrite)
        Path(args.out).write_text(json.dumps(labs, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"라벨 {len(labs)}건 — 행에서 {res['filled_from_rows']} · 소스에서 {res['filled_from_source']} · "
              f"이미 있음 {res['already']} · 못 채움 {len(res['unmatched'])}")
        for u in res["unmatched"]:
            print(f"  ? {u['tree']}/{u.get('file')}:{u.get('line')} {u.get('rule')} — {u['why']}")
        return 0 if not res["unmatched"] else 1

    labels: list[dict] = []
    if getattr(args, "labels", None):
        labels = json.loads(Path(args.labels).read_text(encoding="utf-8"))
    if args.cmd == "compare":
        before = json.loads(Path(args.before).read_text(encoding="utf-8"))
        after = json.loads(Path(args.after).read_text(encoding="utf-8"))
        diff = diff_snapshots(before, after)
        required = set(args.expect_hold) | {x["tree"] for x in labels if x.get("verdict") in {"tp","tp-block"}}
        missing_hold = sorted(k for k in required if after["trees"].get(k,{}).get("deployment_hold") is not True
                              and (k in args.expect_hold or "deployment_hold" in before["trees"].get(k,{})
                                   or "deployment_hold" in after["trees"].get(k,{})))
        if args.json:
            print(json.dumps({"diff": diff, "missing_hold": missing_hold, "violations": evaluate_labels(after, labels) if labels else [],
                              "precision": precision_by_rule(after, labels) if labels else {},
                              "by_language": precision_by_language(after, labels) if labels else {}},
                             ensure_ascii=False, indent=1))
        else:
            _print_diff(diff)
            for k, entry in diff.items():
                if entry["hold_removed"]:
                    print(f"배포 보류 해제 · {k}")
            for k in missing_hold:
                print(f"위험 대조군 배포 보류 누락 · {k}", file=sys.stderr)
        target = after
    else:
        target = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        if args.json:
            print(json.dumps({"violations": evaluate_labels(target, labels),
                              "precision": precision_by_rule(target, labels),
                              "by_language": precision_by_language(target, labels)}, ensure_ascii=False, indent=1))

    gaps = sorted({x["tree"] for x in labels if x["tree"] not in target.get("trees", {})} |
                  {k for k,t in target.get("trees", {}).items() if t.get("complete") is False})
    if args.cmd == "compare":
        for k,t in before["trees"].items():
            now = target["trees"].get(k, {})
            if not now or any(t.get(x) != now.get(x) for x in ("source", "profile")) or t.get("complete") is False:
                gaps.append(k)
    if gaps or (getattr(args, "labels", None) and not labels):
        print(f"검증 누락 또는 범위 변경 {len(set(gaps))}건. 재검증 필요", file=sys.stderr)
        return 2
    if args.cmd == "compare" and missing_hold:
        return 1
    if not labels:
        return 0
    violations = evaluate_labels(target, labels)
    if not args.json:
        def _line(name: str, p: dict) -> str:
            return (f"  {name:32s} tp={p['tp']} fn={p['fn']} fp_reported={p['fp_reported']} "
                    f"fp_suppressed={p['fp_suppressed']} precision={p['precision']} recall(보존율)={p['recall']}"
                    f" | 차단과잉={p['block_overreach']} 차단후퇴={p['block_regression']}"
                    f" | 라벨 {p['labels']} (미평가 {p['unevaluated']})")
        for rule, p in sorted(precision_by_rule(target, labels).items()):
            print(_line(rule, p))
        for lang, p in sorted(precision_by_language(target, labels).items()):
            print(_line(f"[{lang}]", p))
        for v in violations:
            via = f" (지문 대응, 지금 줄 {v['hit_line']})" if v.get("matched_by") == "fingerprint" else ""
            print(f"VIOLATION  {v['tree']}/{v['file']}:{v['line']} {v['rule']} [{v['verdict']}] — {v['problem']}{via}")
        print(f"라벨 {len(labels)}건 대조 — 위반 {len(violations)}건")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    raise SystemExit(main())

"""검토 기한이 지난 승인 룰을 기준(출처 등록부) 단위로 묶어 보고, 최신판이 확인된 기준만 인용하는 룰의 기한을 갱신한다.

    python scripts/review_rules.py --check                    # 만료 룰을 '갱신 가능 / 보류(이유)' 로 묶어 적는다. 보류가 있으면 종료 코드 1 은 아니다(정보용)
    python scripts/review_rules.py --apply --as-of 2026-12-12 # 갱신 가능 룰의 verified_at 을 as-of 로, review_due 를 as-of + --months(기본 6) 로 고쳐 쓴다

왜. `gvskb validate-rules` 의 WARN `review-due-expired` 는 "언제 봤는지"만 알고 "무엇을 봐야 하는지"는 모른다. 룰이 낡는 가장 흔한 이유는
인용한 기준 문서가 개정되는 것이므로, 기준의 최신판 확인(`rules/SOURCES.yaml` 의 `checked_at`)을 룰의 재검토 근거로 삼는다.

갱신 가능 = 만료된 승인 룰이고, 인용한 기준(kind 가 법령·공공기준·국제기준·위협정보) 이 하나 이상 있고, 그 기준 전부가
  (1) as-of 이전 90일 안에 checked_at 이 적혀 있고 (2) superseded_by 가 없다.
보류 = 기준을 하나도 인용하지 않음(사람이 룰 자체를 봐야 함) · 확인 안 된 기준 인용 · 후속 판이 나온 기준 인용.

고치는 것은 머리말의 `verified_at:`·`review_due:` 두 줄뿐이다(글자 단위, CRLF 보존). 룰 ID·판정 필드는 건드리지 않고
두 필드는 룰셋 요약(digest) 밖이므로 잠금도 바뀌지 않는다.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from gvskb import sources as srcmod  # noqa: E402
from gvskb.loader import load_all_rules  # noqa: E402

STANDARD_KINDS = {"법령", "공공기준", "국제기준", "위협정보"}
FRESH_DAYS = 90
_FM_RE = re.compile(r"^---\r?\n(.*?)\r?\n---", re.S)


def classify(rules_dir: Path, as_of: date) -> tuple[list, dict[str, list]]:
    """(갱신 가능 [(rule, [기준 key])], 보류 {이유: [(rule, 상세)]})"""
    entries = srcmod.by_key(rules_dir)
    ok: list = []
    hold: dict[str, list] = defaultdict(list)
    for r in sorted(load_all_rules(rules_dir), key=lambda x: x.id):
        if r.status.value != "approved" or r.review_due is None or r.review_due >= as_of:
            continue
        keys: list[str] = []
        for s in r.sources:
            e = srcmod.resolve(rules_dir, s.publisher, s.document)
            if e is not None and e.kind in STANDARD_KINDS and e.key not in keys:
                keys.append(e.key)
        if not keys:
            hold["기준 인용 없음 — 룰 자체를 사람이 다시 본다"].append((r, ""))
            continue
        superseded = [k for k in keys if entries[k].superseded_by]
        if superseded:
            hold["후속 판이 나온 기준 인용 — 조항을 옮긴 뒤 갱신"].append((r, ", ".join(f"{k}→{entries[k].superseded_by}" for k in superseded)))
            continue
        stale = [k for k in keys if entries[k].checked_at is None or (as_of - entries[k].checked_at).days > FRESH_DAYS]
        if stale:
            hold["최신판 확인 안 된 기준 인용 — SOURCES.yaml checked_at 을 채운 뒤"].append((r, ", ".join(stale)))
            continue
        ok.append((r, keys))
    return ok, hold


def _rewrite_dates(text: str, verified_at: date, review_due: date) -> str | None:
    m = _FM_RE.match(text)
    if not m:
        return None
    fm = m.group(1)
    # (\r?) 를 붙잡아 CRLF 파일의 줄 끝을 그대로 둔다
    new_fm, n1 = re.subn(r"(?m)^verified_at:\s*\S+[ \t]*(\r?)$", rf"verified_at: {verified_at.isoformat()}\1", fm)
    new_fm, n2 = re.subn(r"(?m)^review_due:\s*\S+[ \t]*(\r?)$", rf"review_due: {review_due.isoformat()}\1", new_fm)
    if n1 != 1 or n2 != 1:
        return None
    return text[: m.start(1)] + new_fm + text[m.end(1):]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules-dir", type=Path, default=REPO / "rules")
    ap.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="기준일(YYYY-MM-DD, 기본 오늘)")
    ap.add_argument("--months", type=int, default=6, help="새 review_due = as-of + 이 달수(기본 6)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    rules_dir: Path = a.rules_dir
    ok, hold = classify(rules_dir, a.as_of)
    entries = srcmod.by_key(rules_dir)

    by_key: dict[str, list[str]] = defaultdict(list)
    for r, keys in ok:
        for k in keys:
            by_key[k].append(r.id)
    print(f"기준일 {a.as_of.isoformat()} · 만료된 승인 룰 {len(ok) + sum(len(v) for v in hold.values())}건")
    print(f"\n갱신 가능 {len(ok)}건 — 인용 기준 전부 최신판 확인됨(checked_at ≤ {FRESH_DAYS}일), 후속 판 없음")
    for k, ids in sorted(by_key.items(), key=lambda kv: -len(kv[1])):
        e = entries[k]
        print(f"  {len(ids):4d}  {e.label}  (확인 {e.checked_at})")
    for reason, items in hold.items():
        print(f"\n보류 {len(items)}건 — {reason}")
        for r, detail in items[:40]:
            print(f"  {r.id:36s} review_due={r.review_due}  {detail}")
        if len(items) > 40:
            print(f"  … 외 {len(items) - 40}건")
    if a.check:
        return 0

    # 달 단위로 맞춘다(같은 날짜, --months 달 뒤)
    y, mth = a.as_of.year, a.as_of.month + a.months
    y += (mth - 1) // 12
    mth = (mth - 1) % 12 + 1
    try:
        new_due = date(y, mth, a.as_of.day)
    except ValueError:
        new_due = date(y, mth, 28)
    id_to_path: dict[str, Path] = {}
    for p in rules_dir.rglob("*.md"):
        if p.name.upper() in {"README.MD", "CATALOG.MD", "CHANGELOG.MD"}:
            continue
        head = p.read_bytes()[:4000].decode("utf-8", errors="replace")
        m = re.search(r"(?m)^id:\s*(\S+)\s*$", head)
        if m:
            id_to_path[m.group(1)] = p
    changed = 0
    failed: list[str] = []
    for r, _ in ok:
        p = id_to_path.get(r.id)
        if p is None:
            failed.append(f"{r.id}: 파일을 찾지 못함")
            continue
        raw = p.read_bytes().decode("utf-8")
        new = _rewrite_dates(raw, a.as_of, new_due)
        if new is None:
            failed.append(f"{r.id}: verified_at/review_due 줄이 머리말에 정확히 한 번씩 있어야 합니다")
            continue
        if new != raw:
            p.write_bytes(new.encode("utf-8"))
            changed += 1
    print(f"\n고침 {changed}건 → verified_at {a.as_of.isoformat()} · review_due {new_due.isoformat()}")
    for f in failed:
        print("  실패:", f)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

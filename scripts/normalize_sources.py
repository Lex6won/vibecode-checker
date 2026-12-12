"""룰 머리말 `sources:` 를 출처 등록부(rules/SOURCES.yaml) 정본으로 맞춘다.

    python scripts/normalize_sources.py --check     # 바꿀 것이 있으면 목록을 적고 종료 코드 1 (시험·CI 용)
    python scripts/normalize_sources.py --apply     # 머리말의 sources 블록만 글자 단위로 고쳐 쓴다

고치는 것은 publisher·document·version·item·url 뿐이고, 주석·다른 키·본문·룰 ID·판정 필드는 건드리지 않는다
(룰셋 지문은 출처를 보지 않으므로 버전도 움직이지 않는다). 등록부에 없는 출처는 바꾸지 않고 '미등록'으로 보고한다 —
그런 출처는 등록부에 항목(또는 별칭)을 더한 뒤 다시 돌린다.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from gvskb import sources as srcmod  # noqa: E402

SKIP = {"README.md", "CATALOG.md"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules-dir", type=Path, default=REPO / "rules")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    rules_dir: Path = a.rules_dir
    total_changed = 0
    files_changed: list[tuple[Path, int]] = []
    unknown: dict[tuple[str, str], list[str]] = {}
    for md in sorted(rules_dir.rglob("*.md")):
        if md.name in SKIP:
            continue
        raw = md.read_bytes().decode("utf-8")
        crlf = "\r\n" in raw                      # 작업 트리의 줄 끝(autocrlf)을 그대로 지킨다
        text = raw.replace("\r\n", "\n")
        new, changed, unk = srcmod.rewrite_frontmatter(rules_dir, text)
        if crlf:
            new = new.replace("\n", "\r\n")
        for u in unk:
            unknown.setdefault((str(u.get("publisher")), str(u.get("document"))), []).append(md.relative_to(rules_dir).as_posix())
        if changed:
            files_changed.append((md, changed))
            total_changed += changed
            if a.apply:
                md.write_bytes(new.encode("utf-8"))
    for md, n in files_changed:
        print(f"{'고침' if a.apply else '바꿀 것'}: {md.relative_to(rules_dir).as_posix()} ({n}건)")
    for (pub, doc), files in sorted(unknown.items()):
        print(f"미등록 출처: {pub} | {doc} — {len(files)}개 룰 (예: {files[0]})")
    print(f"요약: 출처 항목 {total_changed}건 / 파일 {len(files_changed)}개 · 미등록 출처 {len(unknown)}종")
    if a.check and (total_changed or unknown):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

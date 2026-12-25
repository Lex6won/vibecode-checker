"""배포 전 소스 대조 — `gvskb verify-tree <폴더> --report <점검 결과 JSON>`(0.9 P2, 2026-12-10).

왜. 보안성검토 결과(관리적 분야)는 「보안검증이 완료된 산출물만 운영환경에 반영」·「기능개선·구성요소 변경 시 보안취약점 재점검」을 요구한다.
점검 보고서에는 읽은 파일별 내용 해시(``source_snapshot.file_hashes``)와 묶음 지문이 남지만, 배포하려는 소스가 **그 소스인지** 확인할
도구가 없었다 — 점검 뒤 한 줄을 고쳐 배포해도 보고서만으로는 구분되지 않는다. 이 명령이 같은 규칙(``scanner.read_source_text``)으로
다시 해시를 만들어 대조한다.

결과: ``same``(점검한 파일 전부 같고 새 소스 없음) · ``changed``(내용이 바뀐 파일) · ``missing``(점검 뒤 사라진 파일) ·
``added``(점검에 없던 소스 파일 — 같은 확장자, 기본 제외 폴더 밖). 하나라도 있으면 종료 1 — 재점검 대상이다.
보고서에 파일 해시가 없으면(0.6 이전 결과·파일 1개 검사) 판정 불가(종료 3).
"""
from __future__ import annotations

import json
import os
from pathlib import Path


def _report_hashes(report: dict) -> tuple[dict[str, str], str | None]:
    snap = report.get("source_snapshot") or {}
    return dict(snap.get("file_hashes") or {}), snap.get("content_tree_hash")


def verify_tree(root: Path, report: dict) -> dict:
    """``{"state": same|changed|undetermined, "changed": [...], "missing": [...], "added": [...], "checked": n, ...}``."""
    from .scanner import DEFAULT_EXCLUDE_DIRS, content_tree_hash, read_source_text, source_digest

    recorded, tree_hash = _report_hashes(report)
    if not recorded:
        return {"state": "undetermined", "reason": "보고서에 파일별 내용 해시(source_snapshot.file_hashes)가 없음 — 0.6 이전 결과이거나 파일 하나만 검사한 결과",
                "changed": [], "missing": [], "added": [], "checked": 0}
    root = Path(root)
    current: dict[str, str] = {}
    changed: list[str] = []
    missing: list[str] = []
    unreadable: list[str] = []
    raw_assets = {b["path"].replace("\\", "/") for b in report.get("vendor_bundles", [])
                  if b.get("sha256") and b.get("path")}
    for rel, digest in sorted(recorded.items()):
        f = root / rel
        if not f.is_file():
            missing.append(rel)
            continue
        if rel in raw_assets:
            import hashlib
            try:
                with f.open("rb") as stream:
                    h = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(65536), b""):
                        h.update(chunk)
                    now = h.hexdigest()
            except OSError:
                unreadable.append(rel)
                continue
        else:
            text, why = read_source_text(f)
            if text is None:
                unreadable.append(f"{rel} ({why})")
                continue
            now = source_digest(text)
        current[rel] = now
        if now != digest:
            changed.append(rel)
    exts = {Path(r).suffix.lower() for r in recorded if Path(r).suffix}
    # 검사가 **보고 건너뛴** 파일(벤더 번들·빌드 산출물·크기 상한)은 해시가 없다 — '새 파일'로 세면 같은 소스를 다르다고 한다.
    known = set(recorded) | {str((s or {}).get("path") or "").replace("\\", "/") for s in (report.get("skipped_files") or [])}
    added: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDE_DIRS and not d.startswith(".git")]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if rel in known or p.suffix.lower() not in exts:
                continue
            added.append(rel)
    added.sort()
    state = "same" if not (changed or missing or added or unreadable) else "changed"
    recomputed = content_tree_hash(current) if state == "same" else None
    return {
        "state": state, "checked": len(recorded), "changed": changed, "missing": missing, "added": added[:200],
        "added_count": len(added), "unreadable": unreadable,
        "report_tree_hash": tree_hash, "current_tree_hash": recomputed,
        "report_engine_version": report.get("engine_version"), "report_generated_at": report.get("generated_at"),
        "report_verdict": (report.get("gate") or {}).get("verdict"),
    }


def load_report(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def format_result(r: dict) -> str:
    if r["state"] == "undetermined":
        return f"판정 불가 — {r['reason']}"
    head = (f"점검한 소스와 같음 — 파일 {r['checked']}개 내용 일치, 새 소스 없음(지문 {str(r.get('report_tree_hash') or '')[:16]})"
            if r["state"] == "same" else
            f"점검한 소스와 다름 — 바뀜 {len(r['changed'])} · 사라짐 {len(r['missing'])} · 새 파일 {r['added_count']}"
            + (f" · 읽지 못함 {len(r['unreadable'])}" if r["unreadable"] else "") + " → 재점검한 뒤 배포하세요")
    lines = [head, f"  점검 보고서: {r.get('report_generated_at') or '?'} · 체커 {r.get('report_engine_version') or '?'} · 판정 {r.get('report_verdict') or '?'}"]
    for label, key in (("바뀜", "changed"), ("사라짐", "missing"), ("새 파일", "added"), ("읽지 못함", "unreadable")):
        for x in r.get(key, [])[:20]:
            lines.append(f"  {label}: {x}")
    return "\n".join(lines)

"""위협정보 투명성 로그(0.8-5, 2026-12-05) — 어떤 위협정보가 언제 어디서 들어왔는지, 변조 감지 사슬로 남긴다.

왜. 폐쇄망 서버의 판정은 "그날 캐시에 있던 위협정보"에 달려 있다. 지금은 스탬프(현재 상태)만 있어 **이력**이 없다 — 어제 서명
없는 번들이 들어왔다가 오늘 서명본으로 덮였으면, 어제 판정이 무엇에 근거했는지 아무도 답할 수 없다. 이 로그는 반입·갱신·거부
사건을 시간순으로 적고, 각 줄이 앞 줄과 해시로 이어져 고치거나 지우면 드러난다(`gvskb intel-log --verify`). `status --json` 과
포털 /health 가 요약을 읽는다.

**서명은 아니다.** 해시 사슬은 변조를 *드러내지만* 외부자가 전체를 다시 쓰는 것은 막지 못한다. 전체 서명(HSM·키 보유 주체)은
0.9 결정 사항이라 여기서는 정직하게 '해시 사슬'이라고만 부른다.

위치: 캐시 폴더(`GVSKB_CACHE_DIR` 또는 `~/.gvskb/cache`)의 `intel-log.jsonl`. 끄는 길은 없다 — 위협정보가 바뀐 사실은 항상 남는다.
쓰기 실패는 stderr 한 줄로 알리고 반입을 막지 않는다(감사로그와 같은 원칙).
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

LOG_NAME = "intel-log.jsonl"
GENESIS = "genesis"
ACTIONS = ("update", "intel_sync", "bundle_import", "bundle_reject", "registry_meta_import", "registry_meta_reject", "promote")


def log_path(cache_dir: Path | None = None) -> Path:
    if cache_dir is None:
        from .cache import default_cache_dir
        cache_dir = default_cache_dir()
    return Path(cache_dir) / LOG_NAME


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _canonical(row: dict) -> str:
    return json.dumps({k: v for k, v in row.items() if k not in ("chain", "prev_chain")}, ensure_ascii=False, sort_keys=True)


def _chain(prev: str, row: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canonical(row)).encode("utf-8")).hexdigest()[:24]


def _last_chain(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = ""
    with path.open("rb") as fh:
        for raw in fh:
            if raw.strip():
                last = raw.decode("utf-8", errors="replace").strip()
    if not last:
        return GENESIS
    try:
        return str(json.loads(last).get("chain") or GENESIS)
    except json.JSONDecodeError:
        return hashlib.sha256(last.encode("utf-8")).hexdigest()[:24]


def record(action: str, *, sources: list[dict] | list[str] | None = None, ok: bool = True, signed: bool | None = None,
           key_id: str | None = None, unsigned_import: bool = False, bundle_sha256: str | None = None,
           error: str | None = None, tool: str = "", cache_dir: Path | None = None, **extra) -> dict | None:
    """사건 1건을 덧붙인다. 반환: 적은 행(실패하면 None). sources 는 [{"id", "item_count"?, "as_of"?}] 또는 id 목록."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action!r}")
    from gvskb import __version__

    norm = []
    for s in sources or []:
        if isinstance(s, str):
            norm.append({"id": s})
        elif isinstance(s, dict) and s.get("id"):
            norm.append({k: v for k, v in s.items() if k in ("id", "item_count", "as_of", "sha256") and v is not None})
    row = {
        "ts": _now(), "action": action, "ok": bool(ok), "tool": tool or action, "engine_version": __version__,
        "sources": sorted(norm, key=lambda d: d["id"]), "signed": signed, "key_id": key_id,
        "unsigned_import": bool(unsigned_import), "bundle_sha256": bundle_sha256, "error": (error or None),
    }
    for k, v in extra.items():
        if v is not None and k not in row:
            row[k] = v
    path = log_path(cache_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        prev = _last_chain(path)
        row["prev_chain"] = prev
        row["chain"] = _chain(prev, row)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row
    except OSError as exc:
        print(f"[gvskb] ⚠ intel log write failed: {exc}", file=sys.stderr)
        return None


def read(n: int | None = None, cache_dir: Path | None = None) -> list[dict]:
    """전부(또는 최근 n 건). 깨진 줄은 {"_corrupt": …} 로 남긴다(숨기지 않는다)."""
    path = log_path(cache_dir)
    if not path.exists():
        return []
    rows: list[dict] = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        try:
            rows.append(json.loads(ln))
        except json.JSONDecodeError:
            rows.append({"_corrupt": ln[:80]})
    return rows[-n:] if n else rows


def verify(cache_dir: Path | None = None) -> dict:
    """사슬 검증 — {ok, rows, broken_at(1-based|None), reason}. 파일 없음은 ok(기록 0건)."""
    path = log_path(cache_dir)
    if not path.exists():
        return {"ok": True, "rows": 0, "broken_at": None, "reason": ""}
    prev = GENESIS
    rows = 0
    for i, ln in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not ln.strip():
            continue
        try:
            row = json.loads(ln)
        except json.JSONDecodeError:
            return {"ok": False, "rows": rows, "broken_at": i, "reason": "json"}
        rows += 1
        if row.get("prev_chain") != prev or row.get("chain") != _chain(prev, row):
            return {"ok": False, "rows": rows, "broken_at": i, "reason": "chain"}
        prev = row["chain"]
    return {"ok": True, "rows": rows, "broken_at": None, "reason": ""}


def summary(cache_dir: Path | None = None) -> dict:
    """status/health 용 — 건수·마지막 반입·마지막 반입의 서명 여부·사슬 상태·최근 거부."""
    v = verify(cache_dir)
    rows = [r for r in read(None, cache_dir) if "_corrupt" not in r]
    imports = [r for r in rows if r.get("ok") and r.get("action") in ("update", "intel_sync", "bundle_import", "registry_meta_import", "promote")]
    rejects = [r for r in rows if not r.get("ok") or r.get("action", "").endswith("_reject")]
    last = imports[-1] if imports else None
    return {
        "entries": len(rows),
        "chain_ok": v["ok"],
        "broken_at": v["broken_at"],
        "last_import_at": last.get("ts") if last else None,
        "last_action": last.get("action") if last else None,
        "last_signed": (last.get("signed") if last else None),
        "last_unsigned_import": bool(last.get("unsigned_import")) if last else False,
        "last_sources": [s.get("id") for s in (last.get("sources") or [])] if last else [],
        "reject_count": len(rejects),
        "last_reject_at": rejects[-1].get("ts") if rejects else None,
        "path": str(log_path(cache_dir)),
    }


def format_rows(rows: list[dict]) -> str:
    out = []
    for r in rows:
        if "_corrupt" in r:
            out.append(f"  ?? 손상된 줄: {r['_corrupt']}")
            continue
        src = ", ".join(f"{s.get('id')}{'(' + str(s['item_count']) + ')' if s.get('item_count') is not None else ''}" for s in r.get("sources") or []) or "-"
        sig = "서명 확인" if r.get("signed") else ("서명 없음(예외 반입)" if r.get("unsigned_import") else ("서명 없음" if r.get("signed") is False else "서명 해당 없음"))
        state = "OK " if r.get("ok") else "거부"
        tail = f" — {r['error']}" if r.get("error") else ""
        out.append(f"  {r.get('ts', '?')}  {state} {r.get('action', '?'):<22} {src}  · {sig}{tail}")
    return "\n".join(out) if out else "  (기록 없음)"

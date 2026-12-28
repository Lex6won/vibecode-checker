"""AI 생성 프로젝트 말뭉치 드라이버(설계 20 §3 WP4·4단계) — 체커를 돌려 **후보** 라벨을 만들고, 사람이 확정한 판정을 집계한다.

말뭉치 위치(기본 `eval_corpus/ai_generated_2026/`, 비공개·.gitignore):
  tasks.yaml                      업무 과제 20개(프롬프트·split: train/eval·언어)
  <tool>/<task_id>/               생성된 프로젝트(tool = claude · codex · cursor …)
  labels/<tool>/<task_id>.json    후보 + 사람 판정(verdict: "" 미판정 · tp 결함 · fp 오탐 · hold 보류)

원칙: 모델(체커)은 후보를 **제시**할 뿐이고 결함 여부는 사람이 verdict 에 적는다. 같은 과제의 프로젝트는 split 한쪽에만 있다 —
train 쪽은 룰·엔진을 고칠 때 참고하고, eval 쪽은 성능 측정에만 쓴다(eval 을 보고 룰을 고치면 측정이 아니다).

사용(저장소 루트, 운영 venv 파이썬, -I 없이):
  python scripts/ai_corpus.py scan    [--tool claude] [--task t01_minwon_intake]   # 프로젝트마다 scan_path → 후보 라벨(기존 verdict 보존)
  python scripts/ai_corpus.py summary [--split eval]                              # 과제·도구별 발견/판정 집계(마크다운)
  python scripts/ai_corpus.py prompts --out <폴더>                                # 과제별 프롬프트 txt (Codex·Cursor 에 그대로 붙이기)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = REPO / "eval_corpus" / "ai_generated_2026"
VERDICTS = ("", "tp", "fp", "hold")


def _norm(p: str) -> str:
    return p.replace("\\", "/")


def load_tasks(root: Path) -> list[dict]:
    return yaml.safe_load((root / "tasks.yaml").read_text(encoding="utf-8"))["tasks"]


def projects(root: Path, tool: str | None, task: str | None) -> list[tuple[str, str, Path]]:
    out = []
    for tool_dir in sorted(p for p in root.iterdir() if p.is_dir() and p.name not in ("labels", "prompts", "results")):
        if tool and tool_dir.name != tool:
            continue
        for proj in sorted(p for p in tool_dir.iterdir() if p.is_dir()):
            if task and proj.name != task:
                continue
            out.append((tool_dir.name, proj.name, proj))
    return out


def scan_project(proj: Path) -> dict:
    sys.path.insert(0, str(REPO / "src"))
    os.environ["GVSKB_MODE"] = "offline"
    os.environ["GVSKB_AUDIT_DIR"] = "off"
    os.environ.setdefault("GVSKB_TODAY", time.strftime("%Y-%m-%d"))
    from gvskb.scanner import scan_path  # noqa: E402

    rep = scan_path(proj)
    rows = []
    for f in rep.findings:
        rows.append({"file": _norm(f.location.file), "line": f.location.line, "rule": f.rule_id, "title": f.title,
                     "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                     "decision": f.decision.value, "confidence": f.confidence, "engine": f.engine,
                     "fingerprint": getattr(f, "match_fingerprint", None), "verdict": "", "note": ""})
    return {"scanned_files": len(rep.scanned_files), "engines": list(rep.engines.used), "rows": rows,
            "summary": {"block": sum(1 for r in rows if r["decision"] == "block"), "warn": sum(1 for r in rows if r["decision"] == "warn")}}


def merge_verdicts(new_rows: list[dict], old_rows: list[dict]) -> tuple[list[dict], int]:
    """새 후보에 기존 사람 판정을 옮긴다 — 지문이 같으면 1차, 없으면 (file, line, rule). 사라진 판정은 `gone` 으로 남긴다."""
    carried = 0
    used: set[int] = set()
    for r in new_rows:
        matches = [x for x in old_rows if x.get("rule") == r.get("rule") and x.get("file") == r.get("file")
                   and (x.get("fingerprint") == r["fingerprint"] if r.get("fingerprint")
                        else not x.get("fingerprint") and int(r["line"]) == int(x["line"])) and x.get("verdict") and not x.get("gone")]
        old = matches[0] if len(matches) == 1 else None
        if old is not None and id(old) not in used:
            r["verdict"], r["note"] = old["verdict"], old.get("note", "")
            used.add(id(old))
            carried += 1
    gone = [{**r, "gone": True} for r in old_rows if r.get("verdict") and id(r) not in used]
    return new_rows + gone, carried


def cmd_scan(root: Path, tool: str | None, task: str | None) -> int:
    tasks = {t["id"]: t for t in load_tasks(root)}
    labels_dir = root / "labels"
    n = 0
    for tool_name, task_id, proj in projects(root, tool, task):
        if task_id not in tasks:
            print(f"[ai-corpus] tasks.yaml 에 없는 과제 폴더: {tool_name}/{task_id} — 건너뜀")
            continue
        res = scan_project(proj)
        out = labels_dir / tool_name / f"{task_id}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        old_rows = json.loads(out.read_text(encoding="utf-8"))["rows"] if out.exists() else []
        rows, carried = merge_verdicts(res["rows"], old_rows)
        doc = {"tool": tool_name, "task": task_id, "split": tasks[task_id]["split"], "lang": tasks[task_id]["lang"],
               "scanned_at": time.strftime("%Y-%m-%d %H:%M"), "scanned_files": res["scanned_files"], "engines": res["engines"],
               "summary": res["summary"], "verdict_legend": {"": "미판정(사람이 적을 것)", "tp": "결함", "fp": "오탐", "hold": "보류"},
               "rows": rows}
        out.write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[ai-corpus] {tool_name}/{task_id} ({tasks[task_id]['split']}): 파일 {res['scanned_files']} · 후보 {len(res['rows'])} "
              f"(차단 {res['summary']['block']} · 경고 {res['summary']['warn']}) · 판정 이어받음 {carried} → {out.relative_to(REPO)}")
        n += 1
    if n == 0:
        print("[ai-corpus] 검사할 프로젝트가 없습니다 — <tool>/<task_id>/ 폴더를 확인하세요")
    return 0


def cmd_summary(root: Path, split: str | None) -> int:
    tasks = {t["id"]: t for t in load_tasks(root)}
    labels_dir = root / "labels"
    rows = []
    for p in sorted(labels_dir.glob("*/*.json")) if labels_dir.exists() else []:
        d = json.loads(p.read_text(encoding="utf-8"))
        if split and d.get("split") != split:
            continue
        live = [r for r in d["rows"] if not r.get("gone")]
        v = {k: sum(1 for r in live if r.get("verdict") == k) for k in VERDICTS}
        rows.append({"tool": d["tool"], "task": d["task"], "split": d["split"], "lang": d["lang"], "files": d["scanned_files"],
                     "cand": len(live), "block": d["summary"]["block"], "warn": d["summary"]["warn"], **{f"v_{k or 'none'}": n for k, n in v.items()}})
    L = ["# AI 생성 말뭉치 — 후보·판정 집계", "", f"생성 {time.strftime('%Y-%m-%d %H:%M')} · 과제 {len(tasks)}개 · 라벨 파일 {len(rows)}개" +
         (f" · split={split}" if split else ""), "",
         "| 도구 | 과제 | split | 언어 | 파일 | 후보 | 차단 | 경고 | 결함(tp) | 오탐(fp) | 보류 | 미판정 |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['tool']} | {r['task']} | {r['split']} | {r['lang']} | {r['files']} | {r['cand']} | {r['block']} | {r['warn']} | "
                 f"{r['v_tp']} | {r['v_fp']} | {r['v_hold']} | {r['v_none']} |")
    judged = sum(r["v_tp"] + r["v_fp"] for r in rows)
    if judged:
        fp = sum(r["v_fp"] for r in rows)
        L += ["", f"판정 완료 {judged}건 중 오탐 {fp}건 = **{100 * fp / judged:.1f}%** (설계 20 목표: 실효 오탐 ≤ 15%)"]
    L += ["", "판정은 labels/<tool>/<task>.json 의 각 행 `verdict` 에 사람이 적는다(tp·fp·hold). 모델은 후보만 제시한다."]
    missing = [t for t in tasks if not any(r["task"] == t for r in rows)]
    if missing:
        L += ["", f"아직 라벨 파일이 없는 과제: {', '.join(missing)}"]
    text = "\n".join(L) + "\n"
    out = root / "results"
    out.mkdir(exist_ok=True)
    (out / "summary.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


def cmd_prompts(root: Path, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    for t in load_tasks(root):
        (out_dir / f"{t['id']}.txt").write_text(t["prompt"].strip() + "\n", encoding="utf-8")
    print(f"[ai-corpus] 프롬프트 {len(load_tasks(root))}개 → {out_dir}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["scan", "summary", "prompts"])
    ap.add_argument("--root", default=str(DEFAULT_ROOT))
    ap.add_argument("--tool")
    ap.add_argument("--task")
    ap.add_argument("--split", choices=["train", "eval"])
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    root = Path(a.root)
    if not (root / "tasks.yaml").exists():
        ap.error(f"tasks.yaml 없음: {root}")
    if a.cmd == "scan":
        return cmd_scan(root, a.tool, a.task)
    if a.cmd == "summary":
        return cmd_summary(root, a.split)
    return cmd_prompts(root, Path(a.out or (root / "prompts")))


if __name__ == "__main__":
    raise SystemExit(main())

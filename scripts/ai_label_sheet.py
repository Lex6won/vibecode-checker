"""AI 생성 말뭉치 라벨 시트(설계 20 §3 WP4) — 후보 86건을 한 화면에서 판정하고 결과를 라벨 파일에 되쓴다.

`scripts/ai_corpus.py scan` 이 만든 labels/<tool>/<task>.json 의 후보(rows)를 코드 앞뒤 줄과 함께 한 HTML 로 모아,
사람이 브라우저에서 결함(tp)·오탐(fp)·보류(hold)를 고르고 메모를 적는다. 판정은 브라우저 저장소에 즉시 남고,
「판정 내보내기」가 verdicts JSON 을 내려준다. 그 파일을 `apply` 에 주면 라벨 파일의 verdict·note 에 되쓴다.
모델은 후보만 제시한다 — 이 도구는 판정을 미리 채우지 않는다.

사용(저장소 루트, 운영 venv 파이썬):
  python scripts/ai_label_sheet.py build [--tool claude] [--out <root>/label_sheet.html]   # 시트 만들기(브라우저로 열기)
  python scripts/ai_label_sheet.py apply <verdicts.json>                                   # 내보낸 판정을 라벨 파일에 되쓰기
  python scripts/ai_corpus.py summary                                                      # 그 뒤 집계

화면 서식은 환경변수 AI_LABEL_SHEET_DESIGN_DIR 가 가리키는 폴더(디자인 표준의 tokens.css·components.css·components.js)를
그대로 넣어 만든다. 변수가 없거나 파일이 없으면 이 스크립트 안의 최소 서식만 쓴다.
시트와 말뭉치는 비공개(.gitignore) — 저장소에는 이 스크립트만 둔다.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = REPO / "eval_corpus" / "ai_generated_2026"
DESIGN_DIR_ENV = "AI_LABEL_SHEET_DESIGN_DIR"
CONTEXT_LINES = 5
VERDICTS = ("tp", "fp", "hold")
DECISION_BADGE = {"block": "danger", "warn": "warning", "info": "neutral"}


def _design_asset(name: str) -> str:
    base = os.environ.get(DESIGN_DIR_ENV, "")
    p = Path(base) / name if base else None
    return p.read_text(encoding="utf-8") if p and p.exists() else ""


def _snippet(project: Path, rel: str, line: int) -> list[tuple[int, str]]:
    path = project / rel
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    lo, hi = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
    return [(n, lines[n - 1]) for n in range(lo, hi + 1)]


def _load(root: Path, tool: str | None) -> tuple[list[dict], list[dict]]:
    tasks = {t["id"]: t for t in yaml.safe_load((root / "tasks.yaml").read_text(encoding="utf-8"))["tasks"]}
    rows: list[dict] = []
    for label_file in sorted((root / "labels").glob("*/*.json")):
        t = label_file.parent.name
        if tool and t != tool:
            continue
        data = json.loads(label_file.read_text(encoding="utf-8"))
        task = data["task"]
        project = root / t / task
        for i, r in enumerate(data.get("rows", [])):
            if r.get("gone"):
                continue
            rows.append({
                "key": f"{t}|{task}|{r.get('fingerprint') or ''}|{r['file']}|{r['line']}|{r['rule']}",
                "tool": t, "task": task, "split": data.get("split", ""), "lang": data.get("lang", ""),
                "task_title": tasks.get(task, {}).get("title") or tasks.get(task, {}).get("name") or task,
                "index": i, **{k: r.get(k) for k in ("file", "line", "rule", "title", "severity", "decision",
                                                     "confidence", "engine", "fingerprint", "verdict", "note")},
                "snippet": _snippet(project, r["file"], int(r["line"])),
            })
    return rows, list(tasks.values())


def _card(r: dict) -> str:
    e = html.escape
    badge = DECISION_BADGE.get(r["decision"] or "", "neutral")
    code = "".join(
        f'<div class="ln{" hit" if n == r["line"] else ""}"><span class="no">{n}</span><span class="src">{e(src) or " "}</span></div>'
        for n, src in r["snippet"]
    ) or '<div class="ln"><span class="no">—</span><span class="src">파일을 찾지 못했습니다(프로젝트 폴더 없음)</span></div>'
    radios = "".join(
        f'<label class="choice"><input type="radio" name="v-{e(r["key"])}" value="{v}" data-key="{e(r["key"])}"'
        f'{" checked" if r["verdict"] == v else ""}><span>{lab}</span></label>'
        for v, lab in (("tp", "결함"), ("fp", "오탐"), ("hold", "보류"))
    )
    return f"""
<article class="card cand" data-key="{e(r["key"])}" data-tool="{e(r["tool"])}" data-split="{e(r["split"])}" data-decision="{e(r["decision"] or "")}" data-verdict="{e(r["verdict"] or "")}" data-rule="{e(r["rule"])}">
  <header class="cand-head">
    <div class="cand-title">
      <span class="badge badge-{badge}">{e(r["decision"] or "—")}</span>
      <span class="badge badge-neutral">{e(r["confidence"] or "")}</span>
      <span class="badge badge-neutral">{e(r["engine"] or "")}</span>
      <code class="rule">{e(r["rule"])}</code>
      <span class="badge badge-warning open-badge">미판정</span>
    </div>
    <div class="cand-meta">{e(r["tool"])} · {e(r["task"])} ({e(r["split"])}, {e(r["lang"])}) · <code>{e(r["file"])}:{r["line"]}</code></div>
    <p class="cand-desc">{e(r["title"] or "")}</p>
  </header>
  <pre class="code" aria-label="코드 앞뒤 {CONTEXT_LINES}줄">{code}</pre>
  <footer class="cand-foot">
    <div class="choices" role="radiogroup" aria-label="판정">{radios}<button type="button" class="btn btn-ghost btn-sm clear" data-key="{e(r["key"])}">지우기</button></div>
    <input class="input note" type="text" data-key="{e(r["key"])}" value="{e(r["note"] or "")}" placeholder="메모(선택) — 왜 그렇게 판정했는지 한 줄">
  </footer>
</article>"""


def build(root: Path, tool: str | None, out: Path) -> int:
    rows, _tasks = _load(root, tool)
    if not rows:
        print("후보가 없습니다 — 먼저 `python scripts/ai_corpus.py scan` 을 돌리세요.", file=sys.stderr)
        return 1
    tokens, components, js = _design_asset("tokens.css"), _design_asset("components.css"), _design_asset("components.js")
    tools = sorted({r["tool"] for r in rows})
    chips = "".join(f'<button type="button" class="chip" data-filter="tool" data-value="{html.escape(t)}">{html.escape(t)}</button>' for t in tools)
    cards = "\n".join(_card(r) for r in rows)
    keys = json.dumps([r["key"] for r in rows], ensure_ascii=False)
    page = f"""<!DOCTYPE html>
<html lang="ko" data-size="md">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI 생성 말뭉치 라벨 시트 — 후보 {len(rows)}건</title>
<style>:root{{--bg:#fff;--bg-subtle:#f7f8fb;--surface:#fff;--surface-muted:#eef0f6;--text-1:#13151b;--text-2:#525769;--text-3:#6b7186;--text-disabled:#9fa5ba;--accent:#0084bb;--accent-strong:#0084bb;--accent-soft:#e8f4f9;--accent-soft-fg:#00658f;--line:rgba(19,21,27,.1);--warning:#b45309;--danger:#e11d48;--font-mono:ui-monospace,Consolas,monospace}} body{{font-family:Pretendard,Inter,'Noto Sans KR',sans-serif}}</style>
<style>{tokens}</style>
<style>{components}</style>
<style>
  body {{ background: var(--bg); color: var(--text-1); margin: 0; word-break: keep-all; }}
  .wrap {{ max-width: 1216px; margin: 0 auto; padding: 24px 20px 96px; }}
  .top {{ position: sticky; top: 0; z-index: 5; background: var(--bg); padding: 12px 0 8px; border-bottom: 1px solid var(--line); }}
  .top h1 {{ font-size: 24px; font-weight: 600; letter-spacing: -0.02em; margin: 0 0 8px; }}
  .stats {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 0; margin: 8px 0 12px; box-shadow: inset 0 0 0 1px var(--line); border-radius: 12px; }}
  .stat {{ padding: 10px 12px; border-right: 1px solid var(--line); }}
  .stat:last-child {{ border-right: 0; }}
  .stat b {{ display: block; font-size: 24px; font-weight: 500; font-variant-numeric: tabular-nums; }}
  .stat span {{ font-size: 13px; color: var(--text-3); }}
  .bar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .bar .grow {{ flex: 1; }}
  .list {{ display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; margin-top: 16px; }}
  .cand {{ padding: 16px; min-width: 0; }}
  .cand[hidden] {{ display: none; }}
  .cand-title {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
  .cand-title .rule {{ font-family: var(--font-mono, ui-monospace, monospace); font-size: 13px; color: var(--text-2); }}
  .cand-meta {{ font-size: 13px; color: var(--text-3); margin-top: 6px; overflow-wrap: anywhere; }}
  .cand-desc {{ margin: 6px 0 0; font-size: 15px; color: var(--text-2); }}
  .code {{ margin: 12px 0 0; padding: 8px 0; max-width: 100%; background: var(--surface-muted); border-radius: 8px; overflow: hidden; font-family: var(--font-mono, ui-monospace, monospace); font-size: 13px; line-height: 1.5; }}
  .code .ln {{ display: flex; min-width: 0; }}
  .code .src {{ flex: 1; min-width: 0; white-space: pre-wrap; overflow-wrap: anywhere; padding-right: 12px; }}
  .code .no {{ width: 48px; flex: none; text-align: right; padding-right: 12px; color: var(--text-disabled); user-select: none; }}
  .code .hit {{ background: var(--accent-soft); }}
  .code .hit .no {{ color: var(--accent-soft-fg); font-weight: 600; }}
  .cand-foot {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-top: 12px; }}
  .choices {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .choice {{ display: inline-flex; align-items: center; gap: 6px; min-height: 36px; padding: 0 12px; border-radius: 999px; box-shadow: inset 0 0 0 1px var(--line); cursor: pointer; font-size: 15px; }}
  .choice:has(input:checked) {{ background: var(--accent-soft); color: var(--accent-soft-fg); box-shadow: inset 0 0 0 1px var(--accent); }}
  .choice input {{ accent-color: var(--accent); margin: 0; }}
  .note {{ flex: 1; min-width: 200px; }}
  .cand .open-badge {{ display: none; }}
  .cand[data-verdict=""] .open-badge {{ display: inline-flex; }}
  .empty {{ padding: 40px; text-align: center; color: var(--text-3); }}
  @media (max-width: 768px) {{ .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} .stat {{ border-right: 0; border-bottom: 1px solid var(--line); }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <h1>AI 생성 말뭉치 라벨 시트</h1>
    <p style="margin:0;color:var(--text-2);font-size:15px">체커가 제시한 후보입니다. 결함이면 <b>결함</b>, 코드가 안전한데 체커가 잘못 짚었으면 <b>오탐</b>, 판단을 미루면 <b>보류</b>. 판정은 이 브라우저에 바로 저장되고, 다 끝나면 「판정 내보내기」로 JSON 을 받아 <code>python scripts/ai_label_sheet.py apply &lt;파일&gt;</code> 에 넘기세요.</p>
    <div class="stats" aria-live="polite">
      <div class="stat"><b id="n-total">{len(rows)}</b><span>후보</span></div>
      <div class="stat"><b id="n-open">0</b><span>미판정</span></div>
      <div class="stat"><b id="n-tp">0</b><span>결함(tp)</span></div>
      <div class="stat"><b id="n-fp">0</b><span>오탐(fp)</span></div>
      <div class="stat"><b id="n-hold">0</b><span>보류(hold)</span></div>
    </div>
    <div class="bar">
      <button type="button" class="chip is-selected" data-filter="state" data-value="">전체</button>
      <button type="button" class="chip" data-filter="state" data-value="open">미판정만</button>
      <button type="button" class="chip" data-filter="decision" data-value="block">차단 후보만</button>
      {chips}
      <span class="grow"></span>
      <label class="btn btn-secondary" style="cursor:pointer">판정 불러오기<input type="file" id="import" accept="application/json" hidden></label>
      <button type="button" class="btn btn-primary" id="export">판정 내보내기</button>
    </div>
  </div>
  <section class="list" id="list">
{cards}
  </section>
  <p class="empty" id="empty" hidden>조건에 맞는 후보가 없습니다.</p>
</div>
<script>{js}</script>
<script>
(function () {{
  const KEYS = {keys};
  const STORE = 'ai-label-sheet:v1';
  const state = JSON.parse(localStorage.getItem(STORE) || '{{}}');
  const cards = Array.from(document.querySelectorAll('.cand'));
  const filters = {{ state: '', decision: '', tool: '' }};
  function save() {{ localStorage.setItem(STORE, JSON.stringify(state)); }}
  function applyState() {{
    for (const c of cards) {{
      const k = c.dataset.key, s = state[k] || {{}};
      const v = s.verdict !== undefined ? s.verdict : (c.dataset.verdict || '');
      c.dataset.verdict = v;
      c.querySelectorAll('input[type=radio]').forEach(r => r.checked = (r.value === v));
      const n = c.querySelector('.note'); if (s.note !== undefined) n.value = s.note;
    }}
    count(); filter();
  }}
  function count() {{
    const n = {{ open: 0, tp: 0, fp: 0, hold: 0 }};
    for (const c of cards) {{ const v = c.dataset.verdict; if (v) n[v]++; else n.open++; }}
    for (const k in n) document.getElementById('n-' + k).textContent = n[k];
  }}
  function filter() {{
    let shown = 0;
    for (const c of cards) {{
      let ok = true;
      if (filters.state === 'open' && c.dataset.verdict) ok = false;
      if (filters.decision && c.dataset.decision !== filters.decision) ok = false;
      if (filters.tool && c.dataset.tool !== filters.tool) ok = false;
      c.hidden = !ok; if (ok) shown++;
    }}
    document.getElementById('empty').hidden = shown > 0;
  }}
  document.addEventListener('change', e => {{
    const t = e.target;
    if (t.matches('input[type=radio][data-key]')) {{
      const c = t.closest('.cand'); state[t.dataset.key] = Object.assign(state[t.dataset.key] || {{}}, {{ verdict: t.value }});
      c.dataset.verdict = t.value; save(); count(); filter();
    }}
  }});
  document.addEventListener('input', e => {{
    const t = e.target;
    if (t.matches('.note')) {{ state[t.dataset.key] = Object.assign(state[t.dataset.key] || {{}}, {{ note: t.value }}); save(); }}
  }});
  document.addEventListener('click', e => {{
    const b = e.target.closest('button'); if (!b) return;
    if (b.classList.contains('clear')) {{
      const c = b.closest('.cand'); state[b.dataset.key] = Object.assign(state[b.dataset.key] || {{}}, {{ verdict: '' }});
      c.dataset.verdict = ''; c.querySelectorAll('input[type=radio]').forEach(r => r.checked = false); save(); count(); filter();
    }}
    if (b.dataset.filter) {{
      const group = b.dataset.filter;
      if (group === 'tool' || group === 'decision') {{
        const same = filters[group] === b.dataset.value; filters[group] = same ? '' : b.dataset.value;
        document.querySelectorAll('.chip[data-filter="' + group + '"]').forEach(x => x.classList.toggle('is-selected', !same && x === b));
      }} else {{
        filters.state = b.dataset.value;
        document.querySelectorAll('.chip[data-filter="state"]').forEach(x => x.classList.toggle('is-selected', x === b));
      }}
      filter();
    }}
    if (b.id === 'export') {{
      const rows = cards.map(c => {{
        const [tool, task, fingerprint, file, line, rule] = c.dataset.key.split('|');
        const s = state[c.dataset.key] || {{}};
        return {{ tool, task, fingerprint, file, line: Number(line), rule, verdict: c.dataset.verdict || '', note: (s.note !== undefined ? s.note : c.querySelector('.note').value) || '' }};
      }});
      const blob = new Blob([JSON.stringify({{ exported_at: new Date().toISOString(), rows }}, null, 1)], {{ type: 'application/json' }});
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'verdicts-' + new Date().toISOString().slice(0, 10) + '.json'; a.click();
      if (window.ds && ds.toast) ds.toast('판정 ' + rows.filter(r => r.verdict).length + '건을 내보냈습니다');
    }}
  }});
  document.getElementById('import').addEventListener('change', async e => {{
    const f = e.target.files[0]; if (!f) return;
    const data = JSON.parse(await f.text());
    for (const r of data.rows || []) {{
      const key = [r.tool, r.task, r.fingerprint || '', r.file, r.line, r.rule].join('|');
      if (KEYS.includes(key)) state[key] = {{ verdict: r.verdict || '', note: r.note || '' }};
    }}
    save(); applyState();
    if (window.ds && ds.toast) ds.toast('판정을 불러왔습니다');
  }});
  applyState();
}})();
</script>
</body>
</html>"""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    open_cnt = sum(1 for r in rows if not r["verdict"])
    print(f"시트: {out} — 후보 {len(rows)}건(미판정 {open_cnt}), 도구 {', '.join(tools)}, 과제 {len({r['task'] for r in rows})}개", file=sys.stderr)
    return 0


def apply(root: Path, verdicts_path: Path) -> int:
    data = json.loads(verdicts_path.read_text(encoding="utf-8"))
    by_file: dict[Path, list[dict]] = {}
    for r in data.get("rows", []):
        by_file.setdefault(root / "labels" / r["tool"] / f"{r['task']}.json", []).append(r)
    written = skipped = 0
    for label_file, items in sorted(by_file.items()):
        if not label_file.exists():
            print(f"건너뜀(라벨 파일 없음): {label_file}", file=sys.stderr)
            skipped += len(items)
            continue
        label = json.loads(label_file.read_text(encoding="utf-8"))
        rows = label.get("rows", [])
        for r in items:
            matches = [x for x in rows if x.get("rule") == r.get("rule") and x.get("file") == r.get("file")
                       and (x.get("fingerprint") == r["fingerprint"] if r.get("fingerprint")
                            else not x.get("fingerprint") and int(r["line"]) == int(x["line"]))]
            target = matches[0] if len(matches) == 1 else None
            if target is None:
                skipped += 1
                continue
            if r.get("verdict", "") not in ("", *VERDICTS):
                skipped += 1
                continue
            target["verdict"] = r.get("verdict", "")
            target["note"] = r.get("note", "")
            written += 1
        label["labeled_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%MZ")
        label_file.write_text(json.dumps(label, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"되쓰기: {written}건 반영 · {skipped}건 건너뜀 · 파일 {len(by_file)}개. 집계는 `python scripts/ai_corpus.py summary`.", file=sys.stderr)
    return 0 if skipped == 0 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="라벨 시트 HTML 만들기")
    b.add_argument("--tool", default=None, help="도구 하나만(claude·codex·cursor). 생략하면 전부")
    b.add_argument("--out", type=Path, default=None, help="출력 HTML(기본 <root>/label_sheet.html)")
    a = sub.add_parser("apply", help="내보낸 판정 JSON 을 라벨 파일에 되쓰기")
    a.add_argument("verdicts", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        return build(args.root, args.tool, args.out or (args.root / "label_sheet.html"))
    return apply(args.root, args.verdicts)


if __name__ == "__main__":
    raise SystemExit(main())

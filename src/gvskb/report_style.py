"""두 HTML 리포트(점검 결과 · SBOM)가 함께 쓰는 모양 — 결 디자인 표준 토큰 사본과 작은 조립 함수.

**왜 값을 복사하나.** 리포트는 자립 한 파일이다. 포털은 리포트를 `sandbox` CSP 로 보여 주므로
(`default-src 'none'; style-src 'unsafe-inline'; img-src data:`) 외부 CSS·글꼴·스크립트를 부를 수 없다.
그래서 표준 토큰(라이트 값)을 `<style>` 안에 CSS 변수로 옮겨 둔다. 표준 값을 고치면 여기도 맞춘다.

**지키는 것**
- 스크립트 0. 접기는 `<details>` 뿐이다. 인쇄할 때는 닫힌 접기도 모두 펼친다.
- 외부 주소를 불러오지 않는다. 글꼴(Pretendard, OFL)은 `fonts/` 에 두고 저장할 때 파일 안에 넣는다(`embed_fonts`).
- 라이트 고정(`color-scheme: light`). 결재 붙임으로 인쇄되는 문서라 다크 전환을 하지 않는다.
- 색만으로 뜻을 전하지 않는다. 배지·판정은 늘 글자를 함께 쓰고, 인쇄는 배경 대신 테두리로 구분한다.
- 내장 글꼴이 막힌 화면에서는 맑은 고딕으로 보인다. 그때도 위계가 서도록 크기·색으로 강약을 준다.
"""
from __future__ import annotations

import base64
import html
import re
from functools import lru_cache
from pathlib import Path

BASE_CSS = """/* 결 디자인 표준 — 라이트 토큰 사본(리포트는 자립 한 파일이라 값을 복사한다) */
:root {
  color-scheme: light;
  --bg: #ffffff; --bg-subtle: #f7f8fb; --surface: #ffffff; --surface-muted: #eef0f6;
  --text-1: #13151b; --text-2: #525769; --text-3: #6b7186; --text-accent: #0077a8; --text-on-accent: #ffffff;
  --line: rgba(12, 41, 126, 0.10); --line-strong: rgba(12, 26, 105, 0.18); --line-solid: #e7eaf2;
  --accent: #0084bb; --accent-strong: #0077a8; --accent-soft: #e8f4f9; --accent-soft-fg: #00658f;
  --success: #46781d; --success-soft: rgba(107, 185, 45, 0.14); --success-line: rgba(70, 120, 29, 0.32);
  --warning: #b45309; --warning-soft: rgba(245, 158, 11, 0.12); --warning-line: rgba(180, 83, 9, 0.32);
  --danger: #e11d48; --danger-soft: rgba(244, 63, 94, 0.08); --danger-line: rgba(225, 29, 72, 0.30);
  /* 옅은 빨강 바탕 위의 글자. 표준 --danger 는 그 바탕에서 4.23:1 이라 한 단계 진한 값을 쓴다(5.66:1). */
  --danger-fg: #be123c;
  --focus-ring: 0 0 0 3px rgba(0, 132, 187, 0.35);
  /* 내장 Pretendard → 설치본 → 맑은 고딕. 외부 주소는 부르지 않는다. */
  --font-sans: Pretendard, "Pretendard Variable", "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", system-ui, sans-serif;
  --font-mono: "JetBrains Mono", "Cascadia Mono", Consolas, ui-monospace, Pretendard, "Malgun Gothic", monospace;
  --r-xs: 4px; --r-sm: 6px; --r-md: 8px; --r-lg: 12px; --r-xl: 16px; --r-full: 999px;
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--text-1);
  font-family: var(--font-sans); font-size: 16px; line-height: 26px; letter-spacing: -0.01em;
  word-break: keep-all; overflow-wrap: anywhere; -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4, p, ul, ol, dl, dd, figure, pre { margin: 0; }
ul, ol { padding: 0; list-style: none; }
a { color: var(--text-accent); text-decoration: underline; text-underline-offset: 3px; }
a:focus-visible, summary:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--r-xs); }
b, strong { font-weight: 700; }
code, pre, .mono { font-family: var(--font-mono); letter-spacing: 0; }
code { font-size: 0.92em; }
.num { font-variant-numeric: tabular-nums; }
.muted { color: var(--text-3); }
svg.icon { width: 20px; height: 20px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }

/* ---------- 문서 틀 ---------- */
.doc { max-width: 1344px; margin: 0 auto; padding: 40px 64px 64px; }
.doc-head .eyebrow { font-size: 14px; line-height: 22px; color: var(--text-3); }
.doc-head h1 { margin-top: 4px; font-size: 32px; line-height: 42px; font-weight: 500; letter-spacing: -0.03em; }
.doc-head .doc-sub { margin-top: 2px; font-size: 14px; line-height: 22px; color: var(--text-3); }
.meta-strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin-top: 20px; border-block: 1px solid var(--line); }
.meta-strip > div { padding: 12px 16px; min-width: 0; }
.meta-strip > div:first-child { padding-left: 0; }
.meta-strip > div + div { box-shadow: -1px 0 0 var(--line); }
.meta-strip dt { font-size: 13px; line-height: 18px; color: var(--text-3); }
.meta-strip dd { margin-top: 2px; font-size: 14px; line-height: 22px; }

.sec { margin-top: 56px; padding-top: 32px; border-top: 1px solid var(--line); }
.sec > h2 { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; font-size: 24px; line-height: 32px; font-weight: 600; letter-spacing: -0.02em; }
.sec-lead { margin-top: 8px; max-width: 880px; font-size: 15px; line-height: 24px; color: var(--text-2); }
.sub-h { margin-top: 32px; font-size: 18px; line-height: 28px; font-weight: 600; letter-spacing: -0.02em; }
.sub-h + .note, .sub-h + .sec-lead { margin-top: 4px; }
.sub-h + .table-wrap, .sub-h + .card, .sub-h + .cards, .sub-h + pre, .sub-h + ul, .sub-h + ol, .sub-h + dl { margin-top: 12px; }
.note { margin-top: 12px; font-size: 14px; line-height: 22px; color: var(--text-2); }
.note-sm { margin-top: 8px; font-size: 13px; line-height: 20px; color: var(--text-3); }
.note + .table-wrap, .note + .cards, .note-sm + .cards, .sec-lead + .table-wrap, .note-sm + .table-wrap { margin-top: 12px; }
.stack > * + * { margin-top: 12px; }

/* ---------- 배지 · 꼬리표 ---------- */
.badge { display: inline-flex; align-items: center; gap: 6px; height: 22px; padding-inline: 8px; border-radius: var(--r-sm); font-size: 12px; line-height: 1; font-weight: 500; white-space: nowrap; background: var(--surface-muted); color: var(--text-2); flex: none; }
.badge--success { background: var(--success-soft); color: var(--success); }
.badge--warning { background: var(--warning-soft); color: var(--warning); }
.badge--danger { background: var(--danger-soft); color: var(--danger-fg); }
.badge--solid { background: var(--danger); color: #ffffff; font-weight: 700; }
.badge--accent { background: var(--accent-soft); color: var(--accent-soft-fg); }
.badge .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex: none; }
.tag { display: inline-flex; align-items: center; height: 22px; padding-inline: 6px; border-radius: var(--r-xs); font-family: var(--font-mono); font-size: 12px; line-height: 1; letter-spacing: 0; color: var(--text-2); background: var(--surface); box-shadow: inset 0 0 0 1px var(--line-strong); white-space: nowrap; }
.badges { display: inline-flex; flex-wrap: wrap; gap: 6px; align-items: center; }

/* ---------- 카드 · 알림 ---------- */
.card { background: var(--surface); border-radius: var(--r-lg); box-shadow: inset 0 0 0 1px var(--line); padding: 24px; min-width: 0; }
.card > h3 { font-size: 16px; line-height: 24px; font-weight: 600; letter-spacing: -0.02em; }
.alert { display: flex; align-items: flex-start; gap: 12px; padding: 14px 16px; border-radius: var(--r-lg); background: var(--bg-subtle); box-shadow: inset 0 0 0 1px var(--line); font-size: 14px; line-height: 22px; color: var(--text-2); }
.alert > .icon { margin-top: 1px; }
.alert > div { flex: 1; min-width: 0; }
.alert b { color: var(--text-1); }
.alert--info > .icon { color: var(--text-accent); }
.alert--warning > .icon { color: var(--warning); }
.alert--danger { background: var(--danger-soft); box-shadow: inset 0 0 0 1px var(--danger-line); }
.alert--danger > .icon { color: var(--danger); }
.alerts { margin-top: 16px; display: grid; gap: 8px; }

/* ---------- 표 ---------- */
.table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; border-radius: var(--r-lg); box-shadow: inset 0 0 0 1px var(--line); background: var(--surface); }
.table { width: 100%; border-collapse: collapse; font-size: 14px; line-height: 22px; }
.table-wrap > .table { min-width: 640px; }
.table-wrap > .table--wide { min-width: 980px; }
.table-wrap > .table--fit { min-width: 0; }
.table th { text-align: center; font-weight: 500; color: var(--text-3); font-size: 13px; line-height: 18px; padding: 10px 16px; border-bottom: 1px solid var(--line); white-space: nowrap; vertical-align: middle; }
.table th.num { text-align: center; }
.table td { padding: 12px 16px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: normal; }
.table tr:last-child > td, .table tbody tr:last-child > th { border-bottom: 0; }
.table tbody th { color: var(--text-1); font-size: 14px; line-height: 22px; white-space: normal; vertical-align: middle; padding: 12px 16px; min-width: 132px; }
.table .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.table .nowrap { white-space: nowrap; }
.table .wrap { overflow-wrap: anywhere; min-width: 180px; }
.table td small, .table th small { display: block; font-size: 12px; line-height: 18px; color: var(--text-3); font-weight: 400; }
.table .is-here > * { background: var(--bg-subtle); }
.table caption { caption-side: top; text-align: left; padding: 12px 16px 0; font-size: 13px; color: var(--text-3); }
.missing { color: var(--text-3); }
.desc { display: grid; grid-template-columns: 148px minmax(0, 1fr); gap: 8px 16px; font-size: 14px; line-height: 22px; }
.desc dt { color: var(--text-3); }
.desc dd { min-width: 0; }

/* ---------- 접기 ---------- */
details > summary { cursor: pointer; list-style: none; }
details > summary::-webkit-details-marker { display: none; }
.fold { border-radius: var(--r-lg); box-shadow: inset 0 0 0 1px var(--line); background: var(--surface); }
.fold > summary { display: flex; align-items: center; gap: 10px; min-height: 52px; padding: 12px 20px; font-size: 15px; line-height: 24px; font-weight: 600; }
.fold > summary::before, .finding > summary::before, .v-criteria > summary::before { content: ""; width: 7px; height: 7px; flex: none; border-right: 1.6px solid var(--text-3); border-bottom: 1.6px solid var(--text-3); transform: rotate(-45deg); margin-right: 2px; }
.fold[open] > summary::before, .finding[open] > summary::before, .v-criteria[open] > summary::before { transform: rotate(45deg); }
.fold > summary .grow { flex: 1; min-width: 0; }
.fold > summary .count { font-weight: 400; font-size: 14px; color: var(--text-3); }
.fold > .fold-body { padding: 4px 20px 20px; }
.fold > .fold-body > * + * { margin-top: 12px; }
.fold + .fold { margin-top: 8px; }
.folds { margin-top: 16px; }

pre, .prompt { background: var(--bg-subtle); border-radius: var(--r-md); box-shadow: inset 0 0 0 1px var(--line); padding: 12px 14px; font-family: var(--font-mono); font-size: 13px; line-height: 20px; letter-spacing: 0; white-space: pre-wrap; overflow-wrap: anywhere; color: var(--text-1); }
.prompt { user-select: all; -webkit-user-select: all; }
code.ev { background: var(--bg-subtle); border-radius: var(--r-xs); padding: 1px 5px; box-shadow: inset 0 0 0 1px var(--line); }

/* ---------- 수치 줄 ---------- */
.stats { display: flex; flex-wrap: wrap; gap: 1px; margin-top: 16px; border-radius: var(--r-lg); background: var(--line-solid); box-shadow: 0 0 0 1px var(--line-solid); overflow: hidden; }
.stat-cell { flex: 1 1 168px; min-width: 0; padding: 18px 20px; background: var(--surface); }
.stat-value { font-size: 32px; line-height: 40px; font-weight: 500; letter-spacing: -0.03em; font-variant-numeric: tabular-nums; }
.stat-value small { font-size: 16px; font-weight: 400; letter-spacing: -0.01em; color: var(--text-2); margin-left: 2px; }
.stat-label { margin-top: 2px; font-size: 14px; line-height: 22px; color: var(--text-1); }
.stat-sub { font-size: 13px; line-height: 20px; color: var(--text-3); }
.stat-cell.is-danger .stat-value { color: var(--danger-fg); }
.stat-cell.is-warning .stat-value { color: var(--warning); }

/* ---------- 시안 주석(리포트에 들어가지 않는 설명) ---------- */

.doc-foot { margin-top: 56px; padding-top: 20px; border-top: 1px solid var(--line); font-size: 13px; line-height: 20px; color: var(--text-3); }

@media (max-width: 1023px) {
  .doc { padding: 32px 32px 48px; }
  .meta-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .meta-strip > div:nth-child(odd) { padding-left: 0; box-shadow: none; }
  .meta-strip > div:nth-child(n+3) { border-top: 1px solid var(--line); }
}
@media (max-width: 767px) {
  .doc { padding: 24px 16px 40px; }
  .doc-head h1 { font-size: 26px; line-height: 36px; }
  .meta-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 12px; }
  .meta-strip > div { padding: 8px 0; box-shadow: none !important; }
  .meta-strip dd { font-size: 13px; line-height: 20px; }
  .sec { margin-top: 40px; padding-top: 24px; }
  .sec > h2 { font-size: 20px; line-height: 28px; }
  .card { padding: 16px; }
  .desc { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .desc dt { font-size: 13px; margin-top: 8px; }
  .desc dt:first-child { margin-top: 0; }
  .stat-cell { flex-basis: 140px; padding: 14px 16px; }
  .stat-value { font-size: 28px; line-height: 36px; }
  .fold > summary { padding: 12px 16px; flex-wrap: wrap; row-gap: 2px; }
  .fold > summary .grow { flex-basis: calc(100% - 24px); }
  .fold > summary .count { flex-basis: 100%; padding-left: 21px; font-size: 13px; line-height: 20px; }
  .fold > .fold-body { padding: 4px 16px 16px; }
}

/* ---------- 인쇄: 배경색에 기대지 않는다(배지는 테두리, 판정은 굵은 테두리와 글자) ---------- */
@media print {
  @page { size: A4; margin: 14mm 12mm; }
  body { font-size: 10pt; line-height: 1.55; background: #fff; }
  .doc { max-width: none; padding: 0; }
  .sec { margin-top: 20pt; padding-top: 12pt; }
  .sec > h2 { font-size: 15pt; line-height: 1.3; }
  .sub-h { font-size: 12pt; margin-top: 14pt; }
  h2, h3, h4, .sub-h, summary { break-after: avoid; }
  .card, .alert, .fold, .table-wrap, .stats, pre, .prompt { box-shadow: none; border: 1px solid #8a8f9f; }
  .stats { background: none; gap: 0; }
  .stat-cell { border: 0.5px solid #8a8f9f; }
  .badge, .tag { border: 1px solid currentColor; background: none !important; }
  .badge--solid { color: #000 !important; border: 1.5px solid #000; font-weight: 700; }
  .table-wrap { overflow: visible; }
  .table-wrap > .table, .table-wrap > .table--wide { min-width: 0; }
  .table { font-size: 8.5pt; line-height: 1.45; }
  .table th { white-space: normal; font-size: 8pt; padding: 4pt 6pt; border-bottom: 1px solid #8a8f9f; }
  .table td, .table tbody th { padding: 4pt 6pt; overflow-wrap: anywhere; border-bottom: 0.5px solid #b9bdca; font-size: 8.5pt; }
  .table .num, .table .nowrap { white-space: normal; }
  .table thead { display: table-header-group; }
  .table tr { break-inside: avoid; }
  pre, .prompt { font-size: 8pt; line-height: 1.45; break-inside: avoid; }
  .alert, .stats, .meta-strip { break-inside: avoid; }
  /* 닫힌 <details> 도 인쇄에서는 모두 펼친다 */
  details > summary::before { display: none !important; }
  details::details-content { content-visibility: visible !important; display: block !important; height: auto !important; }
  a { color: inherit; text-decoration: none; }
}
"""

#: 결 토큰만(`:root` 블록) — 점검 결과는 BASE_CSS 의 배치를 쓰지 않으므로 토큰만 가져간다.
TOKENS_CSS = BASE_CSS[BASE_CSS.index(":root {"): BASE_CSS.index("\n}\n") + 3]

#: 두 리포트의 바탕·선·모서리·글꼴을 결 토큰에 잇는다. 각 리포트의 스타일 **뒤에** 붙인다.
#: 상태색(.t-* · .st · .badge · .chip · .sevdot · .verdict · .overall)과 굵기는 여기서 정하지 않는다 — 위험이 묻히면 안 된다.
GYEOL_CSS = """
/* ---------- 결 디자인 ---------- */
html body{line-height:1.6;font-size:15px;background:var(--bg-subtle);color:var(--text-1);font-family:var(--font-sans);letter-spacing:-0.01em;word-break:keep-all}
html body .page,html body .doc{background:var(--surface);border-radius:var(--r-xl);box-shadow:inset 0 0 0 1px var(--line)}
html h1,html .doc-head h1{font-family:var(--font-display);letter-spacing:-0.03em;color:var(--text-1)}
html h2,html .sec>h2{font-family:var(--font-display);color:var(--text-1);border-bottom:1px solid var(--line);letter-spacing:-0.02em}
html .subh,html .sub-h,html .tree-h{color:var(--text-1);letter-spacing:-0.02em}
html h3{border-left-color:var(--accent)}
html .sub,html .attach,html .doc-head .doc-sub,html .doc-head .eyebrow.attach,html .foot{color:var(--text-3)}
html table{border-collapse:separate;border-spacing:0;border:0;border-radius:var(--r-lg);box-shadow:inset 0 0 0 1px var(--line);overflow:hidden}
html body .page table th,html body .page table td,html body .table th,html body .table td,html body .table tbody th{border:0;border-bottom:1px solid var(--line);padding:10px 14px}
html body .page table tr:last-child>*,html body .table tr:last-child>*{border-bottom:0}
html body .page table th,html body .table th,html body .table tbody th{background:var(--bg-subtle);color:var(--text-2)}
html .table-wrap{border-radius:var(--r-lg);box-shadow:inset 0 0 0 1px var(--line)}
html .table-wrap>table{box-shadow:none}
html body .page table tr[class^="t-"]>td{background:var(--tb)}
html body .page table tr[class^="t-"]>td:first-child{box-shadow:inset 5px 0 0 var(--tc);border-left:0}
html body .metatbl th,html body .meta-strip dt{background:var(--bg-subtle);color:var(--text-2)}
html .meta-strip{border-color:var(--line)}
html .meta-strip>div,html .meta-strip>div:nth-child(n){border-color:var(--line)}
html .stat,html .stat-cell{background:var(--surface);border:0;box-shadow:inset 0 0 0 1px var(--line);border-radius:var(--r-lg)}
html .card:not(.overall){border:0;box-shadow:inset 0 0 0 1px var(--line);border-radius:var(--r-lg)}
html .page .card{border-left:6px solid}
html details.sec,html .fold{border:0;box-shadow:inset 0 0 0 1px var(--line);border-radius:var(--r-lg)}
html details.sec>summary,html .fold>summary{background:var(--bg-subtle)}
html details.sec[class*=" t-"]{border-left:6px solid var(--tc)}
html details.sec[class*=" t-"]>summary{background:var(--tb)}
html ul.todo li,html .disc,html .invcheck,html .buildnote,html .dupnote{border-color:var(--line);border-radius:var(--r-md)}
html .actionbox,html .easyfix{border:0;background:var(--accent-soft);box-shadow:inset 0 0 0 1px var(--accent);border-radius:var(--r-lg)}
html .actionbox .ah,html .easyfix .eh{color:var(--accent-soft-fg)}
html .actionbox li{border-color:var(--line)}
html .actionbox li::before,html .copybtn{background:var(--accent-strong);border-color:var(--accent-strong);color:var(--text-on-accent)}
html .jumpnote,html .invnote,html .scanmode,html .alert--info{background:var(--accent-soft);border-color:var(--accent);color:var(--accent-soft-fg)}
html pre,html .fixprompt,html .actionbox .say{border-radius:var(--r-md)}
html a{color:var(--text-accent)}
/* 상자 안의 숫자·낱말·아이콘은 가운데. 문장은 왼쪽 */
html .stat,html .stat-cell{text-align:center;display:flex;flex-direction:column;justify-content:center}
html .meta-strip dd,html .meta-strip .ds-static-lines{text-align:center}
html .meta-strip dt,html .meta-strip dd{align-self:center}
html .meta-strip dt{align-self:stretch;display:flex;align-items:center;justify-content:center}
html .page table td.num,html .doc table .num{text-align:center}
html .doc .table td{vertical-align:middle}
html .page .scopetbl th+th{width:auto}
html .dep-grid .table-wrap>.table{min-width:0}
html .sec-lead{margin-bottom:12px}
html code{font-family:var(--font-mono)}
html .doc .o-title{border-bottom:0}
html .alert{align-items:center}html .alert>.icon{margin-top:0}
@media print{
html body,html body .page,html body .doc{background:#fff;box-shadow:none;border-radius:0}
html table,html .table-wrap,html details.sec,html .fold{overflow:visible}
html .stats{border:0}
html table,html .table-wrap,html .stat,html .stat-cell,html .card:not(.overall),html details.sec,html .fold,html .actionbox,html .easyfix{box-shadow:none;outline:0.5pt solid #b9bdca;outline-offset:-0.5pt}
html .table-wrap>table{outline:0}
}
"""

FONT_DIR = Path(__file__).with_name("fonts")
#: (굵기, 파일). 굵게 하나가 600~800 을 모두 맡는다 — 맑은 고딕보다 획이 굵어 강조가 또렷하다.
_FONT_FILES = ((400, "Pretendard-Regular.subset.woff2"), (700, "Pretendard-Bold.subset.woff2"))


@lru_cache(maxsize=1)
def _font_style() -> str:
    """내장 글꼴 `<style>`. 글꼴 파일이 빠진 설치본이면 빈 문자열(시스템 글꼴로 보인다)."""
    try:
        faces = [(w, base64.b64encode((FONT_DIR / name).read_bytes()).decode("ascii")) for w, name in _FONT_FILES]
    except OSError:
        return ""
    return "<style>" + "".join(
        f'@font-face{{font-family:Pretendard;font-weight:{w};font-style:normal;'
        f'src:url("data:font/woff2;base64,{data}") format("woff2")}}' for w, data in faces) + "</style>"


def embed_fonts(page: str) -> str:
    """**파일로 저장할 때만** 부른다. 렌더러의 반환값(MCP 응답·표준출력)에 넣으면 약 700KB 가 AI 대화로 흘러간다."""
    return page.replace("</head>", _font_style() + "</head>", 1)


#: 인라인 SVG 아이콘(외부 그림 없음). `currentColor` 로 그려 글자색을 따른다.
ICON = {
    "block": '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/></svg>',
    "warn": '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.6 21.6 20H2.4z"/><path d="M12 10v4.6M12 17.2v.2"/></svg>',
    "ok": '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M7.8 12.4l2.9 2.9 5.6-5.9"/></svg>',
    "none": '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.6 9.6a2.5 2.5 0 1 1 3.7 2.2c-.8.5-1.3 1-1.3 1.9M12 16.9v.2"/></svg>',
    "info": '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.4M12 7.7v.2"/></svg>',
}

#: 표준 폰트 묶음 — 시험이 이 값을 확인한다(외부 글꼴을 부르지 않는다).
FONT_STACK = 'Pretendard, "Pretendard Variable", "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", system-ui, sans-serif'

# 그림 문자(이모지·딩뱃) — 리포트 문장 데이터(MD 와 함께 쓰는 문구)에 섞여 있다. 섹션 표시로 쓰지 않는다(표준 7절).
# 화살표 '→' 는 문장의 일부라 남긴다.
_EMOJI = re.compile("[←-⇿☀-➿\U0001f300-\U0001faff\ufe0f▶☐✅❌⭐⏰-⏿]")


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def plain(text: str) -> str:
    """문장 앞뒤의 그림 문자(⚠ 📌 🔽 …)를 뗀다. '→' 는 남긴다."""
    text = str(text).replace("→", "\x00")
    text = _EMOJI.sub("", text).replace("\x00", "→")
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def md(text: object) -> str:
    """`**강조**`·`` `코드` `` → 태그. 그림 문자를 뗀 뒤 이스케이프한다(MD 리포트와 같은 문장을 쓴다)."""
    return re.sub(
        r"`([^`]+)`",
        r"<code>\1</code>",
        re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc(plain(str(text)))),
    )


def alert(kind: str, body: str) -> str:
    """알림 띠 — kind: danger | warning | info. body 는 이미 이스케이프된 HTML."""
    icon = {"danger": "block", "warning": "warn", "info": "info"}[kind]
    return f'<div class="alert alert--{kind}">{ICON[icon]}<div>{body}</div></div>'


def table(head: list[str], rows: list[str], cls: str = "", num: tuple[int, ...] = (), caption: str = "",
          widths: tuple[int, ...] = ()) -> str:
    """가로 괘선 표. head 는 이미 이스케이프된 머리 글자, rows 는 `<tr>…</tr>` 조각.

    ``widths``(백분율)를 주면 열 너비를 정한다 — 자동 배분은 긴 경로 칸이 공간을 먹고 설명 칸을 찌그러뜨린다.
    """
    ths = "".join(f'<th{" class=num" if i in num else ""}>{h}</th>' for i, h in enumerate(head))
    cap = f"<caption>{esc(caption)}</caption>" if caption else ""
    cols = ("<colgroup>" + "".join(f'<col style="width:{w}%">' for w in widths) + "</colgroup>") if widths else ""
    return (f'<div class="table-wrap"><table class="table {cls}">{cap}{cols}<thead><tr>{ths}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def fold(title: str, body: str, *, count: str = "", open_: bool = False, anchor: str = "") -> str:
    """접기(`<details class="fold">`). title·count 는 이미 이스케이프된 HTML."""
    cnt = f'<span class="count">{count}</span>' if count else ""
    ident = f' id="{esc(anchor)}"' if anchor else ""
    return (f'<details class="fold"{" open" if open_ else ""}{ident}>'
            f'<summary><span class="grow">{title}</span>{cnt}</summary><div class="fold-body">{body}</div></details>')


#: 표 정렬 규칙(스크립트 없는 방식).
#: 표 제목·머리 칸·첫 열은 늘 가운데. 다른 칸은 한 줄이면 가운데, 두 줄 이상이면 왼쪽.
#: 긴 칸만 `ds-static-lines` 로 감싼다 — inline-block 이라 한 줄이면 가운데에 놓이고, 감기면 칸을 채워 왼쪽에서 시작한다.
TABLE_ALIGN_CSS = (
    "table caption,table tr>th,table tr>td,table .num{text-align:center;vertical-align:middle}"
    ".ds-static-lines{display:inline-block;max-width:100%;text-align:left;vertical-align:middle}"
)
#: 이 글자 수 이하는 감쌀 필요가 없다(늘 가운데).
_SHORT_CELL = 12


def wrap_long_cells(page: str) -> str:
    """첫 열이 아닌 긴 `td` 와 머리 정보 칸(`.meta-strip dd`)의 내용을 감싼다. 짧은 칸의 마크업은 그대로 둔다."""
    def row(match: re.Match) -> str:
        cells = iter(range(1_000_000))

        def cell(c: re.Match) -> str:
            if next(cells) == 0 or c.group(1) != "td":
                return c.group(0)
            text = html.unescape(re.sub(r"<[^>]+>", "", c.group(3))).strip()
            if len(text) <= _SHORT_CELL:
                return c.group(0)
            return f'<td{c.group(2)}><span class="ds-static-lines">{c.group(3)}</span></td>'

        return re.sub(r"<(t[dh])\b([^>]*)>(.*?)</\1>", cell, match.group(0), flags=re.S)

    def table_(match: re.Match) -> str:
        return re.sub(r"<tr\b[^>]*>.*?</tr>", row, match.group(0), flags=re.S)

    def strip(match: re.Match) -> str:
        return re.sub(r"<dd>(.*?)</dd>", r'<dd><span class="ds-static-lines">\1</span></dd>', match.group(0), flags=re.S)

    page = re.sub(r"<table\b[^>]*>.*?</table>", table_, page, flags=re.S)
    return re.sub(r'<dl class="meta-strip">.*?</dl>', strip, page, flags=re.S)


def document(title: str, css: str, body: str) -> str:
    """한 파일 HTML 문서. 머리는 시험 계약(`<!DOCTYPE html>`·`<html lang="ko">`)을 지킨다."""
    return ('<!DOCTYPE html>\n<html lang="ko"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{esc(title)}</title><style>{css}</style></head><body>"
            f'<main class="doc">{body}</main></body></html>\n')

"""SBOM HTML 보고서(붙임 3)의 내장 스타일 — `report_style.BASE_CSS`(배치 뼈대) 뒤에 붙고, 겉모양은 붙임 2(카드형)에 맞춘다.

스크립트는 없다. 포털은 리포트를 `sandbox` CSP 로 보여 주므로 탭·검색·정렬·CSV·상세 창(예전 판의 스크립트)은
동작하지 않았다(사용자 결정 2026-11-29: 뺀다). 종합·수치·명세검증 요약은 늘 보이고, 세부 구역(1~5)과 긴 목록은 `<details>` 로 접는다(인쇄하면 모두 펼쳐진다).
"""

SBOM_REPORT_CSS = """
/* ========== SBOM 리포트 ========== */
.doc { padding-top: 28px; }
.head-row { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 4px 24px; }
.doc-head .head-row .doc-sub { margin: 0 0 6px; }
.attach { font-weight: 600; color: var(--text-2); }
.meta-strip { margin-top: 12px; }
@media (min-width: 1024px) {
  .meta-strip { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1.4fr); }
  .meta-strip > div:nth-child(3n+1) { padding-left: 0; box-shadow: none; }
  .meta-strip > div:nth-child(n+4) { border-top: 1px solid var(--line); }
}
.meta-strip > div { padding-block: 10px; }
.hero { margin-top: 16px; }
.overall { padding: 18px 24px; background: var(--bg-subtle); }
.overall .eyebrow { font-size: 13px; line-height: 20px; color: var(--text-2); }
.o-title { font-size: 24px; line-height: 34px; font-weight: 600; letter-spacing: -0.02em; }
.overall .badges { display: flex; margin-top: 8px; }
.o-note { margin-top: 10px; max-width: 980px; font-size: 14px; line-height: 22px; color: var(--text-2); }
.o-note b { color: var(--text-1); }
.stat-unk { color: var(--text-2); font-size: 24px !important; }
.toc { margin-top: 20px; font-size: 14px; line-height: 26px; color: var(--text-3); }
.toc a { white-space: nowrap; }
.check { white-space: nowrap; }
.unident { margin-top: 6px; }
.unident li { font-size: 13px; line-height: 20px; color: var(--text-2); }

.dep-grid { display: grid; grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.3fr); gap: 16px; margin-top: 16px; align-items: start; }
.tree { font-size: 14px; line-height: 22px; }
.tree-h { font-size: 15px; line-height: 24px; font-weight: 600; margin-bottom: 8px; }
.tree ul ul { margin-left: 7px; padding-left: 20px; border-left: 1px solid var(--line-strong); }
.tree li { position: relative; padding-top: 10px; }
.tree ul ul > li::before { content: ""; position: absolute; left: -20px; top: 21px; width: 14px; border-top: 1px solid var(--line-strong); }
.tree .node { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; }
.prov-grid { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 0 24px; align-items: start; }
.prov-grid .sub-h { margin-top: 20px; }
.dot-list { margin-top: 8px; padding-left: 18px; list-style: disc; font-size: 14px; line-height: 24px; }

@media (max-width: 1023px) {
  .dep-grid, .prov-grid { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 767px) {
  .overall { padding: 16px; }
  .o-title { font-size: 20px; line-height: 30px; }
  .tree ul ul { padding-left: 14px; }
  .tree ul ul > li::before { left: -14px; width: 10px; }
}
@media print {
  .overall { background: none; border: 1.5pt solid #000; padding: 10pt 12pt; }
  .o-title { font-size: 14pt; line-height: 1.4; }
  .toc { display: none; }
  .dep-grid { grid-template-columns: minmax(0, 1fr); gap: 8pt; }
  .prov-grid { grid-template-columns: minmax(0, 1fr); }
  .tree { break-inside: avoid; }
  .fold > summary { break-inside: avoid; }
  /* 열이 많은 표 — 정한 너비대로 나눠 글자가 세로로 쪼개지지 않게 한다 */
  .table--wide:has(> colgroup) { table-layout: fixed; }
  .table--wide:has(> colgroup) :is(th, td) { min-width: 0 !important; padding: 4pt 2pt !important; font-size: 7.5pt; }
  .sec--fold > .fold > .fold-body, .sec--fold .fold .fold > .fold-body { padding: 6pt 4pt; }
}

/* ========== 붙임 2(점검 결과)와 같은 모양 — 카드형. 색의 뜻·굵기도 같다 ==========
   빨강 치명·악성·실패 · 주황 높음·취약 · 황토 보통 · 회색 낮음 · 노랑 확인 필요 · 보라 확인불가 · 초록 완료 */
body { background: #eceff1; color: #1f2937; line-height: 1.6; font-size: 15px; letter-spacing: 0;
  font-family: "Malgun Gothic", "맑은 고딕", "Apple SD Gothic Neo", "Noto Sans KR", "Segoe UI", sans-serif; }
.doc { max-width: 960px; margin: 24px auto; background: #fff; padding: 40px 44px; border-radius: 8px; box-shadow: 0 1px 6px rgba(0,0,0,.12); }
.doc-head .eyebrow.attach { font-size: 12.5px; font-weight: 400; color: #6b7280; }
.doc-head h1 { font-size: 24px; line-height: 1.6; font-weight: 700; }
.doc-head .doc-sub { font-size: 13px; color: #6b7280; }
.meta-strip { display: block; border: 0; border-top: 1px solid #e5e7eb; margin-top: 10px; font-size: 13px; }
.meta-strip > div, .meta-strip > div:first-child, .meta-strip > div:nth-child(n) { display: grid; grid-template-columns: 160px minmax(0, 1fr);
  padding: 0; border: 1px solid #e5e7eb; border-top: 0; box-shadow: none; }
.meta-strip dt { background: #f3f4f6; color: #374151; font-weight: 700; font-size: 13px; padding: 6px 10px; text-align: center; }
.meta-strip dd { margin: 0; padding: 6px 10px; font-size: 13px; line-height: 1.6; }
.sec { margin-top: 30px; padding-top: 0; border-top: 0; }
.sec > h2 { font-size: 17px; line-height: 1.6; font-weight: 800; letter-spacing: 0; padding-bottom: 6px; border-bottom: 2px solid #e5e7eb; }
.sec--fold { margin-top: 10px; }
#summary + .sec--fold { margin-top: 24px; }
.sec--fold > .fold > summary h2 { display: inline; padding: 0; border: 0; font-size: 17px; line-height: 1.6; font-weight: 800; letter-spacing: 0; }
.sec--fold > .fold > summary .count { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 4px 6px; }
.sec--fold > .fold > .fold-body { padding: 14px 16px 18px; }
.sec-body { scroll-margin-top: 84px; }
.sub-h, .tree-h { font-size: 15px; font-weight: 800; letter-spacing: 0; color: #111827; margin-top: 22px; }
.table-wrap { border-radius: 0; box-shadow: none; }
.table-wrap > .table--wide { min-width: 0; }
.meta-strip dd small { display: block; font-size: 12px; color: #6b7280; }
.table { font-size: 13px; line-height: 1.6; }
.table th, .table td, .table tbody th { border: 1px solid #e5e7eb; padding: 6px 10px; }
.table tr:last-child > td, .table tbody tr:last-child > th { border-bottom: 1px solid #e5e7eb; }
.table th, .table tbody th { background: #f3f4f6; color: #374151; font-weight: 700; font-size: 13px; }
.stats { gap: 10px; background: none; box-shadow: none; border-radius: 0; overflow: visible; }
.stat-cell { flex-basis: 120px; padding: 12px 14px; border: 1px solid #e5e7eb; border-radius: 8px; background: #fafafa; }
.stat-value { font-size: 24px; line-height: 1.1; font-weight: 800; }
.stat-label { font-size: 12.5px; color: #6b7280; }
.stat-cell.is-danger .stat-value { color: #c0392b; }
.stat-cell.is-warning .stat-value { color: #e67e22; }
.card.overall { border: 3px solid #6b7280; border-radius: 12px; box-shadow: none; padding: 16px 20px; background: #f3f4f6; }
.o-title { font-size: 22px; font-weight: 800; letter-spacing: 0; }
.card.overall.o-ng { background: #fef2f2; border-color: #dc2626; } .overall.o-ng .o-title { color: #991b1b; }
.card.overall.o-hi { background: #fef0e4; border-color: #d35400; } .overall.o-hi .o-title { color: #9a3d00; }
.card.overall.o-rv { background: #fffbeb; border-color: #d97706; } .overall.o-rv .o-title { color: #92400e; }
.badge { height: auto; padding: 1px 9px; border-radius: 5px; font-size: 12px; line-height: 1.6; font-weight: 700; }
.badge--solid { background: #c0392b; color: #fff; }
.badge--danger { background: #e67e22; color: #fff; }
.badge--warning { background: #946200; color: #fff; }
.badge--medium { background: #c9a227; color: #fff; }
.badge--low { background: #7f8c8d; color: #fff; }
.badge--success { background: #1b7a3d; color: #fff; }
.badge--unknown { background: #6d28d9; color: #fff; }
.alert--info { background: #eff6ff; box-shadow: inset 0 0 0 1px #93c5fd; border-radius: 8px; color: #1e3a8a; }
.fold { border: 1px solid #e5e7eb; border-radius: 8px; box-shadow: none; overflow: hidden; }
.fold > summary { background: #f3f4f6; font-size: 16px; font-weight: 800; }
.card { border: 1px solid #e5e7eb; border-radius: 8px; box-shadow: none; padding: 14px 16px; }
.pk { display: inline-block; padding: 0 8px; border-radius: 999px; color: #fff; }
.pk-ok { background: #1b7a3d; } .pk-rv { background: #946200; } .pk-ng { background: #c0392b; } .pk-un { background: #6d28d9; }
.table tr[data-status="malicious"] > td { background: #fdecea; }
.table tr[data-status="vulnerable"] > td { background: #fef0e4; }
.table tr[data-status="review"] > td { background: #fff6d6; }
.table tr[data-status="malicious"] > td:first-child { box-shadow: inset 5px 0 0 #c0392b; }
.table tr[data-status="vulnerable"] > td:first-child { box-shadow: inset 5px 0 0 #d35400; }
.table tr[data-status="review"] > td:first-child { box-shadow: inset 5px 0 0 #946200; }
.badge, .pk, .overall, .table tr > td, .table th, .meta-strip dt, .fold > summary { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
@media print {
  body { background: #fff; }
  .doc { max-width: none; margin: 0; padding: 0; box-shadow: none; }
  .badge--solid { background: #c0392b !important; color: #fff !important; border: 0; }
  .badge--danger { background: #e67e22 !important; } .badge--warning { background: #946200 !important; }
  .badge--medium { background: #c9a227 !important; } .badge--low { background: #7f8c8d !important; }
  .badge--success { background: #1b7a3d !important; } .badge--unknown { background: #6d28d9 !important; }
}
"""

"""SBOM HTML 보고서(붙임 3)의 내장 스타일 — 공용 토큰(`report_style.BASE_CSS`) 뒤에 붙는 SBOM 전용 규칙.

스크립트는 없다. 포털은 리포트를 `sandbox` CSP 로 보여 주므로 탭·검색·정렬·CSV·상세 창(예전 판의 스크립트)은
동작하지 않았다(사용자 결정 2026-11-29: 뺀다). 모든 구역이 차례로 보이고, 긴 목록은 `<details>` 로 접는다.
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
}
"""

"""점검 결과 리포트(HTML) — 보안성검토 「붙임 2 · AI체커 결과 보고서」 모양.

`report.render_html` 이 이 모듈을 부른다. **문장과 수치는 `report.py` 의 같은 보조 함수에서 나온다**
(`_deploy_verdict`·`_remedy_items`·`_action_order`·`_rule_groups` …) — Markdown 리포트와 같은 사실을
배치·무게·색만 바꿔 그린다. 판정은 게이트(`gate.gate_status`) 한 곳에서만 계산한다.

읽는 순서(설계 시안, 2026-11-29 결정):
머리(붙임 2) → 판정 카드 → 「먼저 할 일 — 조치 순서」 + 「점검 범위와 한계」 → 수치 줄 → 정직성 알림
→ 「보안성검토 점검 항목」 8행 → 조치 가이드 → 1 지금 막아야 하는 것(차단 패키지 표 + 필수 조치 카드 **기본 펼침**)
→ 2 그다음 → 3 나머지 → 패키지 점검 전체 → 검토 범위 및 한계 → 보안담당자용 상세 → 수정 프롬프트 → 부록.

포털은 이 파일을 `sandbox` CSP 로 보여 준다 — 스크립트가 돌지 않는다. 그래서 스크립트를 넣지 않는다
(복사 단추를 뺐다. 프롬프트 상자는 누르면 전체가 선택된다 — CSS `user-select: all`).
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime

from . import report as R
from .report_style import BASE_CSS, ICON, alert, document, esc, fold, md, plain, table
from .schema import Decision, ScanReport, Severity

RESULT_CSS = """/* ========== 점검 결과 리포트 ========== */
.head-row { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 4px 24px; }
.doc-head .head-row .doc-sub { margin: 0 0 6px; }
.doc { padding-top: 28px; }
.meta-strip { margin-top: 12px; }
@media (min-width: 1024px) {
  .meta-strip { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1.5fr); }
  .meta-strip > div:nth-child(3n+1) { padding-left: 0; box-shadow: none; }
  .meta-strip > div:nth-child(n+4) { border-top: 1px solid var(--line); }
}
.meta-strip > div { padding-block: 10px; }
.hero { margin-top: 16px; display: grid; gap: 12px; }
.first3 { display: flex; flex-wrap: wrap; gap: 12px; align-items: stretch; }
.first3 > .card { flex: 1.3 1 300px; padding: 16px 24px; }
.first3 > .todo { flex: 1.75 1 440px; }
.first3 > .todo--empty { flex: 1 1 300px; align-self: flex-start; }
.scope > h3 { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; }
.scope > h3 a { font-size: 13px; font-weight: 400; white-space: nowrap; }
.hero + .stats .stat-cell { padding-block: 12px; }
.hero + .stats .stat-value { font-size: 28px; line-height: 36px; }
.verdict { padding: 18px 24px 10px; }
.verdict .eyebrow { font-size: 13px; line-height: 20px; color: var(--text-2); }
.v-title { display: flex; align-items: center; gap: 10px; font-size: 36px; line-height: 46px; font-weight: 500; letter-spacing: -0.03em; }
.v-title svg.icon { width: 32px; height: 32px; stroke-width: 2; }
.verdict--block { background: var(--danger-soft); box-shadow: inset 0 0 0 1px var(--danger-line); }
.verdict--block .v-title { color: var(--danger-fg); }
.verdict--warn { background: var(--warning-soft); box-shadow: inset 0 0 0 1px var(--warning-line); }
.verdict--warn .v-title { color: var(--warning); }
.verdict--ok { background: var(--success-soft); box-shadow: inset 0 0 0 1px var(--success-line); }
.verdict--ok .v-title { color: var(--success); }
.verdict--none { background: var(--surface-muted); box-shadow: inset 0 0 0 1px var(--line-strong); }
.v-lead { margin-top: 6px; font-size: 18px; line-height: 28px; font-weight: 600; letter-spacing: -0.02em; }
.v-rest { margin-top: 4px; font-size: 15px; line-height: 24px; color: var(--text-2); }
.v-rest b { color: var(--text-1); }
.v-foot { display: flex; flex-wrap: wrap; align-items: center; gap: 0 24px; margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--line); }
.v-note { flex: 1 1 420px; font-size: 13px; line-height: 20px; color: var(--text-2); }
.v-foot > * { min-width: 0; }
.v-criteria[open] { flex-basis: 100%; }
.v-criteria > summary { display: inline-flex; align-items: center; gap: 8px; min-height: 32px; font-size: 13px; line-height: 20px; font-weight: 600; color: var(--text-2); }
.v-criteria > .table-wrap { margin: 6px 0 8px; }
.v-criteria .table tbody th { width: 170px; }
.v-criteria .table tbody th .badge { margin-left: 6px; vertical-align: 1px; }
.remedy { counter-reset: r; margin-top: 6px; }
.remedy li { counter-increment: r; position: relative; padding: 7px 0 7px 34px; font-size: 14px; line-height: 22px; }
.remedy li + li { border-top: 1px solid var(--line); }
.remedy li::before { content: counter(r); position: absolute; left: 0; top: 8px; width: 22px; height: 22px; border-radius: 50%; background: var(--surface-muted); color: var(--text-2); font-size: 12px; line-height: 22px; font-weight: 700; text-align: center; font-variant-numeric: tabular-nums; }

.todo-note { margin-top: 4px; font-size: 14px; line-height: 22px; color: var(--text-2); }
.todo-note b { color: var(--text-1); }
.todo-empty { margin-top: 8px; font-size: 14px; line-height: 22px; color: var(--text-2); }
.steps { margin-top: 8px; }
.step + .step { border-top: 1px solid var(--line); }
.step-head { display: flex; align-items: flex-start; gap: 10px; padding: 10px 0 6px; color: inherit; text-decoration: none; }
.step-head:hover .o-t b { text-decoration: underline; text-underline-offset: 3px; }
.o-go { flex: none; font-size: 13px; line-height: 24px; color: var(--text-accent); white-space: nowrap; }
.step-items { margin: 0 0 8px 32px; }
.step-items li { position: relative; padding: 3px 0 3px 14px; font-size: 14px; line-height: 22px; color: var(--text-2); }
.step-items li::before { content: ""; position: absolute; left: 2px; top: 12px; width: 4px; height: 4px; border-radius: 50%; background: var(--text-3); }
.step-items li b, .step-items li code { color: var(--text-1); }
.step--1 .o-n { background: var(--danger-soft); color: var(--danger-fg); }
.step--2 .o-n { background: var(--warning-soft); color: var(--warning); }
.o-n { flex: none; width: 22px; height: 22px; margin-top: 1px; border-radius: 50%; background: var(--surface-muted); color: var(--text-2); font-size: 12px; line-height: 22px; font-weight: 700; text-align: center; }
.o-t { flex: 1; min-width: 0; font-size: 14px; line-height: 24px; }
.o-t b { font-weight: 600; }
.o-t small { font-size: 13px; line-height: 20px; color: var(--text-3); white-space: nowrap; }
.scope .desc { margin-top: 8px; grid-template-columns: 84px minmax(0, 1fr); gap: 4px 12px; }
.scope .desc small { display: block; font-size: 13px; line-height: 20px; color: var(--text-2); }
.scope .limit { margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 14px; line-height: 22px; color: var(--text-2); }
.scope .limit b { color: var(--text-1); }

.sev-rows { margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px 24px; }
.sev-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.sev-lab { font-size: 13px; line-height: 22px; color: var(--text-3); }
.toc { margin-top: 20px; font-size: 14px; line-height: 26px; color: var(--text-3); }
.toc a { white-space: nowrap; }

.guide { margin-top: 32px; }
.sec--form { margin-top: 32px; }
.g-lead { margin-top: 4px; font-size: 15px; line-height: 24px; color: var(--text-2); }
.g-steps { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 24px; margin-top: 16px; }
.g-steps li { display: flex; gap: 12px; min-width: 0; }
.g-steps li > div { min-width: 0; font-size: 14px; line-height: 22px; color: var(--text-2); }
.g-steps li b { display: block; font-size: 16px; line-height: 24px; color: var(--text-1); font-weight: 600; }
.g-n { flex: none; width: 24px; height: 24px; border-radius: 50%; box-shadow: inset 0 0 0 1px var(--line-strong); font-size: 13px; line-height: 24px; text-align: center; font-weight: 700; color: var(--text-1); }
.say { margin-top: 8px; }
.say-lab { display: block; font-size: 12px; line-height: 18px; color: var(--text-3); }
.say .prompt { display: block; margin-top: 2px; padding: 8px 12px; font-family: var(--font-sans); font-size: 14px; line-height: 22px; letter-spacing: -0.01em; }
.g-caveat { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--line); font-size: 14px; line-height: 22px; }

/* 발견 카드 — 구역마다 무게를 달리한다 */
.cards { margin-top: 16px; display: grid; gap: 8px; }
.finding { padding: 0; }
.finding > summary { display: flex; align-items: flex-start; gap: 12px; padding: 16px 20px; }
.finding > summary::before { margin-top: 8px; }
.finding > summary .badges { margin-top: 1px; flex: none; }
.f-main { flex: 1; min-width: 0; }
.f-title { display: block; font-size: 16px; line-height: 24px; font-weight: 600; letter-spacing: -0.02em; }
.f-where { display: block; margin-top: 2px; font-size: 13px; line-height: 20px; color: var(--text-3); }
.f-where code { color: var(--text-2); }
.f-rule { margin-top: 1px; flex: none; }
.f-body { padding: 4px 20px 20px 39px; }
.f-body .desc { padding-top: 14px; border-top: 1px solid var(--line); }
.f-body pre { margin: 0; }
.tier--a .finding { box-shadow: inset 0 0 0 1px var(--danger-line); }
.tier--a .f-title { font-size: 17px; line-height: 26px; }
.tier--c .cards { gap: 0; border-block: 1px solid var(--line); }
.tier--c .finding { border-radius: 0; box-shadow: none; }
.tier--c .finding + .finding { border-top: 1px solid var(--line); }
.tier--c .finding > summary { padding: 12px 4px; }
.tier--c .f-title { font-size: 15px; font-weight: 500; }
.tier--c .f-body { padding: 0 4px 16px 23px; }

.adv { font-size: 14px; line-height: 22px; }
.adv li { padding: 8px 0; }
.adv li + li { border-top: 1px solid var(--line); }
.mini-h { margin-top: 20px !important; font-size: 15px; line-height: 24px; font-weight: 600; }
.posture > h3 { font-size: 15px; }
.posture .desc { margin-top: 10px; }
.easy { margin-top: 16px; }
.easy .prompt { margin-top: 10px; font-family: var(--font-sans); font-size: 15px; line-height: 24px; letter-spacing: -0.01em; }
.plain-ol { margin-top: 12px; padding-left: 20px; list-style: decimal; font-size: 14px; line-height: 24px; }
.variants { margin-top: 8px; }
.variants .hero { margin-top: 12px; }
.variants .sub-h { margin-top: 24px; }

@media (max-width: 767px) {
  .verdict { padding: 16px 16px 10px; }
  .first3 > .card { padding: 16px; flex-basis: 100%; }
  .v-title { font-size: 28px; line-height: 38px; gap: 8px; }
  .v-title svg.icon { width: 26px; height: 26px; }
  .v-lead { font-size: 17px; line-height: 26px; }
  .g-steps { grid-template-columns: minmax(0, 1fr); gap: 16px; }
  .finding > summary { flex-wrap: wrap; padding: 14px 16px; gap: 8px 10px; }
  .finding > summary .badges { order: 1; }
  .f-rule { order: 2; margin-left: auto; }
  .f-main { order: 3; flex-basis: 100%; }
  .f-body { padding: 0 16px 16px; }
  .tier--c .f-body { padding: 0 4px 16px; }
  .scope .desc { grid-template-columns: 84px minmax(0, 1fr); gap: 4px 12px; }
  .scope .desc dt { margin-top: 0; font-size: 14px; }
}
@media print {
  .hero { gap: 8pt; margin-top: 10pt; }
  .first3 { gap: 8pt; }
  .first3 > .card { padding: 10pt; flex: 1 1 30%; }
  .verdict { border: 2pt solid #000 !important; background: none !important; padding: 10pt 12pt; }
  .v-title { font-size: 20pt; line-height: 1.3; color: #000 !important; }
  .v-lead { font-size: 11pt; line-height: 1.5; }
  .guide { padding: 10pt; }
  .toc { display: none; }
  .finding { break-inside: auto; }
  .finding > summary { break-inside: avoid; padding: 8pt 10pt; }
  .f-body { padding: 0 10pt 10pt; }
  .tier--a .finding { border: 1.5pt solid #000; }
  .tier--c .cards { border: 0; }
  .tier--c .finding { border: 0; border-top: 0.5px solid #8a8f9f; }
  .g-steps { gap: 10pt; }
}

.attach { font-weight: 600; color: var(--text-2); }
.meta-strip .path { display: block; margin-top: 2px; font-family: var(--font-mono); font-size: 12px; line-height: 18px; letter-spacing: 0; color: var(--text-3); overflow-wrap: anywhere; }
.table--form tbody th { min-width: 220px; }
.tier .remedy { margin-top: 12px; }
@media (max-width: 767px) {
  .step-items { margin-left: 0; }
  .o-go { display: none; }
}
@media print {
  .o-go { display: none; }
  .step-items li::before { background: #000; }
}
"""

SEV_BADGE = {
    Severity.critical: "badge badge--solid",
    Severity.high: "badge badge--danger",
    Severity.medium: "badge badge--warning",
    Severity.low: "badge",
}
RESULT_BADGE = {"적합": "badge badge--success", "부적합": "badge badge--danger", "확인 필요": "badge badge--warning"}

#: 붙임 번호 — 보안성검토 서식 「제출문서 및 산출물」의 붙임 2.
ATTACHMENT_LABEL = "붙임 2 · AI 기반 보안 취약점 점검 결과(AI체커)"

#: 조치 단계 → 본문 구역(같은 번호). 「먼저 할 일」 카드의 각 줄이 이 구역으로 이어진다.
_TIER_KEY = {"지금 막아야 하는 것": 1, "그다음": 2, "나머지": 3}
_SECTION_TITLE = {1: "지금 막아야 하는 것", 2: "그다음 — 확인하고 고칠 것", 3: "나머지"}

#: 해소 방안(`_remedy_items`)의 종류 → 「먼저 할 일」의 어느 단계에 붙는가.
#: 'source'(소스 높은 위험 n건)는 1단계 줄 자체가 같은 수를 말하므로 따로 적지 않는다.
_REMEDY_SECTION = {
    "block_pkg": 1, "block_pkg_more": 1,
    "pkg": 2, "pkg_more": 2, "pkg_unchecked": 2, "malicious_possible": 2, "unpinned": 2, "license": 2,
}
_REMEDY_EXPOSURE = ("secret", "pii")
_CODE_LINE = {
    1: "필수 조치 코드 {count}건 — {hint}",
    2: "치명·높음 코드 {count}건 — 필수 조치 등급은 아니지만 위치와 근거를 먼저 확인하세요",
    3: "보통·낮음 코드 {count}건 — 순서가 뒤일 뿐 조치 대상입니다",
}


def _sev_badge(sev: Severity | None) -> str:
    if sev is None:
        return '<span class="badge">등급 없음</span>'
    return f'<span class="{SEV_BADGE[sev]}">{R._SEVERITY_LABEL_KO[sev]}</span>'


def _dec_badge(dec: Decision) -> str:
    label = R._DECISION_LABEL_KO.get(dec, dec.value)
    cls = {"block": "badge badge--danger", "warn": "badge badge--warning"}.get(dec.value, "badge")
    return f'<span class="{cls}">{esc(label)}</span>'


def _input_cell(value: str | None) -> str:
    """사용자가 점검 시작 때 적은 값. 없으면 비워 둔다 — 체커가 추정해 채우지 않는다."""
    return esc(value) if value else '<span class="missing">입력하지 않음</span>'


# --------------------------------------------------------------------------- 머리
def _head(report: ScanReport, ts: str) -> str:
    meta = dict(R._meta_rows(report, ts, None))
    target = str(report.target)
    base = re.split(r"[\\/]+", target.rstrip("\\/"))[-1] or target
    target_cell = f"<b>{esc(base)}</b>" + (f'<small class="path">{esc(target)}</small>' if base != target else "")
    cells = [
        ("대상", target_cell),
        ("대상 버전", _input_cell(getattr(report, "project_version", None))),
        ("검사일시", esc(ts)),
        ("선언한 검사 범위", _input_cell(getattr(report, "declared_scope", None))),
    ]
    if "판정 기준" in meta:
        cells.append(("판정 기준", md(meta["판정 기준"])))
    if "검사한 소스" in meta:
        cells.append(("검사한 소스", md(meta["검사한 소스"])))
    strip = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in cells)
    return ('<header class="doc-head"><div class="head-row"><div>'
            f'<p class="eyebrow attach">{esc(ATTACHMENT_LABEL)}</p><h1>코드 보안 검사 결과</h1></div>'
            '<p class="doc-sub">vibecode-checker · 공공 바이브 코딩 보안 가드레일</p></div>'
            f'<dl class="meta-strip">{strip}</dl></header>')


# --------------------------------------------------------------------------- 판정 카드
def _split_lead(text: str) -> tuple[str, str]:
    """판정 이유의 첫 문장과 나머지."""
    m = re.search(r"(?<=다)\.(?=\s|\)|$)|(?<=\))\.(?=\s)", text)
    if not m:
        return text, ""
    return text[: m.end()].strip(), text[m.end():].strip()


def _verdict_card(report: ScanReport) -> str:
    tone = R._deploy_status(report)
    text, _ = R._deploy_verdict(report)
    lead, rest = _split_lead(text)
    parts = [f'<section class="card verdict verdict--{tone}" aria-label="배포 판정">',
             '<p class="eyebrow">배포 판정</p>',
             f'<h2 class="v-title">{ICON[tone]}<span>{esc(R._VERDICT_LABEL[tone])}</span></h2>',
             f'<p class="v-lead">{md(lead)}</p>']
    if rest:
        parts.append(f'<p class="v-rest">{md(rest)}</p>')
    rows = ""
    for key, name, desc in R._CRITERIA_ROWS:
        here = ' <span class="badge badge--accent">이 보고서</span>' if key == tone else ""
        rows += f'<tr{" class=is-here" if key == tone else ""}><th scope="row">{esc(name)}{here}</th><td>{esc(desc)}</td></tr>'
    parts.append(f'<div class="v-foot"><p class="v-note">{md(R._TECH_VERDICT_NOTE)}</p>'
                 '<details class="v-criteria"><summary>이 판정의 기준</summary>'
                 f'<div class="table-wrap"><table class="table table--fit"><tbody>{rows}</tbody></table></div></details></div>')
    parts.append("</section>")
    return "".join(parts)


# --------------------------------------------------------------------------- 패키지 분류
def _sorted_components(report: ScanReport) -> list[dict]:
    comps = R._dep_merged_components(R._dep_audits(report))
    comps.sort(key=lambda comp: (-R._dep_check_rank(comp["check"]), 0 if not comp["check"].get("checked") else 1,
                                 str(comp["check"].get("name") or "").lower()))
    return comps


def _package_split(report: ScanReport) -> tuple[list[dict], list[dict], list[dict]]:
    """(전체, 배포를 막는 것, 확인이 필요한 것). 막는 것 = 게이트의 차단 사유에 오른 패키지."""
    from .gate import gate_status

    comps = _sorted_components(report) if R._dep_audits(report) else []
    names = {(str(r.get("package")), r.get("version")) for r in gate_status(report)["block_reasons"]}
    block = [c for c in comps if (str(c["check"].get("name")), c["check"].get("version")) in names]
    review = [c for c in comps if c not in block and (
        c["check"].get("vulnerability_count") or c["check"].get("is_malicious_package") or R._pkg_note(c["check"])
        or not c["check"].get("checked"))]
    return comps, block, review


# --------------------------------------------------------------------------- 먼저 할 일
def _todo_plan(report: ScanReport) -> dict[int, dict]:
    """「먼저 할 일」 — 조치 단계(1·2·3)마다 머리 수치와 해소 방안 문장을 모은다.

    해소 방안(`_remedy_items`)과 조치 순서(`_action_order`)를 한 목록으로 합친다(사용자 결정 2026-11-29).
    번호는 본문 구역 번호와 같다.
    """
    tiers = {_TIER_KEY[t["label"]]: t for t in R._action_order(report.findings)} if report.findings else {}
    _comps, block, review = _package_split(report)
    plan: dict[int, dict] = {n: {"code": tiers.get(n), "pkgs": 0, "items": [], "remedies": []} for n in (1, 2, 3)}
    plan[1]["pkgs"] = len(block)
    plan[2]["pkgs"] = len(review)
    exposure: list[str] = []
    extra: list[str] = []
    for kind, text in R._remedy_items(report):
        if kind in _REMEDY_SECTION:
            plan[_REMEDY_SECTION[kind]]["items"].append(text)
            plan[_REMEDY_SECTION[kind]]["remedies"].append(text)
        elif kind in _REMEDY_EXPOSURE:
            exposure.append(text)
        elif kind == "coverage":
            extra.append(text)
    # 코드 발견 줄 — 차단 패키지 다음, 비밀값·개인정보 재발급 안내 앞(재발급은 코드 발견의 뒷일이다).
    for n, p in plan.items():
        if p["code"]:
            p["items"].append(_CODE_LINE[n].format(count=p["code"]["count"], hint=p["code"]["hint"].split(" — ", 1)[-1]))
        if n == 2 and review and not p["remedies"]:
            p["items"].append(f"확인이 필요한 패키지 {len(review)}종 — 취약점 기록·이름·출처를 확인하고 표의 「조치」 칸대로 올리세요")
    if exposure:
        first = next((n for n in (1, 2, 3) if plan[n]["code"]), 1)
        plan[first]["items"].extend(exposure)
    # 소스만 고쳐서는 끝이 아니다 — 패키지가 있는 첫 단계의 맨 앞에(예전 「조치 순서」의 패키지 단계 문장).
    dep_row = R._dep_domain_row(report)
    if report.findings and dep_row and dep_row["count"]:
        step = 1 if block else 2
        plan[step]["items"].insert(0, R._dep_also_note(report))
    plan = {n: p for n, p in plan.items() if p["code"] or p["pkgs"] or p["items"]}
    if extra:
        plan[4] = {"code": None, "pkgs": 0, "items": extra, "remedies": extra}
    return plan


def _todo_card(report: ScanReport, plan: dict[int, dict]) -> str:
    tone = R._deploy_status(report)
    if not plan:
        if tone != "ok":
            return ""
        return ('<section class="card todo todo--empty" id="todo"><h3>먼저 할 일 — 조치 순서</h3>'
                '<p class="todo-empty">조치할 항목이 없습니다. 「점검 범위와 한계」에서 이번 점검이 보지 못한 범위를 확인하세요.</p></section>')
    lis = ""
    for n, p in sorted(plan.items()):
        if n == 4:
            head = '<span class="o-n">+</span><span class="o-t"><b>검사 범위 보완</b></span>'
            href, go = "#scope", "범위와 한계"
        else:
            bits = []
            if p["pkgs"]:
                bits.append(f"패키지 {p['pkgs']}종")
            if p["code"]:
                bits.append(f"코드 {p['code']['count']}건")
            hint = " · ".join(bits)
            head = (f'<span class="o-n">{n}</span><span class="o-t"><b>{esc(_SECTION_TITLE[n])}</b>'
                    + (f' <small>{esc(hint)}</small>' if hint else "") + "</span>")
            href, go = f"#tier-{n}", f"{n}번 구역"
        items = p["items"]
        sub ="".join(f"<li>{md(x)}</li>" for x in items)
        lis += (f'<li class="step step--{n}"><a class="step-head" href="{href}">{head}<span class="o-go">{esc(go)}</span></a>'
                + (f'<ul class="step-items">{sub}</ul>' if sub else "") + "</li>")
    note = md(R._action_order_note(report)) if report.findings else ""
    return ('<section class="card todo" id="todo"><h3>먼저 할 일 — 조치 순서</h3>'
            + (f'<p class="todo-note">{note}</p>' if note else "")
            + f'<ol class="steps">{lis}</ol>'
            '<p class="note-sm">위에서부터 처리하세요. 위치·근거·고치는 법은 아래 같은 번호 구역에 있습니다.</p></section>')


_SKIP_REASON = {"budget": "일의 양 한도", "parse_error": "구문 오류", "too_large": "크기 상한", "error": "분석 오류"}


def _analysis_skip_rows(report: ScanReport) -> list[tuple[str, str, int, list[str]]]:
    """(엔진, 사유 한글, 파일 수, 경로 표본) — 흐름 분석이 통째로 건너뛴 파일. 없으면 빈 목록."""
    out = []
    for s in getattr(report.engines, "analysis_skips", None) or []:
        if not s.file_count:
            continue
        out.append((s.engine, _SKIP_REASON.get(s.reason, s.reason), int(s.file_count), list(s.files or [])))
    return out


def _scope_card(report: ScanReport) -> str:
    ext = R._ext_distribution(report.scanned_files)
    ext_s = " · ".join(f"{esc(k)} {n}건" for k, n in ext.most_common()) or "—"
    rows = [("검사한 파일", f"{len(report.scanned_files)}건 ({ext_s})")]
    if report.skipped_files:
        rc = Counter(R._short_reason(s.reason) for s in report.skipped_files)
        rows.append(("검사 제외", f"{len(report.skipped_files)}건 (" + " · ".join(f"{esc(r)} {n}건" for r, n in rc.most_common()) + ")"))
    eng = report.engines
    off = list(eng.unavailable) + list(eng.failed)
    cell = f"가동 {len(eng.used)}"
    if off:
        cell += f" · <b>미가동 {len(off)}</b>"
        for x in off:
            tag = "필수" if x.name in (eng.required or []) else "선택"
            cell += f'<small><b>{esc(x.name)}</b>({tag}) — {esc(x.reason.replace("`", ""))}</small>'
    rows.append(("검사 엔진", cell))
    skips = _analysis_skip_rows(report)
    if skips:
        total = sum(n for _, _, n, _ in skips)
        parts = " · ".join(f"{esc(e)} {esc(r)} {n}건" for e, r, n, _ in skips)
        rows.append(("흐름 분석 건너뜀", f"<b>{total}건</b> ({parts}) — 이 파일들은 변수 경유 추적을 받지 않았습니다"))
    intel = R._intel_cell(report)
    if intel:
        rows.append(("패키지 검사", md(intel)))
    dl = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows)
    return (f'<section class="card scope"><h3><span>점검 범위와 한계</span><a href="#scope">전체 보기</a></h3><dl class="desc">{dl}</dl>'
            f'<p class="limit"><b>{esc(R._LIMIT_ZERO)}</b></p></section>')


# --------------------------------------------------------------------------- 수치 줄
def _stats(report: ScanReport, suppressed: list) -> str:
    s = report.summary
    block_n = s.by_decision.get(Decision.block.value, 0)
    top = s.highest_severity
    cells = [("", str(len(report.scanned_files)), "검사한 파일", "")]
    uniq = R._unique_location_count(report.findings)
    cells.append(("", str(s.finding_count), "발견된 위험", f"고유 위치 {uniq}곳" if report.findings else ""))
    cells.append(("is-danger" if block_n else "", str(block_n), R._DECISION_LABEL_KO[Decision.block] + R._path_class_suffix(s), ""))
    cells.append(("is-danger" if top in (Severity.critical, Severity.high) else "is-warning" if top == Severity.medium else "",
                  R._SEVERITY_LABEL_KO[top] if top else "—", "최고 심각도", ""))
    if report.external_surface:
        n_api, n_pkg, gukoe, warn = R._external_stats(report)
        n_res = sum(1 for c in report.external_surface if c.kind == "resource")
        sub = f"국외 {gukoe}" + (f" · 개인정보 인접 {warn}" if warn else "") + (f" · 폐쇄망 영향 {n_res}" if n_res else "")
        cells.append(("is-danger" if warn else "", str(n_api + n_pkg + n_res), "외부 연결", sub))
    audits = R._dep_audits(report)
    if audits:
        _, unchecked, vuln, _, nf = R._dep_stats(audits)
        sub = f"미존재 {nf}" if nf else (f"판정불가 {unchecked}" if unchecked else "검사 시점 기준")
        cells.append(("is-danger" if vuln else "", str(vuln), "취약 패키지", sub))
    if suppressed:
        cells.append(("", str(len(suppressed)), "승인된 예외", "요약 제외"))
    out = '<div class="stats">'
    for cls, v, lab, sub in cells:
        out += (f'<div class="stat-cell {cls}"><div class="stat-value">{esc(v)}</div><div class="stat-label">{esc(lab)}</div>'
                + (f'<div class="stat-sub">{esc(sub)}</div>' if sub else "") + "</div>")
    out += "</div>"

    dep_row = R._dep_domain_row(report)

    def chips(label: str, counts) -> str:
        cs = "".join(f'<span class="{SEV_BADGE[sv]}">{R._SEVERITY_LABEL_KO[sv]} {counts.get(sv.value, 0)}</span>'
                     for sv in (Severity.critical, Severity.high, Severity.medium, Severity.low) if counts.get(sv.value, 0))
        if not cs:
            return ""
        lab = f'<span class="sev-lab">{esc(label)}</span>' if label else ""
        return f'<div class="sev-row">{lab}<span class="badges">{cs}</span></div>'

    rows = chips("소스 코드" if dep_row else "", s.by_severity)
    if dep_row:
        rows += chips("의존성(패키지)", dep_row["by_severity"])
    if rows:
        out += f'<div class="sev-rows">{rows}</div>'
    if dep_row and dep_row["count"]:
        out += (f'<p class="note"><b>총 조치 대상: 소스 코드 {s.finding_count}건 + 패키지 {dep_row["count"]}종</b> — 단위가 달라 더하지 않으며, '
                "두 심각도는 서로 다른 기준으로 정해집니다(부록 '심각도 판정 기준').</p>")
    if s.finding_count == 0:
        out += '<div class="alerts">' + alert("info", "발견된 위험이 없습니다. 다만 본 도구는 보조 가드레일이며 공식 보안성 검토를 대체하지 않습니다.") + "</div>"
    return out


# --------------------------------------------------------------------------- 정직성 알림
def _banners(report: ScanReport, suppressed: list, *, tier2: bool) -> list[str]:
    """정직성 알림 — 예전 리포트와 같은 조건·같은 순서. '판정 낮춤'은 2번 구역이 있으면 그 머리로 간다."""
    out: list[str] = []
    if (m := R._scan_mode_note(report)):
        out.append(alert("info", md(m)))
    for line in R._suppression_banner_md(report, suppressed):
        t = line.lstrip("> ").strip()
        if t:
            out.append(alert("warning", md(t)))
    if not tier2 and (adj := R._adjustment_banner(report)):
        out.append(alert("info", md(adj)))
    dep_audits = R._dep_audits(report)
    dc = R._dependency_check_banner(report)
    if dc:
        out.append(alert("warning", md(dc)))
    if dep_audits and (x := R._registry_banner(dep_audits)):
        out.append(alert("warning", md(x)))
    if dep_audits and not dc and (x := R._intel_cache_banner(dep_audits)):
        out.append(alert("warning", md(x)))
    if dep_audits and (x := R._dep_truncation_banner(dep_audits)):
        out.append(alert("warning", md(x)))
    if (x := R._source_truncation_banner(report)):
        out.append(alert("warning", md(x)))
    if (x := R._oversized_source_banner(report)):
        out.append(alert("warning", md(x)))
    for x in R._ruleset_banners(report):
        out.append(alert("warning", md(x)))
    manifest_skips = [s for s in report.skipped_files if "의존성 매니페스트" in (s.reason or "")]
    if not dep_audits and manifest_skips and not getattr(report, "dependency_check", None):
        names = ", ".join(s.path.replace("\\", "/").rsplit("/", 1)[-1] for s in manifest_skips)
        out.append(alert("warning", f"<b>의존성 검사 별도 필요</b> — {esc(names)} 은(는) 코드 스캔 대상이 아닙니다. 취약·악성 패키지는 "
                                    "<code>gvskb check-package</code> 또는 MCP <code>scan_dependencies</code>로 따로 검사하세요."))
    build = R._build_artifact_skips(report)
    if build:
        out.append(alert("info", f"빌드 산출물 {len(build)}건 제외 — 압축·번들·캐시 파일은 원본 소스가 아니라 검사 대상에서 자동 제외했습니다 (오탐 방지)."))
    return out


# --------------------------------------------------------------------------- 서식 8항목
def _form_section(report: ScanReport) -> str:
    t = report.form_v12 if report.form_v12 and report.form_v12.get("items") else None
    if not t:
        return ""
    rows = [f'<tr><th scope="row">{esc(r["label"])}</th>'
            f'<td><span class="{RESULT_BADGE.get(r["result"], "badge")}">{esc(r["result"])}</span></td>'
            f'<td>{esc(r["basis"])}</td><td>{esc(r["action"] or "—")}</td></tr>' for r in t["items"]]
    overall = f'<span class="{RESULT_BADGE.get(t["overall"], "badge")}">종합 {esc(t["overall"])}</span>'
    return (f'<section class="sec sec--form" id="form"><h2>보안성검토 점검 항목{overall}</h2>'
            f'<p class="sec-lead">보안성검토 서식의 「AI체커 점검 항목」 8개에 대한 결과입니다. 서식 「보안점검 결과」의 AI체커 행에는 '
            f'종합 <b>{esc(t["overall"])}</b> ({esc(t["summary"])})을 옮겨 적습니다. 「적합」은 자동 탐지 룰 기준의 결과이며 안전 보증이 아닙니다. '
            "배포 게이트 판정과는 별개의 칸입니다.</p>"
            + table(["AI체커 점검 항목", "결과", "근거", "조치"], rows, "table--form") + "</section>")


# --------------------------------------------------------------------------- 조치 가이드
def _guide(report: ScanReport) -> str:
    if not report.findings:
        return ""
    lis = ""
    for i, (title, desc, say) in enumerate(R._ACTION_STEPS, 1):
        say_html = f'<p class="say"><span class="say-lab">이렇게 말하세요</span><span class="prompt">{esc(say)}</span></p>' if say else ""
        extra = '<p class="note-sm">또는 아래 「수정 프롬프트」 구역의 문장을 통째로 복사해 쓰세요.</p>' if title == "고치기" else ""
        lis += f'<li><span class="g-n">{i}</span><div><b>{esc(title)}</b><p>{esc(desc)}</p>{say_html}{extra}</div></li>'
    return ('<section class="card guide" id="guide"><h3>조치 가이드 — 3단계만 따라 하세요</h3>'
            f'<p class="g-lead">{esc(plain(R._action_lead(report)))}</p><ol class="g-steps">{lis}</ol>'
            f'<p class="g-caveat"><b>{esc(R._ACTION_CAVEAT)}</b></p></section>')


# --------------------------------------------------------------------------- 발견 카드
def _finding_card(group: dict, *, open_: bool) -> str:
    """머리(심각도·결정 → 제목 → 위치·건수 → 룰) / 몸(증거 → 근거 수준 → 왜 위험한가 → 고치는 법 …)."""
    f = group["sample"]
    findings = group["findings"]
    loc = R._locations_by_file(findings, limit_files=R._LOC_FILE_LIMIT)
    lowered = '<span class="badge">판정 낮춤</span>' if f.severity_adjusted else ""
    head = (f'<summary><span class="badges">{_sev_badge(group["severity"])}{_dec_badge(group["decision"])}{lowered}</span>'
            f'<span class="f-main"><span class="f-title">{esc(f.plain_title)}</span>'
            f'<span class="f-where">위치 <code>{esc(loc)}</code> · {group["count"]}건 · 파일 {group["files"]}개</span></span>'
            f'<span class="tag f-rule">{esc(group["rule_id"])}</span></summary>')
    rows: list[tuple[str, str]] = []
    if f.evidence:
        rows.append((esc(R._evidence_label(f.evidence)), f'<code class="ev">{esc(R._oneline(f.evidence))}</code>'))
    rows.append(("근거 수준", esc(R._confidence_label(f.confidence, f.engine))))
    if f.severity_adjusted:
        rows.append(("심각도 조정", esc(f.severity_adjusted)))
    if f.why_it_matters:
        rows.append(("왜 위험한가", esc(f.why_it_matters.strip())))
    if f.public_sector_impact:
        rows.append(("공공 업무 영향", esc(", ".join(f.public_sector_impact))))
    if f.safe_fix:
        rows.append(("안전한 수정 방향", f"<pre>{esc(f.safe_fix.strip())}</pre>"))
    flags = []
    if f.can_auto_fix:
        flags.append("자동 수정 가능 (diff 미리보기 후 적용)")
    if f.requires_approval_to_bypass:
        flags.append("우회 시 보안담당자 승인 + 감사 로그 필요")
    if flags:
        rows.append(("처리", esc(" · ".join(flags))))
    domain = R._security_domain(f)[1]
    rows.append(("룰 · 분류", f'<span class="badges"><span class="tag">{esc(R._rule_label(f))}</span>'
                              f'<span class="tag">{esc(f.category)}</span></span> <span class="muted">분야: {esc(domain)}</span>'))
    if f.references:
        rows.append(("출처", esc(", ".join(f.references[:5]))))
    dl = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows)
    return f'<details class="card finding"{" open" if open_ else ""}>{head}<div class="f-body"><dl class="desc">{dl}</dl></div></details>'


_PKG_HEAD = ["패키지", "버전", "심각도", "판정", "조치", "출처", "비고"]


def _pkg_rows(comps: list[dict]) -> list[str]:
    rows = []
    for comp in comps:
        c = comp["check"]
        sev = R._dep_component_severity(c)
        fix = "—"
        if c.get("vulnerability_count") or c.get("is_malicious_package"):
            fix = md(R._upgrade_hint(c.get("recommended_version"), (c.get("registry_metadata") or {}).get("latest_version"),
                                     c.get("version"), c.get("upgrade_plan")))
        rows.append(
            f'<tr><td><b>{esc(c.get("name", "?"))}</b></td><td class="nowrap">{esc(c.get("version") or "—")}</td>'
            f"<td>{_sev_badge(sev) if sev else '—'}</td><td>{esc(plain(R._pkg_verdict_label(c)))}</td>"
            f'<td>{fix}</td><td>{esc(" · ".join(comp["sources"]))}</td><td>{esc(R._pkg_note(c)) or "—"}</td></tr>')
    return rows


def _tier_sections(report: ScanReport, plan: dict[int, dict]) -> str:
    out = ""
    _comps, block_comps, review_comps = _package_split(report)
    tiers = {_TIER_KEY[t["label"]]: t for t in R._action_order(report.findings)} if report.findings else {}
    masked = any(R._evidence_label(f.evidence) == R._EVIDENCE_LABEL_MASKED for f in report.findings)
    pii = R._privacy_findings(report.findings)
    first_code = next((n for n in (1, 2, 3) if n in tiers), None)

    def code_head(n: int) -> str:
        """개인정보·비밀값 주의와 마스킹 안내 — 발견 카드가 있는 첫 구역의 카드 위에 한 번만."""
        if n != first_code:
            return ""
        h = ""
        if pii:
            files = len({f.location.file for f in pii})
            h += ('<div class="alerts">' + alert(
                "danger", f"<b>개인정보·비밀값 주의 — {len(pii)}건 · 파일 {files}개</b><br>노출된 비밀값(키·비밀번호)은 코드 삭제만으로 "
                "부족합니다 — <b>반드시 재발급(폐기)</b>하고, 개인정보 유출 정황은 기관 개인정보보호 담당자에게 지체 없이 알리세요.") + "</div>")
        if masked:
            h += f'<p class="note-sm">{esc(R.MASKING_NOTE)}</p>'
        return h

    def leftover(n: int, has_table: bool) -> str:
        """표·카드로 나타나지 않는 해소 방안(패키지를 짝지을 수 없을 때 등)은 문장으로 남긴다."""
        items = (plan.get(n) or {}).get("remedies") or []
        if not items or has_table:
            return ""
        return '<ol class="remedy">' + "".join(f"<li>{md(x)}</li>" for x in items) + "</ol>"

    # 1 — 지금 막아야 하는 것
    t1 = tiers.get(1)
    if 1 in plan:
        n_code = t1["count"] if t1 else 0
        out += ('<section class="sec tier tier--a" id="tier-1"><h2>1. 지금 막아야 하는 것'
                + (f'<span class="badge badge--danger">패키지 {len(block_comps)}종</span>' if block_comps else "")
                + (f'<span class="badge badge--danger">코드 {n_code}건</span>' if n_code else "") + "</h2>")
        if report.findings:
            out += f'<p class="sec-lead">{md(R._action_order_note(report))}</p>'
        out += leftover(1, bool(block_comps))
        if block_comps:
            out += '<h3 class="sub-h" id="tier-1-pkg">배포를 막는 패키지</h3>'
            out += (f'<p class="note">{md(R._dep_also_note(report))} 아래 패키지는 사유 기록으로 넘길 수 없는 등급입니다. '
                    '개별 취약점 내역은 <a href="#deps">패키지(의존성) 점검 전체</a>에 있습니다.</p>')
            out += table(_PKG_HEAD, _pkg_rows(block_comps), "table--wide")
        if t1:
            out += (f'<h3 class="sub-h" id="tier-1-code">필수 조치 코드 — {t1["count"]}건</h3>'
                    f'<p class="note">{esc(t1["hint"])}. 제목 줄을 누르면 접고 펼칩니다. 인쇄할 때는 모두 펼쳐집니다.</p>')
            out += code_head(1)
            out += '<div class="cards">' + "".join(_finding_card(x, open_=True) for x in t1["groups"]) + "</div>"
        out += "</section>"

    # 2 — 그다음(치명·높음, 확인이 필요한 패키지)
    t2 = tiers.get(2)
    if 2 in plan:
        n = t2["count"] if t2 else 0
        out += ('<section class="sec tier tier--b" id="tier-2"><h2>2. 그다음 — 확인하고 고칠 것'
                + (f'<span class="badge badge--warning">코드 {n}건</span>' if n else "")
                + (f'<span class="badge badge--warning">패키지 {len(review_comps)}종</span>' if review_comps else "") + "</h2>")
        if t2:
            out += f'<p class="sec-lead">{esc(t2["hint"])} 등급이지만 필수 조치 대상은 아닌 발견입니다. 제목 줄을 눌러 위치와 근거를 확인하세요.</p>'
            if (adj := R._adjustment_banner(report)):
                out += '<div class="alerts">' + alert("info", md(adj)) + "</div>"
            out += code_head(2)
            out += '<div class="cards">' + "".join(_finding_card(x, open_=False) for x in t2["groups"]) + "</div>"
        out += leftover(2, bool(review_comps))
        if review_comps:
            also = f"{md(R._dep_also_note(report))} " if report.findings and not block_comps else ""
            out += ('<h3 class="sub-h" id="tier-2-pkg">확인이 필요한 패키지</h3><p class="note">' + also + '차단 기준에는 걸리지 않았지만 취약점 기록이 있거나 '
                    "이름·출처를 확인해야 하는 패키지입니다.</p>")
            out += table(_PKG_HEAD, _pkg_rows(review_comps), "table--wide")
        out += "</section>"

    # 3 — 나머지(보통·낮음)
    t3 = tiers.get(3)
    if t3:
        out += (f'<section class="sec tier tier--c" id="tier-3"><h2>3. 나머지<span class="badge">코드 {t3["count"]}건</span></h2>'
                f'<p class="sec-lead">{esc(t3["hint"])}.</p>' + code_head(3)
                + '<div class="cards">' + "".join(_finding_card(x, open_=False) for x in t3["groups"]) + "</div></section>")
    return out


# --------------------------------------------------------------------------- 패키지 전체
def _deps_section(report: ScanReport) -> str:
    audits = R._dep_audits(report)
    if not audits:
        return ""
    checked, unchecked, vuln, _blocked, nf = R._dep_stats(audits)
    comps = _sorted_components(report)
    out = ('<section class="sec" id="deps"><h2>패키지(의존성) 점검 전체'
           f'<span class="badge">검사 {checked}</span><span class="badge">판정불가 {unchecked}</span>'
           f'<span class="badge{" badge--danger" if vuln else ""}">취약·악성 {vuln}</span>'
           + (f'<span class="badge badge--danger">미존재 {nf}</span>' if nf else "") + "</h2>")
    out += f'<p class="sec-lead">{md(R._dep_unit_note(vuln, comps).lstrip("> "))}</p>'
    rows = []
    for a in audits:
        title = a.get("manifest") or a.get("ecosystem", "manifest")
        note = "—"
        if a.get("verdict") == "unparsed":
            note = f'{esc(a.get("note", "파싱하지 못했습니다."))} <b>파싱 0건은 \'안전\'이 아닙니다.</b>'
        rows.append(f'<tr><td><code>{esc(title)}</code></td><td>{esc(a.get("ecosystem", "?"))}</td><td>{esc(a.get("verdict", "?"))}</td><td>{note}</td></tr>')
    out += '<h3 class="sub-h">의존성 목록 파일별 판정</h3>' + table(["파일", "생태계", "판정", "비고"], rows)
    if comps:
        out += (f'<h3 class="sub-h">컴포넌트 (고유 {len(comps)}종)</h3><p class="note">같은 패키지가 매니페스트·설치본·번들에 함께 있어도 '
                "<b>한 줄로 셉니다</b>. 조치는 패키지 단위이며 <b>출처의 모든 사본에 함께</b> 적용하세요.</p>")
        rows = []
        for comp in comps:
            c = comp["check"]
            rows.append(f'<tr><td><b>{esc(c.get("name", "?"))}</b></td><td class="nowrap">{esc(c.get("version") or "—")}</td>'
                        f"<td>{esc(R._pkg_license_label(c))}</td><td>{esc(plain(R._pkg_verdict_label(c)))}</td>"
                        f'<td>{esc(" · ".join(comp["sources"]))}</td><td>{esc(R._pkg_note(c)) or "—"}</td></tr>')
        out += table(["패키지", "버전", "라이선스", "판정", "출처", "비고"], rows)
        folds = ""
        for comp in comps:
            c = comp["check"]
            lines = R._advisory_lines(c)
            if not lines:
                continue
            lis = ""
            for ln, url in lines:
                link = (f' <a href="{esc(url)}" target="_blank" rel="noopener noreferrer">원문 확인</a>' if url else "")
                lis += f"<li>{esc(ln)}{link}</li>"
            body = f'<ul class="adv">{lis}</ul><p class="note">{md(R._pkg_upgrade_hint(c))}</p>'
            title = f'{esc(c.get("name", "?"))} {esc(c.get("version") or "")}'.strip()
            folds += fold(title, body, count=f'개별 취약점 {c.get("vulnerability_count") or len(lines)}건')
        if folds:
            out += '<h3 class="sub-h">패키지별 개별 취약점</h3><div class="folds">' + folds + "</div>"
    if unchecked:
        out += '<div class="alerts">' + alert("warning", "<b>판정 불가는 '안전'이 아닙니다</b> — 온라인 환경 또는 최신 인텔 캐시(<code>gvskb update-intel</code>)로 다시 검사하세요.") + "</div>"
    return out + "</section>"


# --------------------------------------------------------------------------- 검토 범위 및 한계
def _scope_section(report: ScanReport) -> str:
    ext = R._ext_distribution(report.scanned_files)
    ext_s = " · ".join(f"{esc(k)} {n}건" for k, n in ext.most_common()) or "—"
    rows = [f'<tr><th scope="row">검토 범위</th><td>파일 {len(report.scanned_files)}건 ({ext_s}) · 정적(소스코드) 검사이며 코드를 실행하지 않습니다</td></tr>']
    if report.skipped_files:
        rc = Counter(R._short_reason(s.reason) for s in report.skipped_files)
        rs = " · ".join(f"{esc(r)} {n}건" for r, n in rc.most_common())
        note = ""
        if any("확장자 아님" in (s.reason or "") for s in report.skipped_files):
            note = "<br><b>'검사 대상 확장자 아님'은 검사되지 않았다는 뜻</b>이며 위험이 없다는 의미가 아닙니다."
        rows.append(f'<tr><th scope="row">검사 제외</th><td>{len(report.skipped_files)}건 ({rs}) · 아래 \'생략된 파일\' 목록 참조{note}</td></tr>')
    out = '<section class="sec" id="scope"><h2>검토 범위 및 한계</h2>'
    out += f'<div class="stack">{table(["구분", "내용"], rows)}'
    out += alert("warning", f"<b>한계 고지</b> — {esc(R._LIMIT_HEAD)} <b>{esc(R._LIMIT_ZERO)}</b> {esc(R._LIMIT_BODY)} <b>{esc(R._LIMIT_TAIL)}</b>")
    out += f'<p class="note-sm">참고 — {esc(report.disclaimer.replace(chr(10), " "))}</p></div>'
    eng = report.engines
    out += '<h3 class="sub-h" id="engines">검사 엔진</h3>'
    erows = [f'<tr><th scope="row">가동 {len(eng.used)}</th><td>{esc(" · ".join(eng.used) or "—")}</td></tr>']
    for x in list(eng.unavailable) + list(eng.failed):
        tag = "필수 미가동" if x.name in (eng.required or []) else "미가동(선택)"
        cls = "badge badge--danger" if tag == "필수 미가동" else "badge badge--warning"
        erows.append(f'<tr><th scope="row"><span class="{cls}">{tag}</span></th><td><code>{esc(x.name)}</code> — {esc(x.reason.replace("`", ""))}</td></tr>')
    out += table(["상태", "엔진"], erows)
    skips = _analysis_skip_rows(report)
    if skips:
        out += '<h3 class="sub-h" id="analysis-skips">흐름 분석이 건너뛴 파일</h3>'
        out += ('<p class="note">python-flow·js-flow 는 일의 양 한도를 넘거나 구문 오류가 있는 파일을 통째로 건너뜁니다(일부만 본 결과는 내지 않습니다). '
                '아래 파일은 다른 엔진의 검사는 받았지만 <b>변수·함수 경유 추적은 받지 않았습니다</b>. 깨끗하다는 뜻이 아닙니다.</p>')
        krows = []
        for e, r, n, files in skips:
            sample = ", ".join(f"<code>{esc(f)}</code>" for f in files[:5])
            more = f" 외 {n - len(files[:5])}건" if n > len(files[:5]) else ""
            krows.append(f'<tr><th scope="row"><code>{esc(e)}</code></th><td>{esc(r)}</td><td class="num">{n}</td><td class="wrap">{sample}{more}</td></tr>')
        out += table(["엔진", "사유", "파일 수", "경로"], krows)
    non_build = [s for s in report.skipped_files if "빌드 산출물" not in (s.reason or "")]
    build = R._build_artifact_skips(report)
    if non_build:
        srows = [f'<tr><td class="wrap"><code>{esc(s.path)}</code></td><td>{md(s.reason)}</td></tr>' for s in non_build[:30]]
        more = f'<p class="note-sm">… 외 {len(non_build) - 30}건</p>' if len(non_build) > 30 else ""
        out += '<h3 class="sub-h">생략된 파일</h3>' + table(["경로", "이유"], srows) + more
    if build:
        sample = ", ".join(esc(s.path) for s in build[:6])
        more = f" 외 {len(build) - 6}건" if len(build) > 6 else ""
        out += f'<p class="note">빌드 산출물 제외 {len(build)}건: {sample}{more} — 압축/번들·빌드 출력 디렉터리는 원본 소스가 아니므로 검사하지 않습니다.</p>'
    return out + "</section>"


# --------------------------------------------------------------------------- 보안담당자용 상세
def _officer_section(report: ScanReport, suppressed: list) -> str:
    domains = R._group_by_domain(report.findings)
    dep_row = R._dep_domain_row(report)
    out = '<section class="sec" id="officer"><h2>보안담당자용 상세</h2>'
    out += '<h3 class="sub-h">보안 분야 개요</h3>'
    if domains or dep_row:
        rows = [f'<tr><th scope="row">{esc(d["label"])}</th><td>{_sev_badge(d["max_severity"])}</td><td class="num">{d["count"]}</td>'
                f'<td>{esc(d["breakdown"])}</td><td class="num">{d["files"]}</td></tr>' for d in domains]
        if dep_row:
            rows.append(f'<tr><th scope="row">{esc(dep_row["label"])}</th><td>{_sev_badge(dep_row["max_severity"]) if dep_row["max_severity"] else "—"}</td>'
                        f'<td class="num">{dep_row["count"]}</td><td>{esc(R._dep_breakdown_text(dep_row))}</td><td class="num">패키지 {dep_row["packages"]}종</td></tr>')
        out += table(["분야", "최고 심각도", "건수", "심각도별 내역", "파일"], rows, num=(2, 4))
        for n in R._domain_table_notes(report, domains, dep_row):
            out += f'<p class="note-sm">{md(n)}</p>'
        multi = R._multi_rule_lines(report.findings)
        if multi:
            items = " · ".join(f"<b>{esc(m['file'].replace(chr(92), '/'))}:{m['line']}</b> — 관련 룰 {len(m['rules'])}개 ({esc(', '.join(m['rules']))})"
                               for m in multi[:12])
            if len(multi) > 12:
                items += f" · 외 {len(multi) - 12}곳"
            out += (f'<p class="note-sm"><b>같은 줄 다중 지적</b> — 발견 {report.summary.finding_count}건 중 고유 위치는 '
                    f"{R._unique_location_count(report.findings)}곳입니다. 한 줄에 여러 기준(룰)이 함께 걸린 위치: {items}. 한 곳을 고치면 관련 룰이 함께 해소됩니다.</p>")
    else:
        out += alert("info", "발견된 위험이 없어 분야별 상세가 없습니다.")

    folds = ""
    if suppressed:
        rows = [f"<tr><td><code>{esc(R._rule_label(f))}</code></td><td><code>{esc(f.location.file)}:{f.location.line}</code></td>"
                f"<td>{_sev_badge(f.severity)}</td><td>{esc(f.suppress_reason or '')}</td></tr>" for f in suppressed]
        folds += fold("승인된 예외 내역 (게이트 통과, 기록 유지)", table(["룰", "위치", "심각도", "사유(승인·만료 포함)"], rows)
                      + '<p class="note-sm">예외는 위험이 사라졌다는 뜻이 아닙니다 — 만료일이 지나면 자동으로 다시 차단됩니다.</p>',
                      count=f"{len(suppressed)}건", anchor="suppressed")
    if report.external_surface:
        folds += _external_fold(report)
    notes = getattr(report, "posture_notes", None) or []
    if notes:
        body = ('<p class="note">룰은 코드에 있는 모양을 잡습니다. 아래는 없어서 생기는 항목으로 차단·경고 수에 들어가지 않습니다. '
                "프록시·플랫폼에서 처리한다면 그 근거를 남기면 됩니다.</p>")
        for n in notes:
            dl = f'<dt>내용</dt><dd>{esc(n.get("detail", ""))}</dd>'
            if n.get("files"):
                dl += "<dt>진입점</dt><dd>" + " · ".join(f"<code>{esc(x)}</code>" for x in n["files"]) + "</dd>"
            if n.get("safe_fix"):
                dl += f'<dt>조치</dt><dd>{esc(n["safe_fix"])}</dd>'
            body += (f'<div class="card posture"><h3>{esc(n.get("title", ""))} <span class="tag">{esc(n.get("id", ""))}</span></h3>'
                     f'<dl class="desc">{dl}</dl></div>')
        folds += fold("보안 자세 관찰 (정보 · 판정과 무관)", body, count=f"{len(notes)}건", anchor="posture")
    entries = getattr(report, "autoexec_surface", None) or []
    if entries:
        wf = sum(1 for x in entries if x.get("finding_count"))
        rows = []
        for x in entries:
            kind = R._AUTOEXEC_KIND_KO.get(x.get("kind", ""), x.get("kind", ""))
            parsed = ('<span class="badge badge--success">해석함</span>' if x.get("parsed", True)
                      else f'<span class="badge badge--danger">해석 못 함</span> {esc(x.get("note", ""))}')
            rows.append(f'<tr><td class="wrap"><code>{esc(x.get("path", ""))}</code></td><td>{esc(kind)}</td><td>{parsed}</td>'
                        f'<td class="num">{x.get("finding_count", 0)}건</td></tr>')
        body = ('<p class="note">저장소를 열거나 에이전트 세션을 켜거나 파이썬을 기동하면 실행되는 자리입니다. 제외 규칙과 무관하게 이름으로 찾아 '
                "파서로만 읽었습니다(실행하지 않음). 해석 못 함은 깨끗함이 아닙니다.</p>") + table(["파일", "종류", "해석", "발견"], rows, num=(3,))
        folds += fold("자동 실행·공급망 표면 (IDE·에이전트·CI·npm·런타임 설정)", body,
                      count=f"{len(entries)}개" + (f" · 발견 있는 파일 {wf}" if wf else ""), anchor="autoexec")
    folds += _mois_fold(report)
    return out + f'<h3 class="sub-h">인벤토리·대조표</h3><div class="folds">{folds}</div></section>'


def _external_fold(report: ScanReport) -> str:
    api = [c for c in report.external_surface if c.kind == "api"]
    pkg = [c for c in report.external_surface if c.kind == "package"]
    res = [c for c in report.external_surface if c.kind == "resource"]
    n_api, n_pkg, gukoe, warn = R._external_stats(report)
    egress = sum(1 for c in report.external_surface if c.airgap_impact == "egress")
    body = alert("info", "<b>사용 금지가 아닙니다.</b> 외부로 데이터를 보낼 수 있는 지점 목록입니다. <b>개인정보 인접</b>·<b>국외 전송</b>을 먼저 확인하세요.")
    if (ag := R._airgap_note(res, egress)):
        body += alert("warning", md(ag))
    if api:
        rows = []
        for c in api:
            region, oper = c.region or "확인", c.operator or "미상 — 직접 확인"
            rev = '<span class="badge badge--warning">검토 필요</span>' if c.review_level == "warn" else '<span class="badge">참고</span>'
            if c.context == "doc-or-installer":
                rev, region, oper = '<span class="badge">문서·설치</span>', "—", "운영 중 전송 아님"
            loc = c.location if c.call_count <= 1 else f"{c.location} 외 {c.call_count - 1}곳"
            info = c.data_summary + (f" · 모델 {c.model}" if c.model else "")
            rows.append(f'<tr><td class="wrap"><code>{esc(c.target)}</code></td><td>{esc(R._cat_ko(c.category))}</td><td class="wrap"><code>{esc(loc)}</code></td>'
                        f"<td>{esc(info)}</td><td>{esc(region)}<small>{esc(oper)}</small></td><td>{rev}</td></tr>")
        body += '<h4 class="mini-h">외부 API 호출 (검토 필요 먼저)</h4>' + table(["대상(호스트)", "종류", "위치", "이용 정보(요약)", "국외이전(운영주체)", "검토"], rows,
                                                                       "table--wide extbl", widths=(20, 9, 23, 30, 11, 7))
    if res:
        rows = [f'<tr><td class="wrap"><code>{esc(c.target)}</code></td><td class="wrap"><code>{esc(c.location if c.call_count <= 1 else f"{c.location} 외 {c.call_count - 1}곳")}</code></td>'
                f"<td>{esc(c.data_summary)}</td><td>{esc(c.operator or '미상 — 직접 확인')}</td>"
                '<td><span class="badge badge--warning">로딩 실패 — 화면·기능 파손</span></td></tr>' for c in res]
        body += '<h4 class="mini-h">외부 리소스 로딩 (CDN 등) — 폐쇄망에서 동작 불가</h4>' + table(["대상(호스트)", "위치", "내용", "운영주체", "폐쇄망 영향"], rows)
    if pkg:
        rows = [f'<tr><td><b>{esc(c.target)}</b></td><td class="nowrap">{esc(c.version or "—")}</td><td>{esc(R._cat_ko(c.category))}</td>'
                f"<td>{esc(c.operator or '—')}</td><td>{esc(c.data_summary)}</td></tr>" for c in pkg]
        body += '<h4 class="mini-h">설치된 외부 플러그인 · 라이브러리</h4>' + table(["플러그인/라이브러리", "버전", "종류", "전송 대상(운영주체)", "이용 정보(요약)"], rows)
    body += ('<p class="note"><b>검토 체크리스트</b> — 검토 필요 지점마다: ① 무슨 데이터? ② 개인정보 포함? ③ 국외이전 동의·망분리·기관 AI정책 부합? '
             "④ AI API 입력 데이터의 <b>학습 이용·보존 여부</b>는 서비스 약관과 기관 계약(옵트아웃 설정)으로 확인</p>"
             '<p class="note-sm"><b>최소 목록</b>입니다 — 변수로 조립된 호스트는 누락될 수 있습니다. \'이용 정보·국외\'는 검토를 돕는 신호이며 실제 전송 페이로드를 확정하지 않습니다.</p>')
    cnt = (f"API {n_api} · 플러그인 {n_pkg}" + (f" · 외부 리소스 {len(res)}" if res else "") + (f" · 국외 {gukoe}" if gukoe else "")
           + (f" · 개인정보 인접 {warn}" if warn else ""))
    return fold("외부 연결 인벤토리", body, count=cnt, anchor="external")


def _mois_fold(report: ScanReport) -> str:
    from .mois_table import mois_result_table

    tbl = mois_result_table(report)
    s = tbl["summary"]
    rows = []
    for r in tbl["items"]:
        rules = ", ".join(f"<code>{esc(x)}</code>" for x in r["rules"][:4]) + (f" 외 {len(r['rules']) - 4}" if len(r["rules"]) > 4 else "")
        result = f"<b>발견</b> {r['findings']}건(차단 {r['block']} · 경고 {r['warn']})" if r["findings"] else esc(r["status"])
        rows.append(f'<tr{" class=is-here" if r["findings"] else ""}><td class="nowrap">{esc(r["id"][len("MOIS-49-"):])}</td><td>{esc(r["section"])}</td>'
                    f'<td>{esc(r["title"])}</td><td>{result}</td><td class="wrap">{rules or "—"}</td></tr>')
    body = f'<p class="note">{esc(R._MOIS_INTRO.replace("**", ""))}</p>' + table(["항목", "절", "명칭", "결과", "자동 탐지 룰"], rows, "table--wide")
    if tbl["outside"]:
        orows = [f"<tr><td>{esc(o['label'])}</td><td class=num>{o['findings']}({o['block']})</td>"
                 f"<td class=wrap>{', '.join(f'<code>{esc(x)}</code>' for x in o['rules'][:5])}</td></tr>" for o in tbl["outside"]]
        body += '<h4 class="mini-h">49개 항목 밖 (공급망·개발환경·AI·플랫폼)</h4>' + table(["분류", "발견(차단)", "룰"], orows)
    return fold("행정안전부 SW 개발보안 49개 항목 결과표", body, count=f'발견 있는 항목 {s["with_findings"]}/{s["items"]}', anchor="mois")


# --------------------------------------------------------------------------- 수정 프롬프트 · 부록
def _prompt_section(report: ScanReport) -> str:
    dep_prompt = R._dep_fix_prompt_text(report)
    if not (report.findings or dep_prompt):
        return ""
    out = ('<section class="sec" id="prompts"><h2>수정 프롬프트</h2><p class="sec-lead">쓰던 AI 도구에 전달하는 문장입니다. '
           "회색 상자를 한 번 누르면 상자 전체가 선택됩니다(복사는 Ctrl+C).</p>")
    out += ('<div class="card easy"><h3>가장 쉬운 방법</h3><p class="note">쓰던 AI 도구(커서·클로드 코드 등)에 아래 문장을 그대로 붙여넣으면 끝입니다. '
            f'아래 유형별 블록은 필요할 때 따로 복사하세요.</p><p class="prompt">{esc(R._SAY_FIX)}</p></div>')
    if dep_prompt:
        out += '<div class="alerts">' + alert("warning", md(R._dep_prompt_warn(report))) + "</div>"
    groups = R._rule_groups(report.findings)
    blocks = "".join(f'<p class="prompt">{esc(R._fix_prompt_text(g))}</p>' for g in groups)
    if dep_prompt:
        blocks += f'<p class="prompt">{esc(dep_prompt)}</p>'
    n = len(groups) + (1 if dep_prompt else 0)
    out += '<div class="folds">' + fold("유형별 수정 프롬프트", blocks, count=f"{n}개 블록") + "</div></section>"
    return out


def _appendix(report: ScanReport, ts: str, saved_path: str | None, reproduce_command: str | None) -> str:
    dep_row = R._dep_domain_row(report)
    out = '<section class="sec" id="appendix"><h2>부록</h2>'
    if report.findings or dep_row:
        rows = [f'<tr><th scope="row">{esc(a)}</th><td class="nowrap">{esc(b)}</td><td>{md(c)}</td></tr>' for a, b, c in R._severity_criteria_rows(report)]
        out += '<h3 class="sub-h">심각도 판정 기준</h3>' + table(["구분", "심각도", "기준"], rows)
    dist = R._guideline_distribution(report.findings) if report.findings else None
    if dist:
        rows = [f'<tr><th scope="row">{esc(k)}</th><td class="num">{v}</td></tr>' for k, v in dist.most_common()]
        out += '<h3 class="sub-h">가이드라인별 분포</h3>' + table(["가이드라인", "인용 건수"], rows, "table--fit", num=(1,))
    repro, _note = R._repro_command(report, reproduce_command)
    out += ('<h3 class="sub-h">재현 절차</h3><p class="note">같은 결과를 다시 만들거나 다른 환경에서 검증하려면 다음을 실행합니다.</p>'
            f'<pre class="prompt">{esc(repro)}</pre>')
    if (env := R._env_grade_line(report)) is not None:
        out += f'<p class="note">{md(env)}</p>'
    out += ('<h3 class="sub-h">수정 후 다시 검증</h3><ol class="plain-ol"><li><b>CLI</b>: 위 재현 명령(<code>gvskb scan ...</code>)을 다시 실행</li>'
            "<li><b>MCP(IDE)</b>: 수정한 코드를 <code>scan_code</code>에 다시 넘기거나 파일은 <code>scan_path</code> 호출</li>"
            f"<li><b>LLM 안내</b>: 위 권장 처리 순서({esc(R._DECISION_LABEL_KO[Decision.block])}→치명·높음→자동수정→나머지)를 그대로 지시문으로 사용</li></ol>")
    rows = [f'<tr><th scope="row">{esc(k)}</th><td class="wrap">{md(v) if k in ("판정 기준", "검사한 소스") else esc(v)}</td></tr>'
            for k, v in R._meta_rows(report, ts, saved_path)]
    out += '<h3 class="sub-h">문서 정보</h3>' + table(["항목", "값"], rows)
    return out + "</section>"


_NAV = (("form", "보안성검토 점검 항목"), ("tier-1", "1 지금 막아야 하는 것"), ("tier-2", "2 그다음"), ("tier-3", "3 나머지"),
        ("deps", "패키지 전체"), ("scope", "범위와 한계"), ("officer", "보안담당자용"), ("prompts", "수정 프롬프트"), ("appendix", "부록"))


def render_result_html(
    report: ScanReport,
    *,
    generated_at: datetime | None = None,
    reproduce_command: str | None = None,
    saved_path: str | None = None,
) -> str:
    ts = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M")
    # 승인된 예외(suppressed)는 본문 통계·상세에서 분리해 전용 접기에만 표시한다.
    suppressed = [f for f in report.findings if f.suppressed]
    if suppressed:
        report = report.model_copy(update={"findings": [f for f in report.findings if not f.suppressed]})
    plan = _todo_plan(report)
    tier2 = bool(report.findings) and any(t["label"] == "그다음" for t in R._action_order(report.findings))

    body = _head(report, ts)
    body += (f'<div class="hero">{_verdict_card(report)}'
             f'<div class="first3">{_todo_card(report, plan)}{_scope_card(report)}</div></div>')
    body += _stats(report, suppressed)
    main = (_tier_sections(report, plan) + _deps_section(report) + _scope_section(report)
            + _officer_section(report, suppressed) + _prompt_section(report)
            + _appendix(report, ts, saved_path, reproduce_command))
    form = _form_section(report)
    present = form + main
    nav = " · ".join(f'<a href="#{k}">{esc(v)}</a>' for k, v in _NAV if f'id="{k}"' in present)
    body += f'<nav class="toc" aria-label="구역 바로가기"><span class="muted">바로가기</span> {nav}</nav>'
    banners = _banners(report, suppressed, tier2=tier2)
    if banners:
        body += '<div class="alerts">' + "".join(banners) + "</div>"
    body += form + _guide(report) + main
    body += '<footer class="doc-foot">생성: vibecode-checker · 공공 바이브 코딩 보안 가드레일</footer>'
    return document(f"코드 보안 검사 결과 — {ATTACHMENT_LABEL.split(' · ')[0]}", BASE_CSS + RESULT_CSS, body)

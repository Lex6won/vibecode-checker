"""점검 결과 HTML 리포트(붙임 2) — 카드형 배치(판정 상자 · 조치 가이드 · 심각도 색 칩)에 결 디자인을 입힌 모양.

0.6.9 의 결 전환은 **위험이 강조되지 않고 밋밋하다**는 이유로 되돌렸다(2026-12-04). 이번(2026-12-23)에는 바탕·선·모서리·글꼴만
결을 따르고 **위험을 나타내는 색과 굵기는 카드형 그대로** 둔다(사용자 결정). 0.6.9 가 더한 내용도 그대로다 —
대상 버전·선언한 검사 범위(사용자가 준 값만), 「흐름 분석 건너뜀」(engines.analysis_skips), 서식 정본 8항목 글자, 붙임 2 번호.

:func:`gvskb.report.render_html` 이 :func:`render_result_html` 로 위임한다. 문장·수치는 Markdown 렌더러와 같은 보조 함수
(`report.py`)에서 뽑고, 여기에는 HTML 로 그리는 코드와 CSS 만 둔다. 외부 CSS·글꼴·스크립트를 불러오지 않는다(복사 단추의
작은 인라인 스크립트만 있고, 그것이 막힌 환경에서는 프롬프트 상자를 누르면 전체가 선택된다).
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime

from .report import (
    _SCOPE_NOT_COVERED,
    _scope_depth_rows,
    MASKING_NOTE, _ACTION_CAVEAT, _ACTION_STEPS, _AUTOEXEC_KIND_KO, _CRITERIA_ROWS, _DECISION_LABEL_KO, _EVIDENCE_LABEL_MASKED,
    _FORM_V12_INTRO, _NIS_CHECKLIST_INTRO, _NIS_INTRO, _LIMIT_BODY, _LIMIT_HEAD, _LIMIT_TAIL, _LIMIT_ZERO, _LOC_FILE_LIMIT, _MOIS_INTRO, _SAY_FIX, _SEVERITY_LABEL_KO,
    _ERROR_HANDLING_NOTE, _TECH_VERDICT_NOTE, _VERDICT_KICKER, _VERDICT_LABEL, _action_lead, _egress_destination_rows,
    _error_handling_summary, _pii_scope_rows, _action_order, _action_order_note, _adjustment_banner, _advisory_lines,
    _airgap_note, _build_artifact_skips, _cat_ko, _confidence_label, _dep_also_note, _dep_audits, _dep_breakdown_text,
    _dep_check_rank, _dep_domain_row, _dep_fix_prompt_text, _dep_merged_components, _dep_prompt_warn, _dep_stats,
    _dep_truncation_banner, _dep_unit_note, _dependency_check_banner, _deploy_status, _deploy_verdict, _domain_table_notes,
    _env_grade_line, _esc, _evidence_label, _ext_distribution, _external_stats, _fix_prompt_text, _group_by_domain,
    _guideline_distribution, _intel_cache_banner, _locations_by_file, _md_inline_to_html, _meta_rows,
    _multi_rule_lines, _oneline, _oversized_source_banner, _path_class_suffix, _pkg_license_label, _pkg_note, _pkg_upgrade_hint,
    _pkg_verdict_label, _privacy_findings, _registry_banner, _remedy_lines, _repro_command, _rule_groups, _rule_label,
    _ruleset_banners, _scan_mode_note, _severity_criteria_rows, _short_reason, _source_truncation_banner, _suppression_banner_md,
    _unique_location_count,
)
from .report_style import GYEOL_CSS, TABLE_ALIGN_CSS, TOKENS_CSS, wrap_long_cells
from .schema import Decision, Finding, ScanReport, Severity

#: 보안성검토 서식이 이 보고서를 부르는 이름.
ATTACHMENT_LABEL = "붙임 2 · AI 기반 보안 취약점 점검 결과(AI체커)"

_SKIP_REASON = {"budget": "일의 양 한도", "parse_error": "구문 오류", "too_large": "크기 상한", "error": "분석 오류"}


def _analysis_skip_rows(report: ScanReport) -> list[tuple[str, str, int, list[str]]]:
    """(엔진, 사유 한글, 파일 수, 경로 표본) — 흐름 분석이 통째로 건너뛴 파일. 없으면 빈 목록."""
    out = []
    for s in getattr(report.engines, "analysis_skips", None) or []:
        if not s.file_count:
            continue
        out.append((s.engine, _SKIP_REASON.get(s.reason, s.reason), int(s.file_count), list(s.files or [])))
    return out


def _input_cell(value: str | None) -> str:
    """사용자가 준 값만 적는다 — 없으면 '입력하지 않음'(추정하지 않는다)."""
    return _esc(value) if value else '<span class="missing">입력하지 않음</span>'


_RESULT_TONE = {"부적합": "t-ng", "확인 필요": "t-rv", "판정 불가": "t-un", "사람 점검": "t-hm", "적합": "t-ok"}
_RESULT_ORDER = ("부적합", "확인 필요", "판정 불가", "사람 점검", "적합")


def _result_chips(rows: list[dict]) -> str:
    """접힌 제목에서도 결과가 보이도록 — 결과별 건수 칩."""
    counts = Counter(r["result"] for r in rows)
    return "".join(f'<span class="st {_RESULT_TONE[k]}">{_esc(k)} {counts[k]}</span>' for k in _RESULT_ORDER if counts[k])


def _result_table_html(rows: list[dict], first_head: str) -> list[str]:
    p = [f'<table class="rtbl form"><tr><th>{first_head}</th><th>결과</th><th>근거</th><th>조치</th></tr>']
    for r in rows:
        p.append(f'<tr class="{_RESULT_TONE.get(r["result"], "t-no")}"><td>{_esc(r["label"])}</td>'
                 f'<td><b>{_esc(r["result"])}</b></td><td>{_md_inline_to_html(r["basis"])}</td>'
                 f'<td>{_md_inline_to_html(r["action"] or "—")}</td></tr>')
    p.append("</table>")
    return p


def _dep_tone(check: dict) -> str:
    verdict = check.get("verdict")
    if check.get("is_malicious_package") or verdict in ("not_found", "version_not_found", "registry_rejected", "malicious"):
        return "t-ng"
    if check.get("vulnerability_count"):
        return "t-hi"
    if verdict in ("unknown", "cooldown_hold", "suspicious_name"):
        return "t-rv"
    return "t-ok" if check.get("checked") else "t-un"


def _criteria_table_html(tone: str) -> str:
    rows = ""
    for key, name, desc in _CRITERIA_ROWS:
        mark = ' class="vhit"' if key == tone else ""
        here = " ← <b>이 보고서</b>" if key == tone else ""
        rows += f"<tr{mark}><th>{_esc(name)}</th><td>{_esc(desc)}{here}</td></tr>"
    return f'<table class="vcriteria">{rows}</table>'



def _verdict_box_html(report: ScanReport) -> str:
    """결론 박스(HTML) — 두괄식으로 가장 크게. 내용은 Markdown 과 같다."""
    tone = _deploy_status(report)
    deploy_text, _ = _deploy_verdict(report)
    parts = [
        f'<div class="verdict v-{tone}">',
        f'<div class="vkicker">{_esc(_VERDICT_KICKER)}</div>',
        f'<div class="vstatus">{_esc(_VERDICT_LABEL[tone])}</div>',
        f'<div class="vdetail">배포 판정 · {_md_inline_to_html(deploy_text)}</div>',
        f'<div class="vnote">{_md_inline_to_html(_TECH_VERDICT_NOTE)}</div>',
    ]
    remedies = _remedy_lines(report)
    if remedies:
        items = "".join(f"<li>{_md_inline_to_html(line)}</li>" for line in remedies)
        parts.append(f'<div class="vhead">해소 방안</div><ul class="vlist">{items}</ul>')
    egress = _egress_destination_rows(report)
    if egress:
        cells = "".join(
            f"<tr><td><code>{_esc(r['target'])}</code></td><td>{_esc(r['category'])}</td><td>{_esc(r['region'])}</td>"
            f"<td>{_esc(r['operator'])}</td><td>{_esc(r['phase'])}</td><td>{_esc(r['where'])}</td></tr>" for r in egress)
        parts.append('<div class="vhead">외부 통신 목적지(실증·행정망 프로파일)</div>'
                     '<table class="vcriteria"><tr><th>목적지</th><th>종류</th><th>국외/국내</th><th>운영주체</th><th>시점</th><th>위치</th></tr>'
                     f"{cells}</table>")
    parts.append('<div class="vhead">이 판정의 기준</div>')
    parts.append(_criteria_table_html(tone))
    parts.append("</div>")
    return "".join(parts)


def _meta_table_html(
    report: ScanReport, ts: str, saved_path: str | None = None,
) -> str:
    rows: list[tuple[str, str]] = []
    for k, v in _meta_rows(report, ts, saved_path):
        rows.append((k, _esc(v)))
        if k == "대상":
            # 0.6.9 부터: 사용자가 `--project-version`·`--declared-scope` 로 준 값만 적고, 없으면 추정하지 않는다.
            rows.append(("대상 버전", _input_cell(getattr(report, "project_version", None))))
            rows.append(("선언한 검사 범위", _input_cell(getattr(report, "declared_scope", None))))
    cells = "".join(f"<tr><th>{_esc(k)}</th><td>{v}</td></tr>" for k, v in rows)
    return f'<table class="metatbl">{cells}</table>'


def _pii_callout_html(pii: list[Finding]) -> str:
    """개인정보·비밀값 주의 콜아웃(HTML) — '비밀값' 분야 바로 아래에 붙는다."""
    pii_files = len({f.location.file for f in pii})
    return (
        f'<div class="piibox"><div class="ph">개인정보·비밀값 주의 — '
        f"{len(pii)}건 · 파일 {pii_files}개</div>"
        '<div class="kv" style="font-size:13px">노출된 비밀값(키·비밀번호)은 코드 삭제만으로 '
        "부족합니다 — <b>반드시 재발급(폐기)</b>하고, 개인정보 유출 정황은 기관 "
        "개인정보보호 담당자에게 지체 없이 알리세요.</div></div>"
    )


_SEVERITY_COLOR = {
    Severity.critical: "#c0392b",
    Severity.high: "#e67e22",
    Severity.medium: "#c9a227",
    Severity.low: "#7f8c8d",
}


_DECISION_COLOR = {
    Decision.block: "#c0392b",
    Decision.warn: "#e67e22",
    Decision.allow: "#2e7d32",
}


_HTML_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#eceff1;color:#1f2937;
  font-family:"Malgun Gothic","맑은 고딕","Apple SD Gothic Neo","Noto Sans KR",
  "Segoe UI",sans-serif;line-height:1.6;font-size:15px}
.page{max-width:960px;margin:24px auto;background:#fff;padding:40px 44px;
  box-shadow:0 1px 6px rgba(0,0,0,.12);border-radius:8px}
h1{font-size:24px;margin:0 0 4px;letter-spacing:-.3px}
h2{font-size:17px;margin:30px 0 12px;padding-bottom:6px;border-bottom:2px solid #e5e7eb}
h3{font-size:15px;margin:22px 0 8px;color:#111827}
.sub{color:#6b7280;font-size:13px;margin-bottom:18px}
.attach{color:#6b7280;font-size:12.5px;margin-bottom:6px}
.missing{color:#9ca3af}
.hero{padding:20px 24px;border-radius:10px;color:#fff;margin:10px 0 12px;
  page-break-inside:avoid}
.hero .heromain{font-weight:800;font-size:20px;line-height:1.45}
.hero .herosub{font-size:13px;font-weight:600;opacity:.93;margin-top:8px}
.meta{font-size:14px;color:#374151;margin:0 0 8px}
.meta b{color:#111827}
.depwarn{background:#fff8e1;border:1px solid #f0d27a;border-radius:6px;
  padding:10px 14px;font-size:13.5px;color:#7a5b00;margin:10px 0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 4px}
.chip{padding:5px 12px;border-radius:999px;font-size:13px;font-weight:600;color:#fff}
.kv{font-size:14px;margin:2px 0}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:8px 0;table-layout:auto}
th,td{border:1px solid #e5e7eb;padding:6px 10px;text-align:left}
th{text-align:center;vertical-align:middle}
/* 외부 연결 표 — 컬럼 폭을 고정해 '이용 정보'가 찌그러지지 않게 한다.
   긴 호스트명·파일 경로는 줄바꿈을 허용해 가로 스크롤을 만들지 않는다. */
.extbl{table-layout:fixed}
.extbl td{vertical-align:top;word-break:break-word;overflow-wrap:anywhere}
.extbl td.host{font-family:Consolas,"D2Coding",Pretendard,"Malgun Gothic",monospace;font-size:12.5px}
.extbl td.loc{font-size:12.5px;color:#374151}
.extbl th{white-space:nowrap}
th{background:#f3f4f6}
ol.steps{margin:6px 0 0;padding-left:22px}
ol.steps li{margin:3px 0}
.card{border:1px solid #e5e7eb;border-left:6px solid #999;border-radius:8px;
  padding:14px 16px;margin:12px 0;background:#fff;page-break-inside:avoid}
.card .badge{display:inline-block;color:#fff;font-weight:700;font-size:12px;
  padding:2px 9px;border-radius:5px;margin-right:8px;vertical-align:middle}
.card .ftitle{font-weight:700;font-size:15px;vertical-align:middle}
.card .loc{color:#6b7280;font-size:13px;margin-left:6px}
.row{margin:7px 0;font-size:14px}
.row .lab{display:inline-block;min-width:104px;color:#6b7280;font-weight:600;vertical-align:top}
.row .val{display:inline-block;max-width:600px}
.tag{display:inline-block;font-size:12px;padding:1px 7px;border-radius:4px;
  background:#eef2ff;color:#3730a3;margin-right:6px}
pre{background:#0f172a;color:#e2e8f0;border-radius:6px;padding:11px 13px;
  font-size:12.5px;overflow:auto;font-family:"D2Coding","Consolas",
  "Courier New",Pretendard,"Malgun Gothic",monospace;white-space:pre-wrap;word-break:break-all;margin:6px 0}
code.ev{background:#f1f5f9;border-radius:4px;padding:1px 6px;font-size:12.5px;
  font-family:"Consolas","Courier New",Pretendard,"Malgun Gothic",monospace;word-break:break-all}
.disc{background:#f8fafc;border:1px solid #e5e7eb;border-radius:6px;
  padding:12px 16px;font-size:13.5px;color:#475569;margin:8px 0}
.foot{text-align:center;color:#9ca3af;font-size:12px;margin-top:28px}
.buildnote{background:#f1f5f9;border:1px dashed #cbd5e1;border-radius:6px;
  padding:8px 13px;font-size:12.5px;color:#64748b;margin:8px 0}
.actionbox{border:2px solid #2563eb;border-radius:10px;padding:14px 18px;
  margin:12px 0 16px;background:#eff6ff}
.actionbox .ah{font-weight:800;font-size:15px;color:#1e3a8a;margin-bottom:8px}
.actionbox .lead{font-size:14px;color:#1e293b;margin-bottom:10px;font-weight:600}
.actionbox ol{margin:0;padding-left:0;list-style:none;counter-reset:step}
.actionbox li{position:relative;padding:6px 0 6px 34px;font-size:14px;
  border-top:1px solid #dbeafe}
.actionbox li:first-child{border-top:none}
.actionbox li::before{counter-increment:step;content:counter(step);
  position:absolute;left:0;top:6px;width:23px;height:23px;border-radius:50%;
  background:#2563eb;color:#fff;font-weight:800;font-size:12.5px;
  text-align:center;line-height:23px}
.actionbox .say{display:inline-block;background:#1e293b;color:#e2e8f0;
  border-radius:5px;padding:2px 9px;font-size:13px;margin:3px 0;
  font-family:"D2Coding","Consolas",Pretendard,"Malgun Gothic",monospace}
.actionbox .caveat{margin-top:10px;background:#fff7ed;border:1px solid #fed7aa;
  border-radius:6px;padding:9px 12px;font-size:12.8px;color:#9a3412}
.stats{display:flex;flex-wrap:wrap;gap:10px;margin:6px 0 4px}
.stat{flex:1 1 120px;border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px;
  background:#fafafa;min-width:120px}
.stat .num{font-size:24px;font-weight:800;line-height:1.1}
.stat .lab{font-size:12.5px;color:#6b7280;margin-top:3px}
.typetbl td.sev,.typetbl td.cnt{text-align:center;white-space:nowrap}
.sevdot{display:inline-block;color:#fff;font-weight:700;font-size:11.5px;
  padding:1px 8px;border-radius:5px}
a.jump{color:#1d4ed8;text-decoration:none;font-weight:600}
a.jump:hover{text-decoration:underline}
ul.todo{list-style:none;margin:6px 0;padding:0}
ul.todo li{border:1px solid #e5e7eb;border-radius:7px;padding:9px 12px;margin:7px 0;
  background:#fff;font-size:14px}
ul.todo .box{font-weight:800;color:#9ca3af;margin-right:8px}
ul.todo .meta2{color:#6b7280;font-size:12.5px;margin-left:6px}
.fixprompt{background:#0f172a;color:#e2e8f0;border-radius:8px;padding:13px 15px;user-select:all;
  margin:10px 0;font-size:12.5px;font-family:"D2Coding","Consolas","Courier New",Pretendard,"Malgun Gothic",monospace;
  white-space:pre-wrap;word-break:break-all}
/* 접기형 일반 섹션(분야별 상세·수정 프롬프트·외부 연결·부록 등) */
details.sec{border:1px solid #e5e7eb;border-radius:8px;margin:14px 0;background:#fff;overflow:hidden}
details.sec>summary{cursor:pointer;list-style:none;padding:13px 16px;font-weight:800;font-size:16px;background:#f3f4f6}
details.sec>summary::-webkit-details-marker{display:none}
details.sec>summary::before{content:"▶  ";color:#9ca3af;font-size:12px}
details.sec[open]>summary::before{content:"▼  "}
details.sec>summary:hover{background:#eceef1}
details.sec .secbody{padding:4px 16px 14px}
/* 외부 연결 인벤토리 */
.invnote{background:#eff6ff;border:1px solid #93c5fd;border-radius:8px;padding:11px 15px;
  font-size:13px;color:#1e3a8a;margin:8px 0}
.invnote .hl{color:#9a3412;font-weight:700}
.subh{font-weight:800;font-size:14px;margin:14px 0 6px;color:#111827}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;color:#fff}
.pill.ai{background:#7c3aed}.pill.analytics{background:#0891b2}.pill.error{background:#475569}
.pill.payment{background:#b45309}.pill.messaging{background:#0d9488}
.pill.library{background:#9ca3af}.pill.other{background:#6b7280}
.pill.infra{background:#64748b}.pill.gov-api{background:#1d4ed8}.pill.platform{background:#0369a1}
.pill.api{background:#78716c}.pill.unclassified{background:#6b7280}
tr.w td{background:#fff7ed}
.go{display:inline-block;padding:1px 7px;border-radius:5px;font-size:11px;font-weight:700}
.go.out{background:#fee2e2;color:#b91c1c}.go.in{background:#dcfce7;color:#166534}.go.q{background:#eef2f7;color:#64748b}
.rev{display:inline-block;padding:1px 8px;border-radius:5px;font-size:11px;font-weight:700}
.rev.warn{background:#fde2c8;color:#9a3412}.rev.info{background:#eef2f7;color:#64748b}
.invcheck{background:#f8fafc;border-left:4px solid #2563eb;padding:9px 13px;font-size:12.5px;color:#334155;margin:12px 0 4px}
.oper{font-size:11px;color:#6b7280;white-space:nowrap}
/* 배포 판정·실행 모드·검토 범위·개인정보 요약 (보안팀 제출용) */
.deploy{border:2px solid #9ca3af;border-radius:8px;padding:12px 16px;font-weight:700;
  font-size:14.5px;margin:0 0 12px;background:#fff;page-break-inside:avoid}
.scanmode{background:#f0f9ff;border:1px solid #7dd3fc;border-radius:6px;
  padding:9px 13px;font-size:13px;color:#075985;margin:8px 0}
.scopebox{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;
  padding:12px 16px;font-size:13.5px;color:#78350f;margin:8px 0;page-break-inside:avoid}
.piibox{border:2px solid #be185d;background:#fdf2f8;border-radius:10px;
  padding:12px 16px;margin:14px 0;page-break-inside:avoid}
.piibox .ph{font-weight:800;color:#9d174d;font-size:15px;margin-bottom:6px}
.dupnote{background:#f8fafc;border:1px dashed #94a3b8;border-radius:6px;
  padding:9px 13px;font-size:12.8px;color:#475569;margin:8px 0}
/* 문서 헤더 표(대상·검사일시·프로파일) */
.metatbl{border-collapse:collapse;margin:6px 0 14px;font-size:13px;width:100%}
.metatbl th{text-align:center;background:#f3f4f6;color:#374151;padding:6px 10px;
  white-space:nowrap;width:96px;border:1px solid #e5e7eb;font-weight:700}
.metatbl td{padding:6px 10px;color:#111827;border:1px solid #e5e7eb;word-break:break-all}
/* 결론 = 승인(초록)/미승인(빨강) 박스 — 두괄식 결과. 인쇄에서도 색 유지 */
.verdict{border:3px solid;border-radius:12px;padding:16px 20px;margin:6px 0 16px;
  page-break-inside:avoid;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.verdict .vkicker{font-size:12px;font-weight:700;letter-spacing:.04em;opacity:.8;margin-bottom:2px}
.verdict .vstatus{font-size:22px;font-weight:800;margin-bottom:6px}
.verdict .vdetail{font-size:14px;line-height:1.55}
.vnote{font-size:.86em;opacity:.85;margin:.35em 0 .2em}
/* 해소 방안 · 판정 기준 — 결론 박스 안에 함께 둔다. 판정만 주고 방법을 안 주면
   담당자는 무엇을 해야 할지 모르고, 기준을 안 주면 왜 이렇게 됐는지 모른다. */
.verdict .vhead{font-size:12px;font-weight:700;letter-spacing:.02em;
  margin:12px 0 4px;opacity:.85}
.verdict .vlist{margin:0;padding-left:20px;font-size:13px;line-height:1.6}
.verdict .vlist li{margin:2px 0}
.verdict .vcriteria{width:100%;border-collapse:collapse;font-size:12px;
  line-height:1.5;background:rgba(255,255,255,.55)}
.verdict .vcriteria th,.verdict .vcriteria td{border:1px solid rgba(0,0,0,.12);
  padding:5px 8px;text-align:left;vertical-align:top}
.verdict .vcriteria th{text-align:center;vertical-align:middle}
.verdict .vcriteria th{white-space:nowrap;width:1%;font-weight:600}
.verdict .vcriteria tr.vhit{font-weight:700;background:rgba(255,255,255,.9)}
.v-ok{background:#ecfdf5;border-color:#16a34a;color:#065f46}
.v-block{background:#fef2f2;border-color:#dc2626;color:#991b1b}
.v-warn{background:#fffbeb;border-color:#d97706;color:#92400e}
.v-none{background:#f3f4f6;border-color:#6b7280;color:#374151}
/* 검토 범위 표 */
.scopetbl{border-collapse:collapse;margin:6px 0 10px;font-size:13px;width:100%}
.scopetbl th{text-align:center;background:#f3f4f6;color:#374151;padding:6px 10px;
  white-space:nowrap;width:96px;border:1px solid #e5e7eb;font-weight:700}
.scopetbl td{padding:6px 10px;color:#111827;border:1px solid #e5e7eb}
.depthtbl th{width:auto}
.depthtbl td.num{text-align:right;white-space:nowrap}
.notcovered{font-size:12.5px;color:#374151;margin:4px 0 10px}
.notcovered ul{margin:4px 0 0 18px;padding:0}
.notcovered li{margin:2px 0}
/* 면책 — 박스 없이 참고 텍스트 */
.discnote{font-size:12px;color:#6b7280;margin:8px 0 4px;line-height:1.5}
/* Top 3 아래 강조 안내(상세 검토로 유도) */
.jumpnote{background:#eff6ff;border-left:4px solid #2563eb;border-radius:0 6px 6px 0;
  padding:9px 13px;font-size:13.5px;color:#1e3a8a;margin:10px 0}
/* 면책 박스(요약부로 이동) — 이미지의 어두운 테두리 박스 */
.discbox{border:2px solid #111827;border-radius:8px;background:#fff;
  padding:12px 16px;font-size:12.8px;color:#374151;margin:10px 0 14px;page-break-inside:avoid}
/* 수정 프롬프트 — '가장 쉬운 방법' 강조 + 복사 버튼 */
.easyfix{border:2px solid #2563eb;background:#eff6ff;border-radius:10px;
  padding:12px 16px;margin:4px 0 12px;page-break-inside:avoid}
.easyfix .eh{font-weight:800;color:#1e3a8a;font-size:15px;margin-bottom:4px}
.easyfix .ed{font-size:12.8px;color:#334155;margin-bottom:8px}
.easyrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.saycode{flex:1;min-width:200px;background:#fff;border:1px solid #bfdbfe;border-radius:6px;
  padding:8px 10px;font-size:13px;color:#111827}
.fixwrap{position:relative;margin:8px 0}
.copybtn{cursor:pointer;border:1px solid #2563eb;background:#2563eb;color:#fff;
  border-radius:6px;padding:5px 12px;font-size:12.5px;font-weight:700;white-space:nowrap}
.copybtn:hover{background:#1d4ed8}
.copybtn.ok{background:#16a34a;border-color:#16a34a}
.fixwrap .copybtn{position:absolute;top:8px;right:8px}
.fixwrap .fixprompt{padding-right:70px}
/* 상태색 — 빨강 부적합·차단 · 주황 취약 · 노랑 확인 필요 · 보라 판정 불가 · 파랑 사람 점검 · 초록 적합.
   색만으로 뜻을 전하지 않는다(글자를 늘 함께 쓴다). '발견 없음'은 초록을 쓰지 않는다. */
.t-ng{--tc:#c0392b;--tb:#fdecea}.t-hi{--tc:#d35400;--tb:#fef0e4}
.t-rv{--tc:#946200;--tb:#fff6d6}.t-un{--tc:#6d28d9;--tb:#f3eefe}
.t-hm{--tc:#1d4ed8;--tb:#eaf1ff}.t-ok{--tc:#1b7a3d;--tb:#eaf7ee}.t-no{--tc:#64748b;--tb:#fff}
table.rtbl tr[class^="t-"]>td{background:var(--tb)}
table.rtbl tr[class^="t-"]>td:first-child{border-left:5px solid var(--tc);font-weight:700}
table.rtbl.form td:first-child{min-width:150px}
table.chk td:nth-child(-n+2){white-space:nowrap;text-align:center}
details.sec>:not(summary):not(.secbody){margin-left:16px;margin-right:16px}
details.sec>table{width:calc(100% - 32px)}
table.rtbl.form tr>td:nth-child(2) b,table.rtbl td.res b,.st{display:inline-block;background:var(--tc);color:#fff;font-weight:700;
  font-size:12px;padding:1px 9px;border-radius:999px;white-space:nowrap}
table.rtbl.form tr>td:nth-child(2),table.rtbl td.res{text-align:center}
details.sec[class*=" t-"]{border-left:6px solid var(--tc)}
details.sec[class*=" t-"]>summary{background:var(--tb)}
summary .st{margin-left:6px;vertical-align:middle}
h3{border-left:4px solid #2563eb;padding-left:8px}
.badge,.chip,.sevdot,.st,.pill,.go,.rev,tr,th,td,summary,details.sec{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@media print{
  body{background:#fff}
  .page{box-shadow:none;margin:0;max-width:none;border-radius:0;padding:0 6mm}
  .card{break-inside:avoid}
  details.sec{break-inside:auto}
  details.sec>summary::before{content:""}
  details.sec>.secbody{display:block !important}
  /* 최신 Chromium/Edge는 닫힌 <details> 내용을 ::details-content 로 클리핑해
     인쇄에서 상세가 통째로 빠진다 — 인쇄 시 강제로 펼친다(위 display 규칙 유지). */
  details::details-content{content-visibility:visible !important;display:block !important;height:auto !important}
  pre,.fixprompt{white-space:pre-wrap}
}
""".strip()


# 복사 버튼용 인라인 스크립트 — 외부 리소스를 전혀 로딩하지 않는다(자체완결 유지).
# navigator.clipboard 우선, 미지원(file:// 등)이면 execCommand 폴백, 둘 다 안 되면
# 프롬프트 텍스트가 그대로 보이므로 사용자가 직접 선택·복사할 수 있다(우아한 저하).
_COPY_SCRIPT = """
<script>
(function () {
  function fallback(t) {
    try {
      var ta = document.createElement('textarea');
      ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.focus(); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
      return Promise.resolve();
    } catch (e) { return Promise.reject(e); }
  }
  function copyText(t) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(t).catch(function () { return fallback(t); });
    }
    return fallback(t);
  }
  document.addEventListener('click', function (e) {
    var b = e.target && e.target.closest ? e.target.closest('.copybtn') : null;
    if (!b) return;
    var t = b.getAttribute('data-copy') || '';
    copyText(t).then(function () {
      var o = b.textContent; b.textContent = '✓ 복사됨'; b.classList.add('ok');
      setTimeout(function () { b.textContent = o; b.classList.remove('ok'); }, 1500);
    }).catch(function () { b.textContent = '직접 선택해 복사하세요'; });
  });
})();
</script>
""".strip()


def render_result_html(
    report: ScanReport,
    *,
    generated_at: datetime | None = None,
    reproduce_command: str | None = None,
    saved_path: str | None = None,
) -> str:
    """Render a ScanReport as a self-contained Korean HTML document (card style).

    Same content as :func:`render_markdown` — both render from the one
    ``ScanReport`` so the two outputs never diverge. The HTML embeds all CSS
    inline (no external CDN/font/script — loads nothing), so it opens in air-gapped environments,
    attaches to email, and prints to PDF as a 붙임 document. 결재(서명)는
    상위 공문이 담당하므로 리포트 자체에는 결재 요소를 넣지 않는다.
    """
    ts = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M")
    # 승인된 예외(suppressed)는 본문 통계·상세에서 분리해 전용 섹션에만 표시.
    suppressed = [f for f in report.findings if f.suppressed]
    if suppressed:
        report = report.model_copy(
            update={"findings": [f for f in report.findings if not f.suppressed]}
        )
    summary = report.summary
    p: list[str] = []
    p.append("<!DOCTYPE html>")
    p.append('<html lang="ko"><head><meta charset="utf-8">')
    p.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    p.append("<title>코드 보안 검사 결과 — 붙임 2</title>")
    p.append(f"<style>{TOKENS_CSS}{_HTML_CSS}{GYEOL_CSS}{TABLE_ALIGN_CSS}</style></head><body>")
    p.append('<div class="page">')

    p.append(f'<div class="attach">{_esc(ATTACHMENT_LABEL)}</div>')
    p.append("<h1>코드 보안 검사 결과</h1>")
    p.append('<div class="sub">vibecode-checker · 공공 바이브 코딩 보안 가드레일</div>')

    # === Layer 1 — 공무원용: 문서 헤더 표 → 결론(승인/미승인 박스) ==========
    #   순서: 헤더표 → 결론 박스 → 한눈에 보기 → 조치 가이드 → Top 3 →
    #   정직성 배너 → 검토 범위·한계+면책. 상세는 Layer 2로. ================
    p.append(_meta_table_html(report, ts, saved_path))
    p.append(_verdict_box_html(report))
    from .project_policy import policy_html
    p.append(policy_html(report))
    if report.inspection_id:
        p.append(f'<details class="sec"><summary>점검 의견 남기기 · {_esc(report.inspection_id)}</summary>'
                 '<p>이 점검의 원본 JSON이 있으면 <code>gvskb feedback report.json --sheet review.html</code>로 의견표를 만드세요. '
                 '의견을 선택하고 내려받은 JSON은 같은 원본과 함께 저장하세요. 의견은 점검 판정을 바꾸지 않습니다.</p></details>')

    build_skips = _build_artifact_skips(report)

    # --- 한눈에 보기 (핵심 숫자) ---
    p.append("<h2>한눈에 보기</h2>")
    top_sev = summary.highest_severity
    block_n = summary.by_decision.get(Decision.block.value, 0)
    sev_label = (
        f"{_SEVERITY_LABEL_KO[top_sev]}" if top_sev else "—"
    )
    sev_col = _SEVERITY_COLOR[top_sev] if top_sev else "#9ca3af"
    p.append('<div class="stats">')
    p.append(
        f'<div class="stat"><div class="num">{len(report.scanned_files)}</div>'
        '<div class="lab">검사한 파일</div></div>'
    )
    uniq_locs = _unique_location_count(report.findings)
    find_lab = "발견된 위험" + (f" · 고유 위치 {uniq_locs}곳" if report.findings else "")
    p.append(
        f'<div class="stat"><div class="num">{summary.finding_count}</div>'
        f'<div class="lab">{find_lab}</div></div>'
    )
    p.append(
        f'<div class="stat"><div class="num" style="color:'
        f'{"#c0392b" if block_n else "#1f2937"}">{block_n}</div>'
        f'<div class="lab">{_esc(_DECISION_LABEL_KO[Decision.block] + _path_class_suffix(summary))}</div></div>'
    )
    p.append(
        f'<div class="stat"><div class="num" style="color:{sev_col}">{sev_label}</div>'
        '<div class="lab">최고 심각도</div></div>'
    )
    if report.external_surface:  # (A) 외부 연결 현황을 최상단 요약에 노출
        n_api, n_pkg, gukoe, ext_warn = _external_stats(report)
        n_res = sum(1 for c in report.external_surface if c.kind == "resource")
        sub = f"국외 {gukoe}" + (f"·⚠{ext_warn}" if ext_warn else "")
        if n_res:
            sub += f"·폐쇄망영향 {n_res}"
        p.append(
            f'<div class="stat"><div class="num" style="color:'
            f'{"#c0392b" if ext_warn else "#1f2937"}">{n_api + n_pkg + n_res}</div>'
            f'<div class="lab">외부 연결 ({sub})</div></div>'
        )
    # (B) 의존성 취약 패키지·승인 예외 수치 — 별도 배너 대신 요약 카드로 표기.
    _dep_audits_sum = _dep_audits(report)
    if _dep_audits_sum:
        _, _dep_unchecked, _dep_vuln, _, _dep_nf = _dep_stats(_dep_audits_sum)
        sub = f"미존재 {_dep_nf}" if _dep_nf else (f"판정불가 {_dep_unchecked}" if _dep_unchecked else "검사 시점 기준")
        p.append(
            f'<div class="stat"><div class="num" style="color:'
            f'{"#c0392b" if _dep_vuln else "#1f2937"}">{_dep_vuln}</div>'
            f'<div class="lab">취약 패키지 ({sub})</div></div>'
        )
    if suppressed:
        p.append(
            f'<div class="stat"><div class="num">{len(suppressed)}</div>'
            '<div class="lab">승인된 예외 (요약 제외)</div></div>'
        )
    p.append("</div>")

    # 심각도 칩 — 의존성 검사를 했으면 **줄을 나눠** 함께 보여준다. 두 줄을 합치면
    # 서로 다른 기준으로 잰 값이 한 덩어리로 읽힌다(부록 '심각도 판정 기준').
    dep_row = _dep_domain_row(report)
    _chip_lab = (
        'display:inline-block;margin-right:6px;font-size:12px;color:#475569;font-weight:700'
    )

    def _chip_row(label: str, counts: dict) -> str | None:
        chips = [
            f'<span class="chip" style="background:{_SEVERITY_COLOR[sev]}">'
            f"{_SEVERITY_LABEL_KO[sev]} {counts.get(sev.value, 0)}</span>"
            for sev in (Severity.critical, Severity.high, Severity.medium, Severity.low)
            if counts.get(sev.value, 0)
        ]
        if not chips:
            return None
        lab = f'<span style="{_chip_lab}">{_esc(label)}</span>' if label else ""
        return f'<div class="chips">{lab}{"".join(chips)}</div>'

    src_row = _chip_row("소스 코드" if dep_row else "", summary.by_severity)
    if src_row:
        p.append(src_row)
    if dep_row:
        dep_chips = _chip_row("의존성(패키지)", dep_row["by_severity"])
        if dep_chips:
            p.append(dep_chips)
        if dep_row["count"]:
            p.append(
                f'<div class="kv"><b>총 조치 대상: 소스 코드 {summary.finding_count}건 + 패키지 {dep_row["count"]}종</b> '
                "— 단위가 달라 더하지 않으며, 두 심각도는 서로 다른 기준으로 정해집니다(부록 '심각도 판정 기준').</div>"
            )

    if summary.finding_count == 0:
        p.append(
            '<div class="disc">발견된 위험이 없습니다. 다만 본 도구는 보조 가드레일이며 '
            "공식 보안성 검토를 대체하지 않습니다.</div>"
        )

    # --- 조치 가이드 (초보자용 행동 안내) — 발견이 있을 때만 ---------------
    if report.findings:
        p.append('<div class="actionbox">')
        p.append('<div class="ah">조치 가이드 — 3단계만 따라 하세요</div>')
        p.append(f'<div class="lead">{_esc(_action_lead(report))}</div>')
        p.append("<ol>")
        for title, desc, say in _ACTION_STEPS:
            li = f"<b>{_esc(title)}</b> · {_esc(desc)}"
            if say:
                li += f'<br><span class="say">▶ {_esc(say)}</span>'
            if title == "고치기":
                li += '<br><span style="font-size:12.5px;color:#475569">' \
                      "(또는 아래 '수정 프롬프트' 칸의 복사 버튼을 쓰세요)</span>"
            p.append(f"<li>{li}</li>")
        p.append("</ol>")
        p.append(f'<div class="caveat">⚠ <b>{_esc(_ACTION_CAVEAT)}</b></div>')
        p.append("</div>")

    # --- 조치 순서 — 전체를 3단으로. 자르지 않는다 -------------------------
    if report.findings:
        p.append("<h2>조치 순서 — 무엇부터 할지</h2>")
        p.append(f'<div class="kv">{_esc(_action_order_note(report)).replace("**", "")}</div>')
        tiers = _action_order(report.findings)
        for i, tier in enumerate(tiers, 1):
            p.append(
                f'<div class="subh">{i}. {_esc(tier["label"])} '
                f'({_esc(tier["hint"])}) — {tier["count"]}건</div>'
            )
            p.append('<ul class="todo">')
            for g in tier["groups"]:
                dec_ko = _DECISION_LABEL_KO.get(g["decision"], g["decision"].value)
                p.append(
                    f'<li><span class="box">☐</span>'
                    f'<span class="sevdot" style="background:{_SEVERITY_COLOR[g["severity"]]}">'
                    f'{_SEVERITY_LABEL_KO[g["severity"]]}</span> '
                    f"<b>{_esc(g['title'])}</b>"
                    f'<span class="meta2">{dec_ko} · {g["count"]}건 · 파일 {g["files"]}개 · '
                    f'{_esc(g["rule_id"])}'
                    + (f' · 낮춤: {_esc(g["adjusted"])}' if g.get("adjusted") else "")
                    + '</span></li>'
                )
            p.append("</ul>")
        if dep_row_top := _dep_domain_row(report):
            if dep_row_top["count"]:
                p.append(
                    f'<div class="subh">{len(tiers) + 1}. 패키지 업그레이드 — '
                    f'{dep_row_top["count"]}건</div>'
                )
                p.append(
                    f'<div class="depwarn">{_md_inline_to_html(_dep_also_note(report))}'
                    " (아래 '의존성(패키지) 취약점 검사')</div>"
                )
        p.append(
            '<div class="jumpnote">📌 <b>각 항목의 정확한 위치·취약점·대응 방법은 아래 '
            "'상세 검토 결과'의 분야별 카드에서 확인하세요.</b></div>"
        )

    # --- 정직성 배너 — 실행 모드·만료 예외·의존성 미검사 경고 --------------
    # (승인된 예외 '적용'·의존성 '포함' 안내는 요약 수치로 대체 — 배너 최소화)
    mode_note = _scan_mode_note(report)
    if mode_note:
        p.append(f'<div class="scanmode">{_esc(mode_note)}</div>')
    for line in _suppression_banner_md(report, suppressed):
        text = line.lstrip("> ").strip()
        if text:
            p.append(f'<div class="scanmode">{_esc(text).replace("**", "")}</div>')
    if _adj := _adjustment_banner(report):
        p.append(f'<div class="scanmode">{_md_inline_to_html(_adj)}</div>')
    dep_audits = _dep_audits(report)
    _dc_banner = _dependency_check_banner(report)
    if _dc_banner:
        p.append(f'<div class="depwarn">{_md_inline_to_html(_dc_banner)}</div>')
    if dep_audits and (_reg_banner := _registry_banner(dep_audits)):
        p.append(f'<div class="depwarn">{_esc(_reg_banner).replace("**", "")}</div>')
    if dep_audits and not _dc_banner and (_intel_banner := _intel_cache_banner(dep_audits)):
        p.append(f'<div class="depwarn">{_esc(_intel_banner).replace("**", "")}</div>')
    if dep_audits and (_trunc_banner := _dep_truncation_banner(dep_audits)):
        p.append(f'<div class="depwarn">{_esc(_trunc_banner).replace("**", "")}</div>')
    if _src_trunc := _source_truncation_banner(report):
        p.append(f'<div class="depwarn">{_esc(_src_trunc).replace("**", "")}</div>')
    if _big := _oversized_source_banner(report):
        p.append(f'<div class="depwarn">{_esc(_big).replace("**", "")}</div>')
    for _rs in _ruleset_banners(report):
        p.append(f'<div class="depwarn">{_esc(_rs).replace("**", "")}</div>')
    manifest_skips = [s for s in report.skipped_files if "의존성 매니페스트" in (s.reason or "")]
    if not dep_audits and manifest_skips and not getattr(report, "dependency_check", None):
        names = ", ".join(s.path.replace("\\", "/").rsplit("/", 1)[-1] for s in manifest_skips)
        p.append(
            '<div class="depwarn">⚠ <b>의존성 검사 별도 필요</b> — '
            f"{_esc(names)} 은(는) 코드 스캔 대상이 아닙니다. 취약·악성 패키지는 "
            '<code class="ev">gvskb check-package</code> 또는 MCP '
            '<code class="ev">scan_dependencies</code>로 따로 검사하세요.</div>'
        )
    if build_skips:
        p.append(
            f'<div class="buildnote">빌드 산출물 {len(build_skips)}건 제외 — '
            "압축·번들·캐시 파일은 원본 소스가 아니라 검사 대상에서 자동 제외했습니다 "
            "(오탐 방지).</div>"
        )

    # --- 검토 범위 및 한계 + 면책 — 조치 안내 뒤, 상세 검토 앞(신뢰성 고지) --
    p.append("<h2>검토 범위 및 한계</h2>")
    ext_dist = _ext_distribution(report.scanned_files)
    ext_str = " · ".join(f"{_esc(ext)} {n}건" for ext, n in ext_dist.most_common()) or "—"
    p.append('<table class="scopetbl"><tr><th>구분</th><th>내용</th></tr>')
    p.append(
        f"<tr><th>검토 범위</th><td>파일 {len(report.scanned_files)}건 ({ext_str}) · "
        "정적(소스코드) 검사이며 코드를 실행하지 않습니다</td></tr>"
    )
    for k, v in _pii_scope_rows(report):      # 0.7.0 — 데이터 파일(개인정보 룰만)·기관 개인정보 패턴 적용 사실
        p.append(f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>")
    if report.skipped_files:
        reason_counts = Counter(_short_reason(s.reason) for s in report.skipped_files)
        rs = " · ".join(f"{_esc(r)} {n}건" for r, n in reason_counts.most_common())
        note = ""
        if any("확장자 아님" in (s.reason or "") for s in report.skipped_files):
            note = ("<br><b>'검사 대상 확장자 아님'은 검사되지 않았다는 뜻</b>이며 "
                    "위험이 없다는 의미가 아닙니다.")
        p.append(
            f"<tr><th>검사 제외</th><td>{len(report.skipped_files)}건 ({rs}) · "
            f"아래 '생략된 파일' 목록 참조{note}</td></tr>"
        )
    if skips := _analysis_skip_rows(report):
        total = sum(n for _, _, n, _ in skips)
        parts = " · ".join(f"{_esc(e)} {_esc(r)} {n}건" for e, r, n, _ in skips)
        p.append(
            f"<tr><th>흐름 분석 건너뜀</th><td><b>{total}건</b> ({parts}) · 이 파일들은 변수 경유 추적을 "
            "받지 않았습니다 — 아래 '검사 엔진' 참조</td></tr>"
        )
    p.append("</table>")
    # 0.8-6 — 언어·파일 유형 × 엔진 × 깊이. '패턴만'은 변수 경유 흐름을 보지 못했다는 뜻이다.
    if depth_rows := _scope_depth_rows(report):
        p.append('<table class="scopetbl depthtbl"><tr><th>언어·파일 유형</th><th>파일</th><th>수행 엔진</th><th>검사 깊이</th></tr>')
        for label, n, eng, depth in depth_rows:
            depth_html = _esc(depth).replace("**", "")
            p.append(f"<tr><td>{_esc(label)}</td><td class=\"num\">{n}</td><td>{_esc(eng)}</td><td>{depth_html}</td></tr>")
        p.append("</table>")
    p.append('<div class="notcovered"><b>이 도구가 보지 않는 것</b><ul>'
             + "".join(f"<li>{_esc(x).replace('**', '')}</li>" for x in _SCOPE_NOT_COVERED) + "</ul></div>")
    p.append(
        f'<div class="scopebox">⚠ <b>한계 고지</b> — {_esc(_LIMIT_HEAD)} '
        f"<b>{_esc(_LIMIT_ZERO)}</b> {_esc(_LIMIT_BODY)} <b>{_esc(_LIMIT_TAIL)}</b></div>"
    )
    # 면책 — 박스 없이 '※ 참고' 텍스트로만 제공(가벼운 고지).
    p.append(f'<div class="discnote">※ 참고 — {_esc(report.disclaimer.replace(chr(10), " "))}</div>')

    # =====================================================================
    # Layer 2 — 보안담당자용 상세 검토: 분야 개요 → 분야별 상세(기본 닫힘,
    # 비밀값 분야 직후 개인정보 콜아웃) → 외부 연결 → 의존성 → 승인 예외 →
    # 수정 프롬프트 → 부록
    # =====================================================================
    p.append("<h2>상세 검토 결과</h2>")
    p.append(
        '<div class="kv">각 <b>보안 분야</b>를 클릭해 펼치면 위치·취약점 설명·대응방안·근거를 '
        "확인할 수 있습니다. (인쇄 시에는 모두 펼쳐집니다.)</div>"
    )
    if any(_evidence_label(f.evidence) == _EVIDENCE_LABEL_MASKED for f in report.findings):
        p.append(f'<div class="kv">🔒 {_esc(MASKING_NOTE)}</div>')

    domains = _group_by_domain(report.findings)

    # --- 보안 분야 개요 — 어느 분야가 문제인지 한눈에 -----------------------
    p.append('<div class="subh">보안 분야 개요</div>')
    if domains or dep_row:
        p.append(
            "<table><tr><th>분야</th><th>최고 심각도</th><th>건수</th>"
            "<th>심각도별 내역</th><th>파일</th></tr>"
        )
        for d in domains:
            p.append(
                f"<tr><td>{_esc(d['label'])}</td>"
                f'<td class="sev"><span class="sevdot" style="background:'
                f'{_SEVERITY_COLOR[d["max_severity"]]}">{_SEVERITY_LABEL_KO[d["max_severity"]]}</span></td>'
                f'<td class="cnt">{d["count"]}</td>'
                f"<td>{_esc(d['breakdown'])}</td>"
                f'<td class="cnt">{d["files"]}</td></tr>'
            )
        if dep_row:
            dsev = dep_row["max_severity"]
            sev_cell = (
                f'<span class="sevdot" style="background:{_SEVERITY_COLOR[dsev]}">'
                f"{_SEVERITY_LABEL_KO[dsev]}</span>" if dsev else "—"
            )
            p.append(
                f"<tr><td>{_esc(dep_row['label'])}</td>"
                f'<td class="sev">{sev_cell}</td>'
                f'<td class="cnt">{dep_row["count"]}</td>'
                f"<td>{_esc(_dep_breakdown_text(dep_row))}</td>"
                f'<td class="cnt">패키지 {dep_row["packages"]}종</td></tr>'
            )
        p.append("</table>")
        for note in _domain_table_notes(report, domains, dep_row):
            p.append(f'<div class="dupnote">{_esc(note).replace("**", "")}</div>')

        # 같은 (파일, 줄)에 여러 룰이 걸린 위치 — 건수 부풀림 오해 방지.
        multi = _multi_rule_lines(report.findings)
        if multi:
            items = " · ".join(
                f"<b>{_esc(m['file'].replace(chr(92), '/'))}:{m['line']}</b>"
                f" — 관련 룰 {len(m['rules'])}개 ({_esc(', '.join(m['rules']))})"
                for m in multi[:12]
            )
            if len(multi) > 12:
                items += f" · 외 {len(multi) - 12}곳"
            p.append(
                f'<div class="dupnote"><b>같은 줄 다중 지적</b> — 발견 '
                f"{summary.finding_count}건 중 고유 위치는 {uniq_locs}곳입니다. "
                f"한 줄에 여러 기준(룰)이 함께 걸린 위치: {items}. "
                "한 곳을 고치면 관련 룰이 함께 해소됩니다.</div>"
            )
    else:
        p.append('<div class="disc">발견된 위험이 없어 분야별 상세가 없습니다.</div>')

    # --- 분야별 상세 — 분야마다 <details>(치명·차단 분야는 기본 펼침).
    #     개인정보·비밀값 콜아웃은 '비밀값' 분야(없으면 개인정보) 바로 아래. -----
    pii = _privacy_findings(report.findings)
    pii_anchor = max((d["order"] for d in domains if d["order"] <= 2), default=None)
    for d in domains:
        # 기본은 닫힘(사용자 요청) — 클릭해 펼친다. 인쇄 시에는 print CSS 로 모두 펼쳐짐.
        p.append(
            f'<details class="sec" style="border-left:6px solid {_SEVERITY_COLOR[d["max_severity"]]}"><summary>'
            f'<span class="sevdot" style="background:{_SEVERITY_COLOR[d["max_severity"]]}">'
            f'{_SEVERITY_LABEL_KO[d["max_severity"]]}</span> '
            f'{_esc(d["label"])} — {d["count"]}건 ({_esc(d["breakdown"])}) '
            f'· 파일 {d["files"]}개</summary>'
            '<div class="secbody">'
        )
        # 0.7.1 — 예외 처리 룰은 요약 표(Markdown 과 같은 규칙).
        err_rows, card_findings = _error_handling_summary(d["findings"])
        if err_rows:
            cells = "".join(
                f"<tr><td><code>{_esc(r['rule_id'])}</code> {_esc(r['title'])}</td><td class=\"cnt\">{r['count']}</td>"
                f"<td class=\"cnt\">{r['files']}</td><td class=\"cnt\">{r['attenuated']}</td>"
                f"<td>{_esc(', '.join(r['sample_locations']))}{(' 외 ' + str(r['more']) + '곳') if r['more'] else ''}</td></tr>"
                for r in err_rows)
            p.append(f'<div class="kv">ℹ {_esc(_ERROR_HANDLING_NOTE)}</div>'
                     "<table><tr><th>예외 처리 룰</th><th>건수</th><th>파일</th><th>감쇄(화면·테스트 문맥)</th><th>대표 위치</th></tr>"
                     f"{cells}</table>")
        for g in _rule_groups(card_findings):
            p.extend(_render_rule_group_html(g))
        p.append("</div></details>")
        if pii and d["order"] == pii_anchor:
            p.append(_pii_callout_html(pii))
    if pii and pii_anchor is None:
        p.append(_pii_callout_html(pii))

    # === 승인된 예외 내역 — 있을 때만 =====================================
    p.extend(_render_suppressions_html(suppressed))

    # === 의존성(패키지) 취약점 검사 — 병합된 경우에만 표시 ================
    p.extend(_render_dependency_audit_html(report))

    # === 외부 연결 인벤토리 (위험과 분리, 발견 0이어도 표시) ==============
    if report.external_surface:
        p.extend(_render_external_surface_html(report))

    # === 보안 자세 관찰(정보) — 부재형 항목, 판정과 무관 =================
    p.extend(_render_posture_html(report))

    # === 자동 실행 표면 인벤토리(37차) ====================================
    p.extend(_render_autoexec_html(report))

    # === 행정안전부 49개 항목 결과표(43차) ================================
    p.extend(_render_engines_html(report))
    p.extend(_render_form_v12_html(report))
    p.extend(_render_nis_html(report))
    p.extend(_render_mois_html(report))

    # === 수정 프롬프트 (복사용) — 기본 접기. 각 블록에 복사 버튼(인라인 JS) ===
    dep_prompt = _dep_fix_prompt_text(report)
    if report.findings or dep_prompt:
        p.append(
            '<details class="sec"><summary>수정 프롬프트 (복사해서 AI에게 전달)'
            '</summary><div class="secbody">'
        )
        # ① 가장 쉬운 방법 — 강조 박스 + 한 줄 프롬프트 복사 버튼
        p.append(
            '<div class="easyfix"><div class="eh">💬 가장 쉬운 방법</div>'
            '<div class="ed">쓰던 AI 도구(커서·클로드 코드 등)에 아래 문장을 그대로 '
            "붙여넣으면 끝입니다. 아래 유형별 블록은 필요할 때 따로 복사하세요.</div>"
            f'<div class="easyrow"><code class="saycode">{_esc(_SAY_FIX)}</code>'
            f'<button type="button" class="copybtn" data-copy="{_esc(_SAY_FIX)}">📋 복사</button>'
            "</div></div>"
        )
        if dep_prompt:
            p.append(f'<div class="depwarn">{_md_inline_to_html(_dep_prompt_warn(report))}</div>')
        # ② 유형별 수정 프롬프트 — 각 블록마다 복사 버튼
        for g in _rule_groups(report.findings):
            text = _fix_prompt_text(g)
            p.append(
                '<div class="fixwrap">'
                f'<button type="button" class="copybtn" data-copy="{_esc(text)}">📋 복사</button>'
                f'<div class="fixprompt">{_esc(text)}</div></div>'
            )
        if dep_prompt:
            p.append(
                '<div class="fixwrap">'
                f'<button type="button" class="copybtn" data-copy="{_esc(dep_prompt)}">📋 복사</button>'
                f'<div class="fixprompt">{_esc(dep_prompt)}</div></div>'
            )
        p.append("</div></details>")

    # === 부록 (기술 정보) — 기본 접기 ====================================
    non_build_skips = [s for s in report.skipped_files if "빌드 산출물" not in (s.reason or "")]
    repro, repro_note = _repro_command(report, reproduce_command)
    p.append('<details class="sec"><summary>부록 (가이드라인 분포·생략 파일·재현·재검증)'
             '</summary><div class="secbody">')
    if report.findings or dep_row:
        p.extend(_render_severity_criteria_html(report))
    dist = _guideline_distribution(report.findings) if report.findings else None
    if dist:
        p.append('<div class="subh">가이드라인별 분포</div>')
        p.append("<table><tr><th>가이드라인</th><th>인용 건수</th></tr>")
        for label, count in dist.most_common():
            p.append(f"<tr><td>{_esc(label)}</td><td>{count}</td></tr>")
        p.append("</table>")
    if non_build_skips:
        p.append('<div class="subh">생략된 파일</div><table><tr><th>경로</th><th>이유</th></tr>')
        for sf in non_build_skips[:30]:
            # 제외 사유는 스캐너가 만든 문장이라 `gvskb check-package` 처럼
            # 백틱 표기를 담고 있다 — 그대로 이스케이프하면 화면에 백틱이 뜬다.
            p.append(f"<tr><td>{_esc(sf.path)}</td><td>{_md_inline_to_html(sf.reason)}</td></tr>")
        p.append("</table>")
        if len(non_build_skips) > 30:
            p.append(f'<div class="kv">… 외 {len(non_build_skips) - 30}건</div>')
    if build_skips:
        sample = ", ".join(_esc(s.path) for s in build_skips[:6])
        more = f" 외 {len(build_skips) - 6}건" if len(build_skips) > 6 else ""
        p.append(
            f'<div class="buildnote">빌드 산출물 제외 {len(build_skips)}건: {sample}{more} '
            "— 압축/번들·빌드 출력 디렉터리는 원본 소스가 아니므로 검사하지 않습니다.</div>"
        )
    p.append('<div class="subh">재현 절차</div>')
    p.append('<div class="kv">같은 결과를 다시 만들거나 다른 환경에서 검증하려면 다음을 실행합니다.</div>')
    p.append(f"<pre>{_esc(repro)}</pre>")
    if (_env := _env_grade_line(report)) is not None:
        p.append(f'<div class="kv">{_md_inline_to_html(_env)}</div>')
    p.append('<div class="subh">수정 후 다시 검증</div>')
    p.append('<ol class="steps">')
    p.append('<li><b>CLI</b>: 위 재현 명령(<code class="ev">gvskb scan ...</code>)을 다시 실행</li>')
    p.append(
        '<li><b>MCP(IDE)</b>: 수정한 코드를 <code class="ev">scan_code</code>에 다시 넘기거나 '
        '파일은 <code class="ev">scan_path</code> 호출</li>'
    )
    p.append(
        f"<li><b>LLM 안내</b>: 위 권장 처리 순서"
        f"({_esc(_DECISION_LABEL_KO[Decision.block])}→치명·높음→자동수정→나머지)를 "
        "그대로 지시문으로 사용</li>"
    )
    p.append("</ol>")
    p.append("</div></details>")

    # (면책은 상단 '검토 범위 및 한계' 아래로 이동했다 — 여기서는 반복하지 않는다)
    p.append('<div class="foot">생성: vibecode-checker · 공공 바이브 코딩 보안 가드레일</div>')
    p.append("</div>")  # .page
    # 복사 버튼용 인라인 스크립트(외부 리소스 로딩 없음 — 자체완결 유지).
    # 클립보드 미지원 환경에서도 프롬프트 텍스트는 그대로 보인다(우아한 저하).
    p.append(_COPY_SCRIPT)
    p.append("</body></html>")
    return wrap_long_cells("\n".join(p))


def _render_external_surface_html(report: ScanReport) -> list[str]:
    """외부 연결 인벤토리 섹션(HTML) — 접기형, 항상 기본 닫힘.

    예전엔 ⚠(개인정보 인접)가 있으면 기본 펼침이었다(절충). 다른 모든 접기 섹션
    (분야별 상세 등)이 "기본은 닫힘 — 클릭해 펼친다"인 것과 어긋났다 — 저장한
    리포트를 열 때마다 이 섹션만 이미 펼쳐진 채로 보였다. 통일한다.
    """
    api = [c for c in report.external_surface if c.kind == "api"]
    pkg = [c for c in report.external_surface if c.kind == "package"]
    res = [c for c in report.external_surface if c.kind == "resource"]
    n_api, n_pkg, gukoe, warn = _external_stats(report)
    egress = sum(1 for c in report.external_surface if c.airgap_impact == "egress")
    head_extra = ""
    if gukoe or warn:
        bits = []
        if gukoe:
            bits.append(f"국외 {gukoe}")
        if warn:
            bits.append(f"⚠개인정보 {warn}")
        head_extra = f' · <span style="color:#c0392b">{" · ".join(bits)}</span>'
    res_head = f" · 외부 리소스 {len(res)}" if res else ""
    out: list[str] = [
        '<details class="sec inv">'
        f"<summary>외부 연결 인벤토리 — API {n_api} · 플러그인 {n_pkg}{res_head}{head_extra}</summary>"
        '<div class="secbody">',
        '<div class="invnote">⚠ <b>사용 금지가 아닙니다.</b> 외부로 데이터를 보낼 수 있는 지점 '
        '목록입니다. <span class="hl">⚠ 개인정보 인접</span>·<span class="hl">국외 전송</span>을 '
        "먼저 확인하세요.</div>",
    ]
    airgap = _airgap_note(res, egress)
    if airgap:
        airgap_html = _esc(airgap).replace("**", "")
        out.append(
            '<div class="invnote" style="border-left:4px solid #b7791f;background:#fffdf5">'
            f"{airgap_html}</div>"
        )
    circ = iter("①②③④")
    if api:
        out.append(f'<div class="subh">{next(circ)} 외부 API 호출 (검토 필요 먼저)</div>')
        # 컬럼 폭을 명시한다 — 자동 배분은 긴 파일 경로가 공간을 먹고 정작 중요한
        # '이용 정보'가 세로로 찌그러진다(실측 가독성 문제). 모델은 별도 칸 대신
        # 이용 정보에 합쳐 칸 수를 줄였다(대부분 '—'라 빈 칸만 차지했음).
        out.append(
            '<table class="extbl">'
            "<colgroup><col style='width:20%'><col style='width:9%'>"
            "<col style='width:23%'><col style='width:30%'>"
            "<col style='width:11%'><col style='width:7%'></colgroup>"
            "<tr><th>대상(호스트)</th><th>종류</th><th>위치</th>"
            "<th>이용 정보(요약)</th><th>국외이전(운영주체)</th><th>검토</th></tr>"
        )
        for c in api:
            cls = ' class="w"' if c.review_level == "warn" else ""
            region = c.region or "확인"
            rcls = "out" if c.region == "국외" else ("in" if c.region == "국내" else "q")
            rev = (
                '<span class="rev warn">검토 필요</span>'
                if c.review_level == "warn"
                else '<span class="rev info">참고</span>'
            )
            if c.context == "doc-or-installer":
                # 설치 안내·스크립트의 다운로드 주소 — 운영 중 전송이 아니므로
                # 국외이전 검토 칸을 비우고 성격을 그대로 밝힌다.
                rev = '<span class="rev info">문서·설치</span>'
                region, rcls, oper = "—", "q", "운영 중 전송 아님"
            # 호출 지점 수 — 첫 위치 + "외 N곳"으로 검토 규모를 보여준다.
            loc = c.location if c.call_count <= 1 else f"{c.location} 외 {c.call_count - 1}곳"
            # 운영주체·국가 — 국외이전 검토는 "누구에게, 어느 나라로"가 특정돼야 한다.
            oper = c.operator or "미상 — 직접 확인"
            # 모델명은 AI 호출에만 있으므로 이용 정보 뒤에 덧붙인다.
            info = c.data_summary + (f" · 모델 {c.model}" if c.model else "")
            out.append(
                f"<tr{cls}><td class='host'>{_esc(c.target)}</td>"
                f'<td><span class="pill {_esc(c.category)}">{_esc(_cat_ko(c.category))}</span></td>'
                f"<td class='loc'>{_esc(loc)}</td>"
                f"<td>{_esc(info)}</td>"
                f'<td><span class="go {rcls}">{_esc(region)}</span>'
                f'<br><span class="oper">{_esc(oper)}</span></td><td>{rev}</td></tr>'
            )
        out.append("</table>")
    if res:
        out.append(f'<div class="subh">{next(circ)} 외부 리소스 로딩 (CDN 등) — 폐쇄망에서 동작 불가</div>')
        out.append(
            "<table><tr><th>대상(호스트)</th><th>위치</th><th>내용</th>"
            "<th>운영주체</th><th>폐쇄망 영향</th></tr>"
        )
        for c in res:
            loc = c.location if c.call_count <= 1 else f"{c.location} 외 {c.call_count - 1}곳"
            out.append(
                f"<tr><td>{_esc(c.target)}</td><td>{_esc(loc)}</td>"
                f"<td>{_esc(c.data_summary)}</td>"
                f"<td>{_esc(c.operator or '미상 — 직접 확인')}</td>"
                '<td><span class="rev warn">로딩 실패 — 화면·기능 파손</span></td></tr>'
            )
        out.append("</table>")
    if pkg:
        out.append(f'<div class="subh">{next(circ)} 설치된 외부 플러그인 · 라이브러리</div>')
        out.append(
            "<table><tr><th>플러그인/라이브러리</th><th>버전</th><th>종류</th>"
            "<th>전송 대상(운영주체)</th><th>이용 정보(요약)</th></tr>"
        )
        for c in pkg:
            out.append(
                f"<tr><td>{_esc(c.target)}</td><td>{_esc(c.version or '—')}</td>"
                f'<td><span class="pill {_esc(c.category)}">{_esc(_cat_ko(c.category))}</span></td>'
                f"<td>{_esc(c.operator or '—')}</td>"
                f"<td>{_esc(c.data_summary)}</td></tr>"
            )
        out.append("</table>")
    out.append(
        '<div class="invcheck"><b>검토 체크리스트</b> — ⚠ 지점마다: ① 무슨 데이터? '
        "② 개인정보 포함? ③ 국외이전 동의·망분리·기관 AI정책 부합? "
        "④ AI API 입력 데이터의 <b>학습 이용·보존 여부</b>는 서비스 약관과 기관 계약"
        "(옵트아웃 설정)으로 확인</div>"
    )
    out.append(
        '<div class="disc">※ <b>최소 목록</b>입니다 — 변수로 조립된 호스트는 누락될 수 있습니다. '
        "'이용 정보·국외'는 검토를 돕는 신호이며 실제 전송 페이로드를 확정하지 않습니다.</div>"
    )
    out.append("</div></details>")
    return out


def _render_rule_group_html(group: dict) -> list[str]:
    """파일 안에서 같은 룰을 한 카드로 묶어 렌더(설명 1번 + 위치목록 + 외 N건)."""
    f: Finding = group["sample"]
    findings: list[Finding] = group["findings"]
    sev_color = _SEVERITY_COLOR[group["severity"]]
    dec_color = _DECISION_COLOR.get(group["decision"], "#555")
    out: list[str] = [f'<div class="card" style="border-left-color:{sev_color}">']
    out.append(
        f'<div><span class="badge" style="background:{sev_color}">'
        f"{_SEVERITY_LABEL_KO[group['severity']]}</span>"
        f'<span class="badge" style="background:{dec_color}">'
        f"{_DECISION_LABEL_KO.get(group['decision'], group['decision'].value)}</span>"
        f'<span class="ftitle">{_esc(f.plain_title)}</span>'
        f'<span class="loc">{group["count"]}건 · 파일 {group["files"]}개</span></div>'
    )
    # 위치는 **파일 경로부터** 적는다 — 줄 번호만으로는 어느 파일인지 알 수 없다.
    out.append(
        f'<div class="row"><span class="lab">위치</span>'
        f'<span class="val"><code class="ev">'
        f'{_esc(_locations_by_file(findings, limit_files=_LOC_FILE_LIMIT))}</code></span></div>'
    )
    out.append(
        f'<div class="row"><span class="tag">{_esc(_rule_label(f))}</span>'
        f'<span class="tag">{_esc(f.category)}</span>'
        f'<span class="tag">{_esc(_confidence_label(f.confidence, f.engine))}</span></div>'
    )
    if f.severity_adjusted:
        out.append(
            f'<div class="row"><span class="lab">심각도 조정</span>'
            f'<span class="val">{_esc(f.severity_adjusted)}</span></div>'
        )
    if f.evidence:
        out.append(
            f'<div class="row"><span class="lab">{_esc(_evidence_label(f.evidence))}</span>'
            f'<span class="val"><code class="ev">{_esc(_oneline(f.evidence))}</code></span></div>'
        )
    if f.why_it_matters:
        out.append(
            f'<div class="row"><span class="lab">왜 위험한가</span>'
            f'<span class="val">{_md_inline_to_html(f.why_it_matters.strip())}</span></div>'
        )
    if f.public_sector_impact:
        out.append(
            f'<div class="row"><span class="lab">공공 업무 영향</span>'
            f'<span class="val">{_esc(", ".join(f.public_sector_impact))}</span></div>'
        )
    if f.safe_fix:
        out.append('<div class="row"><span class="lab">안전한 수정 방향</span></div>')
        out.append(f"<pre>{_esc(f.safe_fix.strip())}</pre>")
    flags = []
    if f.can_auto_fix:
        flags.append("자동 수정 가능 (diff 미리보기 후 적용)")
    if f.requires_approval_to_bypass:
        flags.append("우회 시 보안담당자 승인 + 감사 로그 필요")
    if flags:
        out.append(
            f'<div class="row"><span class="lab">처리</span>'
            f'<span class="val">{_esc(" · ".join(flags))}</span></div>'
        )
    if f.references:
        out.append(
            f'<div class="row"><span class="lab">출처</span>'
            f'<span class="val">{_esc(", ".join(f.references[:5]))}</span></div>'
        )
    out.append("</div>")
    return out


def _render_suppressions_html(suppressed: list[Finding]) -> list[str]:
    if not suppressed:
        return []
    out: list[str] = [
        '<details class="sec"><summary>승인된 예외 내역 — '
        f"{len(suppressed)}건 (게이트 통과, 기록 유지)</summary>",
        '<div class="secbody">',
        "<table><tr><th>룰</th><th>위치</th><th>심각도</th><th>사유(승인·만료 포함)</th></tr>",
    ]
    for f in suppressed:
        out.append(
            f"<tr><td>{_esc(_rule_label(f))}</td>"
            f"<td>{_esc(f.location.file)}:{f.location.line}</td>"
            f"<td>{_esc(_SEVERITY_LABEL_KO[f.severity])}</td>"
            f"<td>{_esc(f.suppress_reason or '')}</td></tr>"
        )
    out.append("</table>")
    out.append('<div class="disc">예외는 위험이 사라졌다는 뜻이 아닙니다 — '
               "만료일이 지나면 자동으로 다시 차단됩니다.</div>")
    out.append("</div></details>")
    return out


def _render_severity_criteria_html(report: ScanReport) -> list[str]:
    rows = _severity_criteria_rows(report)
    out = ['<div class="subh">심각도 판정 기준</div>']
    out.append("<table><tr><th>구분</th><th>심각도</th><th>기준</th></tr>")
    for kind, sev, desc in rows:
        out.append(
            f"<tr><td>{_esc(kind)}</td><td>{_esc(sev)}</td>"
            f"<td>{_md_inline_to_html(desc)}</td></tr>"
        )
    out.append("</table>")
    return out


def _render_dependency_audit_html(report: ScanReport) -> list[str]:
    audits = _dep_audits(report)
    if not audits:
        return []
    checked, unchecked, vuln, blocked, not_found = _dep_stats(audits)
    nf = f" · 미존재 {not_found}" if not_found else ""
    # 단위 설명이 실제 숫자를 쓰므로 컴포넌트 병합을 머리말보다 먼저 한다.
    components = _dep_merged_components(audits)
    tones = {_dep_tone(comp["check"]) for comp in components}
    worst = next((t for t in ("t-ng", "t-hi", "t-rv", "t-un") if t in tones), "t-ok")
    out: list[str] = [
        f'<details class="sec {worst}"><summary>의존성(패키지) 취약점 검사 — '
        f"검사 {checked} · 판정불가 {unchecked} · 취약·악성 {vuln}{nf}</summary>"
        '<div class="secbody">',
        '<div class="depwarn">'
        f'{_md_inline_to_html(_dep_unit_note(vuln, components).lstrip("> "))}</div>',
    ]
    for a in audits:
        title = a.get("manifest") or a.get("ecosystem", "manifest")
        out.append(f'<div class="subh">{_esc(str(title))} ({_esc(str(a.get("ecosystem", "?")))}) '
                   f"— 판정: {_esc(str(a.get('verdict', '?')))}</div>")
        if a.get("verdict") == "unparsed":
            out.append(f'<div class="depwarn">⚠ {_esc(str(a.get("note", "파싱하지 못했습니다.")))} '
                       "<b>파싱 0건은 '안전'이 아닙니다.</b></div>")

    if components:
        components.sort(
            key=lambda comp: (
                -_dep_check_rank(comp["check"]),
                0 if not comp["check"].get("checked") else 1,
                str(comp["check"].get("name") or "").lower(),
            )
        )
        out.append(f'<div class="subh">컴포넌트 (고유 {len(components)}종)</div>')
        out.append('<div class="depwarn">같은 패키지가 매니페스트·설치본·번들에 함께 있어도 '
                   '<b>한 줄로 셉니다</b>. 조치는 패키지 단위이며 <b>출처의 모든 사본에 함께</b> '
                   "적용하세요.</div>")
        out.append('<table class="rtbl"><tr><th>패키지</th><th>버전</th><th>라이선스</th>'
                   "<th>판정</th><th>출처</th><th>비고</th></tr>")
        for comp in components:
            c = comp["check"]
            cls = f' class="{_dep_tone(c)}"'
            out.append(
                f"<tr{cls}><td>{_esc(str(c.get('name', '?')))}</td>"
                f"<td>{_esc(str(c.get('version') or '—'))}</td>"
                f"<td>{_esc(_pkg_license_label(c))}</td>"
                f'<td class="res"><b>{_esc(_pkg_verdict_label(c))}</b></td>'
                f"<td>{_esc(' · '.join(comp['sources']))}</td>"
                f"<td>{_esc(_pkg_note(c))}</td></tr>"
            )
        out.append("</table>")

        # 취약점 내역 — 패키지마다 접기. 숫자만 있고 내역이 없으면 확인할 방법이 없다.
        for comp in components:
            c = comp["check"]
            lines = _advisory_lines(c)
            if not lines:
                continue
            title = f"{c.get('name', '?')} {c.get('version') or ''}".strip()
            out.append(
                '<details class="sec"><summary>'
                f"{_esc(title)} — 개별 취약점 "
                f"{c.get('vulnerability_count') or len(lines)}건</summary>"
                '<div class="secbody"><ul>'
            )
            for ln, url in lines:
                link = (f' <a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">'
                        "원문 확인 ↗</a>") if url else ""
                out.append(f"<li>{_esc(ln)}{link}</li>")
            out.append("</ul>")
            out.append(
                f'<div class="depwarn">→ {_esc(_pkg_upgrade_hint(c)).replace("**", "")}</div>'
            )
            out.append("</div></details>")
    if unchecked:
        out.append('<div class="depwarn">⚠ <b>판정 불가는 \'안전\'이 아닙니다</b> — 온라인 환경 '
                   '또는 최신 인텔 캐시(<code class="ev">gvskb update-intel</code>)로 다시 검사하세요.</div>')
    out.append("</div></details>")
    return out


def _render_autoexec_html(report: ScanReport) -> list[str]:
    entries = getattr(report, "autoexec_surface", None) or []
    if not entries:
        return []
    with_findings = sum(1 for e in entries if e.get("finding_count"))
    p = ['<details class="sec"><summary>자동 실행·공급망 표면 (IDE·에이전트·CI·npm·런타임 설정) '
         f'<span class="cnt">{len(entries)}</span>'
         + (f' <span class="tag">발견 있는 파일 {with_findings}</span>' if with_findings else "") + "</summary>",
         '<p class="muted">저장소를 열거나 에이전트 세션을 켜거나 파이썬을 기동하면 실행되는 자리입니다. '
         '제외 규칙과 무관하게 이름으로 찾아 파서로만 읽었습니다(실행하지 않음). 해석 못 함은 깨끗함이 아닙니다.</p>',
         "<table><tr><th>파일</th><th>종류</th><th>해석</th><th>발견</th></tr>"]
    for e in entries:
        kind = _AUTOEXEC_KIND_KO.get(e.get("kind", ""), e.get("kind", ""))
        parsed = "✅" if e.get("parsed", True) else f"❌ {_esc(e.get('note', ''))}"
        p.append(f"<tr><td><code>{_esc(e.get('path', ''))}</code></td><td>{_esc(kind)}</td>"
                 f"<td>{parsed}</td><td>{e.get('finding_count', 0)}건</td></tr>")
    p.append("</table></details>")
    return p


def _render_posture_html(report: ScanReport) -> list[str]:
    notes = getattr(report, "posture_notes", None) or []
    if not notes:
        return []
    p = ['<details class="sec"><summary>보안 자세 관찰 (정보 · 판정과 무관) '
         f'<span class="cnt">{len(notes)}</span></summary>',
         '<p class="muted">룰은 코드에 있는 모양을 잡습니다. 아래는 없어서 생기는 항목으로 차단·경고 수에 '
         '들어가지 않습니다. 프록시·플랫폼에서 처리한다면 그 근거를 남기면 됩니다.</p>']
    for n in notes:
        p.append(f'<div class="card"><h4>{_esc(n.get("title", ""))} <span class="tag">{_esc(n.get("id", ""))}</span></h4>')
        p.append(f'<p>{_esc(n.get("detail", ""))}</p>')
        if n.get("files"):
            p.append('<p>진입점: ' + " · ".join(f"<code>{_esc(f)}</code>" for f in n["files"]) + "</p>")
        if n.get("safe_fix"):
            p.append(f'<p><b>조치</b> {_esc(n["safe_fix"])}</p>')
        p.append("</div>")
    p.append("</details>")
    return p


def _render_mois_html(report: ScanReport) -> list[str]:
    from .mois_table import mois_result_table

    table = mois_result_table(report)
    s = table["summary"]
    tone = "t-ng" if any(r["block"] for r in table["items"]) else ("t-rv" if s["with_findings"] else "t-no")
    p = [f'<details class="sec {tone}"><summary>행정안전부 SW 개발보안 49개 항목 결과표 '
         f'<span class="st {tone}">발견 {s["with_findings"]}/{s["items"]}</span></summary>',
         f'<p class="muted">{_esc(_MOIS_INTRO.replace("**", ""))}</p>',
         '<table class="rtbl"><tr><th>항목</th><th>절</th><th>명칭</th><th>결과</th><th>자동 탐지 룰</th></tr>']
    for r in table["items"]:
        rules = ", ".join(f"<code>{_esc(x)}</code>" for x in r["rules"][:4]) + (f" 외 {len(r['rules']) - 4}" if len(r["rules"]) > 4 else "")
        result = (f"<b>발견</b> {r['findings']}건(차단 {r['block']} · 경고 {r['warn']})" if r["findings"] else _esc(r["status"]))
        tone = ("t-ng" if r["block"] else "t-rv") if r["findings"] else ("t-hm" if "사람 점검" in r["status"] else "t-no")
        p.append(f"<tr class=\"{tone}\"><td>{_esc(r['id'][len('MOIS-49-'):])}</td><td>{_esc(r['section'])}</td><td>{_esc(r['title'])}</td>"
                 f"<td class=\"res\">{result}</td><td>{rules or '—'}</td></tr>")
    p.append("</table>")
    if table["outside"]:
        p.append("<h4>49개 항목 밖 (공급망·개발환경·AI·플랫폼)</h4><table><tr><th>분류</th><th>발견(차단)</th><th>룰</th></tr>")
        for o in table["outside"]:
            p.append(f"<tr><td>{_esc(o['label'])}</td><td>{o['findings']}({o['block']})</td>"
                     f"<td>{', '.join(f'<code>{_esc(x)}</code>' for x in o['rules'][:5])}</td></tr>")
        p.append("</table>")
    p.append("</details>")
    return p


def _render_engines_html(report: ScanReport) -> list[str]:
    eng = getattr(report, "engines", None)
    if eng is None:
        return []
    p = ['<details class="sec"><summary>검사 엔진 '
         f'<span class="cnt">{len(eng.used)}</span>' + (f' <span class="tag">미가동 {len(eng.unavailable) + len(eng.failed)}</span>'
                                                       if (eng.unavailable or eng.failed) else "") + "</summary>",
         f"<p>가동: {_esc(' · '.join(eng.used) or '—')}</p>"]
    for e in list(eng.unavailable) + list(eng.failed):
        tag = "필수 미가동" if e.name in (eng.required or []) else "미가동(선택)"
        p.append(f"<p><b>{_esc(tag)}</b> <code>{_esc(e.name)}</code> — {_esc(e.reason.replace('`', ''))}</p>")
    if skips := _analysis_skip_rows(report):
        p.append('<div class="subh">흐름 분석이 건너뛴 파일</div>')
        p.append('<p class="muted">python-flow·js-flow 는 일의 양 한도를 넘거나 구문 오류가 있는 파일을 통째로 건너뜁니다'
                 "(일부만 본 결과는 내지 않습니다). 아래 파일은 다른 엔진의 검사는 받았지만 <b>변수·함수 경유 추적은 받지 "
                 "않았습니다</b>. 깨끗하다는 뜻이 아닙니다.</p>")
        p.append("<table><tr><th>엔진</th><th>사유</th><th>파일 수</th><th>경로</th></tr>")
        for e, r, n, files in skips:
            sample = ", ".join(f"<code>{_esc(f)}</code>" for f in files[:5])
            more = f" 외 {n - len(files[:5])}건" if n > len(files[:5]) else ""
            p.append(f"<tr><td><code>{_esc(e)}</code></td><td>{_esc(r)}</td><td>{n}</td><td>{sample}{more}</td></tr>")
        p.append("</table>")
    p.append("</details>")
    return p


def _render_nis_html(report: ScanReport) -> list[str]:
    t = getattr(report, "nis_items", None)
    if not t or not t.get("items"):
        return []
    p = [f'<details class="sec {_RESULT_TONE.get(t["overall"], "t-no")}"><summary>보안성검토 결과 대응 — AI활용 프로그램 필수 준수사항 '
         f'{_result_chips(t["items"])}</summary><div class="secbody">',
         f'<p class="muted">{_esc(_NIS_INTRO)} 종합: <b>{_esc(t["overall"])}</b> ({_esc(t["summary"])})</p>']
    p.extend(_result_table_html(t["items"], "준수사항"))
    dests = t.get("destinations") or []
    if dests or t.get("approvals_invalid"):
        p.append('<h3>외부 통신 목적지 — 승인 목록 대조</h3><p class="muted">승인 목록은 스캔 루트의 .gvskb-network.yaml'
                 '(승인자·목적·만료일 필수)입니다. 이 표는 기록일 뿐 차단을 풀지 않습니다.</p>')
        if dests:
            p.append('<table class="rtbl"><tr><th>목적지</th><th>종류</th><th>국외/국내</th><th>승인</th><th>목적 · 승인자 · 만료</th><th>위치</th></tr>')
            for d in dests:
                appr = f"{d['purpose']} · {d['approver']} · {d['expires']}" if d["approved"] else "—"
                p.append(f"<tr class=\"{'t-ok' if d['approved'] else 't-rv'}\"><td><code>{_esc(d['target'])}</code></td><td>{_esc(d['category'])}</td><td>{_esc(d['region'] or '미상')}</td>"
                         f"<td>{'☑ 승인' if d['approved'] else '☐ 미승인'}</td><td>{_esc(appr)}</td><td>{_esc(d['where'] or '—')}</td></tr>")
            p.append("</table>")
        for bad in t.get("approvals_invalid") or []:
            p.append(f'<p class="muted">⚠ 승인 목록 무효 항목 <code>{_esc(bad["host"])}</code> — {_esc(bad["reason"])}</p>')
    if t.get("admin_routes"):
        p.append("<h3>관리자·민감 경로 인벤토리</h3><table><tr><th>파일</th><th>종류</th><th>보호 근거 미확인 발견</th><th>비고</th></tr>")
        p.extend(f"<tr><td><code>{_esc(a['path'])}</code></td><td>{_esc(a['kind'])}</td><td>{a['findings']}</td><td>{_esc(a['note'] or '—')}</td></tr>"
                 for a in t["admin_routes"][:40])
        p.append("</table>")
    if t.get("ai_dev_tools"):
        p.append("<h3>AI 개발도구 설정(파일 접근·명령 실행 권한 최소화)</h3><table><tr><th>파일</th><th>종류</th><th>관련 발견</th></tr>")
        p.extend(f"<tr><td><code>{_esc(a['path'])}</code></td><td>{_esc(a['kind'])}</td><td>{a['findings']}</td></tr>" for a in t["ai_dev_tools"][:40])
        p.append("</table>")
    if t.get("crypto_libraries"):
        p.append('<h3>암호 라이브러리 — 검증필 암호모듈(KCMVP) 여부는 사람 확인</h3><p class="muted">검증필 암호모듈은 제품 단위로 인증됩니다. '
                 "고유식별정보를 암호화한다면 쓰는 모듈이 검증필인지 확인하세요.</p><table><tr><th>라이브러리</th><th>용도</th></tr>")
        p.extend(f"<tr><td><code>{_esc(c['name'])}</code></td><td>{_esc(c['kind'])}</td></tr>" for c in t["crypto_libraries"])
        p.append("</table>")
    p.append(f'<h3>사람 점검 체크리스트(자동 점검 밖)</h3><p class="muted">{_md_inline_to_html(_NIS_CHECKLIST_INTRO)}</p>')
    p.append('<table class="chk"><tr><th>확인</th><th>분야</th><th>항목</th><th>이 보고서에서 참고</th></tr>')
    for c in t.get("checklist") or []:
        p.append(f"<tr><td>☐</td><td>{_esc(c['area'])}</td><td>{_esc(c['item'])}</td><td>{_esc(c.get('hint') or '—')}</td></tr>")
    p.append("</table></div></details>")
    return p


def _render_form_v12_html(report: ScanReport) -> list[str]:
    t = report.form_v12 if report.form_v12 and report.form_v12.get("items") else None
    if not t:
        return []
    p = [f'<details class="sec {_RESULT_TONE.get(t["overall"], "t-no")}"><summary>보안성검토 서식 대응 — AI체커 점검 항목 '
         f'{_result_chips(t["items"])}</summary><div class="secbody">',
         f'<p class="muted">{_esc(_FORM_V12_INTRO)} 종합: <b>{_esc(t["overall"])}</b> ({_esc(t["summary"])})</p>']
    p.extend(_result_table_html(t["items"], "점검 항목"))
    p.append("</div></details>")
    return p

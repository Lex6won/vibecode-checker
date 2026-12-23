"""리포트 두 종의 계약 — 붙임 2 점검 결과(0.6.8 카드형 모양으로 되돌림 · 정본 글자 · 사용자가 준 값만) · 붙임 3 SBOM(결 디자인 표준, 스크립트 없음, 근거 없는 칸은 「확인불가」).

포털은 리포트를 `sandbox` CSP(`default-src 'none'; style-src 'unsafe-inline'; img-src data:`)로 보여 준다. 그래서
스크립트·외부 주소·웹 글꼴이 없어야 하고, 접기는 `<details>` 뿐이며, 인쇄 규칙이 있어야 한다.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from gvskb import cli
from gvskb.form_v12 import ITEMS, form_v12_table
from gvskb.report import render_html
from gvskb import report_style
from gvskb.report_style import BASE_CSS, FONT_DIR, GYEOL_CSS, embed_fonts
from gvskb.sbom import _audit_area, _identification, _safe_manifest, to_cyclonedx
from gvskb.sbom_html import UNKNOWN, UNKNOWN_FORMAT, render_sbom_html, sbom_view, verification
from gvskb.schema import CodeLocation, Decision, Finding, ScanReport, ScanSummary, Severity

#: 보안성검토 서식 정본 3쪽 「AI체커 점검 항목」 — 글자 그대로(붙임표 '-' 와 줄표 '–' 를 구분한다).
CANON_8 = (
    "민감정보",
    "인증정보",
    "악성코드·의심코드",
    "공개 취약요소(CVE 등)",
    "출처불명 패키지(라이브러리) - 사용불가처리",
    "지원 종료 구성 요소(EOL) - 지원가능버전으로 변경",
    "악성·위장 패키지",
    "패키지 라이선스 확인 \u2013 무단 라이선스 활용 불가",
)


def _finding(rule: str, decision: Decision, severity: Severity, line: int = 1) -> Finding:
    return Finding(
        id=f"{rule}:app.py:{line}", rule_id=rule, title=rule, plain_title=f"{rule} 위험", severity=severity,
        decision=decision, category="injection", location=CodeLocation(file="app.py", line=line),
        evidence="cursor.execute(q)", why_it_matters="입력이 쿼리에 들어갑니다.", safe_fix="바인딩 변수를 쓰세요.",
    )


def _report(*findings: Finding, deps: dict | None = None, **extra) -> ScanReport:
    by_dec: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for f in findings:
        by_dec[f.decision.value] = by_dec.get(f.decision.value, 0) + 1
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
    top = max((f.severity for f in findings), key=lambda s: list(Severity).index(s), default=None)
    rep = ScanReport(target="C:/work/민원앱", findings=list(findings), scanned_files=["app.py"],
                     summary=ScanSummary(finding_count=len(findings), by_severity=by_sev, by_decision=by_dec, highest_severity=top),
                     dependency_audit=deps, **extra)
    rep.form_v12 = form_v12_table(rep)
    return rep


def _dep(max_cve: str = "CRITICAL") -> dict:
    return {"audits": [{
        "ecosystem": "pypi", "manifest": "requirements.txt", "source_kind": "manifest", "truncated_count": 0,
        "verdict": "blocked", "dependency_graph": [{"from": None, "to": "pkg"}],
        "checks": [{"name": "pkg", "version": "1.0", "ecosystem": "pypi", "checked": True, "is_malicious_package": False,
                    "vulnerability_count": 1, "verdict": "vulnerable", "max_cve": max_cve, "in_kev": False}],
    }]}


def _blocked_report() -> ScanReport:
    return _report(_finding("R-BLOCK", Decision.block, Severity.critical),
                   _finding("R-HIGH", Decision.warn, Severity.high, 2),
                   _finding("R-LOW", Decision.warn, Severity.low, 3), deps=_dep())


# --------------------------------------------------------------------------- 점검 결과 리포트(붙임 2)
def test_result_report_loads_nothing_external() -> None:
    """자립 한 파일 — 외부 CSS·글꼴·그림·스크립트 **파일**을 부르지 않는다(복사 단추용 인라인 스크립트만 있다)."""
    html = render_html(_blocked_report())
    low = html.lower()
    for loader in ("<link", "<img", "<iframe", "@import", "@font-face", "url(", 'src="http', "src='http", "<script src"):
        assert loader not in low, loader
    # 권고 원문 링크(<a href>)는 불러오는 주소가 아니라 허용한다 — 그 밖의 http 는 글자로만 있다.
    for m in re.finditer(r"https?://", html):
        before = html[max(0, m.start() - 6): m.start()]
        assert 'href="' in before or "src" not in before


def test_result_report_wears_gyeol_but_keeps_risk_colours() -> None:
    """결 디자인을 입혀도 위험 표시는 카드형 그대로 — 빨간 판정 상자 · 심각도 색 칩. 0.6.9 의 결 전환은 위험이 묻혀
    되돌렸다(2026-12-04). 이번에는 바탕·선·모서리·글꼴만 결을 따른다(2026-12-23 사용자 결정)."""
    html = render_html(_blocked_report())
    assert 'class="verdict v-block"' in html and "border-color:#dc2626" in html
    assert 'class="actionbox"' in html and 'class="chip" style="background:#c0392b"' in html
    assert "--accent: #0084bb" in html and GYEOL_CSS in html
    for risk in (".verdict{", ".chip{", ".sevdot{", ".st{", ".badge{", ".overall{"):
        assert risk not in GYEOL_CSS, risk
    assert "@media print" in html and "details::details-content" in html


def test_fonts_are_embedded_only_when_saved() -> None:
    """글꼴은 저장 파일에만 들어간다 — 렌더러 반환값은 MCP 응답으로 AI 대화에 실린다."""
    page = render_html(_blocked_report())
    assert "@font-face" not in page
    saved = embed_fonts(page)
    assert re.findall(r"@font-face\{font-family:Pretendard;font-weight:(\d+)", saved) == ["400", "700"]
    assert saved.count("url(") == saved.count('url("data:font/woff2;base64,d09GMg') == 2
    assert re.sub(r"<style>@font-face.*?</style>", "", saved) == page
    assert "SIL OPEN FONT LICENSE" in (FONT_DIR / "OFL-Pretendard.txt").read_text(encoding="utf-8")


def test_missing_font_files_fall_back_to_system_fonts(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(report_style, "FONT_DIR", tmp_path)
    report_style._font_style.cache_clear()
    try:
        saved = embed_fonts(render_html(_blocked_report()))
    finally:
        report_style._font_style.cache_clear()
    assert "@font-face" not in saved and "</head>" in saved


def test_attachment_number_is_printed() -> None:
    html = render_html(_blocked_report())
    assert "붙임 2 · AI 기반 보안 취약점 점검 결과(AI체커)" in html
    assert "<title>코드 보안 검사 결과 — 붙임 2</title>" in html


def test_form_labels_are_canon_text_and_keys_are_unchanged() -> None:
    assert tuple(label for _key, label in ITEMS) == CANON_8
    assert tuple(key for key, _label in ITEMS) == (
        "pii", "secret", "malicious_code", "public_vuln", "unknown_origin", "eol", "malicious_package", "license")
    html = render_html(_blocked_report())
    start = html.index("보안성검토 서식 대응 — AI체커 점검 항목")
    form = html[start:html.index("</details>", start)]
    for label in CANON_8:
        assert f"<td>{label}</td>" in form, label
    # 정본 3쪽 순서 그대로 · 결과 열은 글자(부적합·확인 필요·적합)
    assert [form.index(label) for label in CANON_8] == sorted(form.index(label) for label in CANON_8)
    assert re.search(r"<td><b>(부적합|확인 필요|적합)</b></td>", form)


def test_head_shows_user_given_version_and_scope_or_blank() -> None:
    html = render_html(_report(_finding("R-BLOCK", Decision.block, Severity.critical),
                               project_version="v1.0.2", declared_scope="Python 서버 · 웹 프런트엔드"))
    assert "<tr><th>대상 버전</th><td>v1.0.2</td></tr>" in html
    assert '<tr><th>선언한 검사 범위</th><td><span class="ds-static-lines">Python 서버 · 웹 프런트엔드</span></td></tr>' in html
    blank = render_html(_report(_finding("R-BLOCK", Decision.block, Severity.critical)))
    assert '<tr><th>대상 버전</th><td><span class="missing">입력하지 않음</span></td></tr>' in blank
    # 머리 표에서 대상 바로 다음 두 줄
    assert blank.index("<th>대상</th>") < blank.index("<th>대상 버전</th>") < blank.index("<th>선언한 검사 범위</th>") < blank.index("<th>검사일시</th>")


def test_analysis_skips_are_shown_in_scope_table_and_engines_section() -> None:
    from gvskb.schema import AnalysisSkip

    rep = _blocked_report()
    rep.engines.analysis_skips = [AnalysisSkip(engine="js-flow", reason="budget", file_count=7, files=[f"src/f{i}.js" for i in range(7)])]
    html = render_html(rep)
    assert '<th>흐름 분석 건너뜀</th><td><span class="ds-static-lines"><b>7건</b> (js-flow 일의 양 한도 7건)' in html
    assert "흐름 분석이 건너뛴 파일" in html and "외 2건" in html          # 경로 표본 5개 + 나머지 수
    assert "흐름 분석 건너뜀" not in render_html(_blocked_report())


def _hex(c: str) -> tuple[float, float, float]:
    c = c.strip()
    if c.startswith("rgba"):
        r, g, b, a = (float(x) for x in re.findall(r"[\d.]+", c))
        return tuple(x * a + 255 * (1 - a) for x in (r, g, b))  # 흰 바탕 위에 섞는다
    c = c.lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def _lum(rgb: tuple[float, float, float]) -> float:
    def ch(v: float) -> float:
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (ch(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _ratio(fg: str, bg: str) -> float:
    a, b = sorted((_lum(_hex(fg)), _lum(_hex(bg))), reverse=True)
    return (a + 0.05) / (b + 0.05)


@pytest.mark.parametrize("fg,bg", [
    ("--text-2", "--surface-muted"), ("--success", "--success-soft"), ("--warning", "--warning-soft"),
    ("--danger-fg", "--danger-soft"), ("#ffffff", "--danger"), ("--accent-soft-fg", "--accent-soft"), ("--text-3", "--bg"),
])
def test_badge_contrast_is_at_least_4_5(fg: str, bg: str) -> None:
    tokens = dict(re.findall(r"(--[a-z0-9-]+):\s*([^;]+);", BASE_CSS))
    assert _ratio(tokens.get(fg, fg), tokens.get(bg, bg)) >= 4.5, (fg, bg)


# --------------------------------------------------------------------------- SBOM 원본(K1~K3)
def _audits() -> dict:
    return {"audits": [
        {"ecosystem": "npm", "manifest": "frontend/package-lock.json", "source_kind": "lockfile", "truncated_count": 0,
         "dependency_graph": [{"from": None, "to": "react"}, {"from": "react", "to": "loose-envify"}],
         "checks": [{"name": "react", "version": "18.3.1", "ecosystem": "npm", "verdict": "checked_clean", "checked": True, "exists": True},
                    {"name": "loose-envify", "version": "1.4.0", "ecosystem": "npm", "verdict": "checked_clean", "checked": True}]},
        {"ecosystem": "pypi", "manifest": "requirements.txt", "source_kind": "manifest", "truncated_count": 0,
         "dependency_graph": [{"from": None, "to": "flask"}, {"from": None, "to": "nopkg"}],
         "checks": [{"name": "flask", "version": "3.1.3", "ecosystem": "pypi", "verdict": "checked_clean", "checked": True},
                    {"name": "nopkg", "version": "1.0", "ecosystem": "pypi", "verdict": "not_found", "checked": True}]},
    ]}


def _props(comp: dict) -> dict:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def test_sbom_carries_user_version_and_scope_only_when_given() -> None:
    doc = to_cyclonedx(_audits(), target="C:/x/app", project_version="v1.0.2", declared_scope="Python 서버 · 웹 프런트엔드")
    assert doc["metadata"]["component"]["version"] == "v1.0.2"
    assert _props(doc["metadata"])["gvskb:declared_scope"] == "Python 서버 · 웹 프런트엔드"
    bare = to_cyclonedx(_audits(), target="C:/x/app")
    assert "version" not in bare["metadata"]["component"]                    # 매니페스트에서 추정하지 않는다
    assert "gvskb:declared_scope" not in _props(bare["metadata"])


def test_sbom_component_properties_follow_evidence() -> None:
    doc = to_cyclonedx(_audits(), target="app")
    by = {c["name"]: _props(c) for c in doc["components"]}
    assert by["react"]["gvskb:area"] == "frontend" and by["flask"]["gvskb:area"] == "backend"
    assert by["react"]["gvskb:dependency_kind"] == "direct"
    assert by["loose-envify"]["gvskb:dependency_kind"] == "transitive"
    assert "gvskb:dependency_kind" not in by["flask"]                       # 락파일에서만 정한다
    assert by["react"]["gvskb:source_registry"] == "npm" and by["flask"]["gvskb:source_registry"] == "pypi"
    assert by["react"]["gvskb:identified"] == "true"                        # 레지스트리 실재 확인 + 버전 정확
    assert "gvskb:identified" not in by["flask"]                            # 실재를 조회하지 않았다 → 쓰지 않는다
    assert by["nopkg"]["gvskb:identified"] == "false" and by["nopkg"]["gvskb:unidentified_reason"] == "레지스트리에 없는 이름"
    sources = [json.loads(p["value"]) for p in doc["metadata"]["properties"] if p["name"] == "gvskb:dependency_source"]
    assert {(s["manifest"], s["source_kind"], s["truncated_count"]) for s in sources} == {
        ("frontend/package-lock.json", "lockfile", 0), ("requirements.txt", "manifest", 0)}


def test_area_is_written_only_when_the_manifest_tells() -> None:
    assert _audit_area({"ecosystem": "npm", "manifest": "package.json"}) is None       # 루트 package.json — 서버인지 화면인지 모른다
    assert _audit_area({"ecosystem": "npm", "manifest": "server/package.json"}) == "backend"
    assert _audit_area({"ecosystem": "npm", "manifest": "client/package.json"}) == "frontend"
    assert _audit_area({"ecosystem": "npm", "source": "vendor-bundle"}) == "frontend"
    assert _audit_area({"ecosystem": "npm", "manifest": "<설치된 패키지: npm>", "source": "installed-inventory"}) is None


def test_unidentified_rules_and_reasons() -> None:
    assert _identification({"name": "(unknown)", "ecosystem": "pypi"}) == ("false", "이름을 확인하지 못함")
    assert _identification({"name": "x", "ecosystem": "generic"}) == ("false", "생태계를 확인하지 못함")
    assert _identification({"name": "x", "ecosystem": "npm", "verdict": "error"}) == ("false", "조회 오류로 확인하지 못함")
    assert _identification({"name": "x", "ecosystem": "npm", "version": "1", "exists": True, "version_exact": False}) == (None, None)
    assert _identification({"name": "x", "ecosystem": "npm", "version": "1", "verdict": "checked_clean"}) == (None, None)


def test_manifest_paths_in_sbom_never_leak_absolute_paths() -> None:
    assert _safe_manifest(r"C:\Users\someone\proj\requirements.txt") == "requirements.txt"
    assert _safe_manifest("/home/someone/proj/package.json") == "package.json"
    assert _safe_manifest("web/package.json") == "web/package.json"


# --------------------------------------------------------------------------- SBOM 리포트(붙임 3) — 근거 없는 칸은 「확인불가」
def _sbom(components: list[dict], sources: list[dict] | None, truncated: int = 0) -> dict:
    props = [{"name": "gvskb:dependency_source", "value": json.dumps(s)} for s in sources or []]
    if truncated:
        props.append({"name": "gvskb:truncated_count", "value": str(truncated)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "app", "bom-ref": "root"},
            "properties": props}, "components": components,
            "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components]}]}


def _comp(name: str, **props) -> dict:
    return {"type": "library", "name": name, "version": "1.0", "bom-ref": f"pkg:pypi/{name}@1.0", "purl": f"pkg:pypi/{name}@1.0",
            "properties": [{"name": f"gvskb:{k}", "value": v} for k, v in props.items()]}


LOCK = {"manifest": "poetry.lock", "ecosystem": "pypi", "source_kind": "lockfile", "truncated_count": 0}
MANI = {"manifest": "requirements.txt", "ecosystem": "pypi", "source_kind": "manifest", "truncated_count": 0}


def test_purl_alone_is_not_identification_and_unknown_cells_say_so() -> None:
    doc = _sbom([_comp("a", verdict="checked_clean"), _comp("b", verdict="checked_clean")], [LOCK])
    ver = verification(sbom_view(doc))
    assert ver["ident_pick"] is None and ver["src_pick"] is None and ver["scope_pick"] is None
    page = render_sbom_html(doc, source_name="s.json", source_sha256="0" * 64)
    assert "□ 완료 □ 일부 미식별 □ 실패" in page and UNKNOWN in page
    assert UNKNOWN_FORMAT in page and "☑ 정상" not in page
    assert "☑ 누락 없음" not in page and "☑ 확인불가" in page             # 범위 누락은 정본의 「확인불가」 칸에 체크
    assert "badge--success\">식별됨" not in page


def test_identified_and_unidentified_are_counted_from_evidence() -> None:
    doc = _sbom([_comp("a", identified="true"), _comp("b", verdict="not_found")], [LOCK])
    ver = verification(sbom_view(doc))
    assert ver["ident_pick"] == "일부 미식별" and [r["name"] for r in ver["unidentified"]] == ["b"]
    page = render_sbom_html(doc, source_name="s.json", source_sha256="0" * 64)
    assert "☑ 일부 미식별" in page and "레지스트리에 없는 이름" in page
    all_ok = verification(sbom_view(_sbom([_comp("a", identified="true")], [LOCK])))
    assert all_ok["ident_pick"] == "완료" and all_ok["src_pick"] == "완료"


@pytest.mark.parametrize("sources,truncated,pick", [
    ([LOCK], 0, "완료"),
    ([LOCK, MANI], 0, "일부 누락"),
    ([{**LOCK, "truncated_count": 3}], 3, "일부 누락"),
    (None, 0, None),                       # 출처 기록이 없는 원본(구판) — 확인불가
])
def test_dependency_completion_rule(sources, truncated, pick) -> None:
    ver = verification(sbom_view(_sbom([_comp("a")], sources, truncated)))
    assert ver["dep_pick"] == pick


def test_zero_components_is_not_applicable_and_truncated_total_is_a_lower_bound() -> None:
    assert verification(sbom_view(_sbom([], [LOCK])))["dep_pick"] == "해당 없음"
    ver = verification(sbom_view(_sbom([_comp("a")], [{**LOCK, "truncated_count": 5}], truncated=5)))
    assert ver["total_text"] == "1개 이상(상한에 잘림)" and ver["scope_pick"] == "누락"


def test_sbom_report_has_canon_sections_and_attachment_number() -> None:
    page = render_sbom_html(_sbom([_comp("a")], [LOCK]), source_name="s.json", source_sha256="0" * 64)
    assert "붙임 3 · SBOM 보고서" in page
    assert "이 보고서는 명세 검증의 종합 판정을 내리지 않습니다" in page
    for item in ("SBOM 생성도구 / 생성일 / 대상 버전", "명세 형식 / 유효성", "구성요소 총수", "구성요소 식별 결과",
                 "구성요소 출처·버전 확인", "직접·간접 의존관계 식별", "검사 대상 범위·누락 여부", "주요 패키지·버전"):
        assert f'<th scope="row">{item}</th>' in page, item
    for item in ("프로그램명 / 버전", "검사 대상", "생성도구 / 일시", "SBOM 형식 / 원본", "전체 구성요소 수", "구성요소 이름·버전 식별",
                 "출처정보 기록", "직접·간접 의존관계", "검사 범위 누락", "명세 형식 검증", "종합 판정", "제출자료"):
        assert f'<th scope="row">{item}</th>' in page, item
    for col in ("No.", "패키지명", "버전", "구성 영역", "출처(생태계)", "PURL", "의존성 분류", "상위 패키지", "식별 상태"):
        assert f"<th>{col}</th>" in page, col
    assert "<script" not in page.lower()


# --------------------------------------------------------------------------- CLI(K1 옵션)
def test_scan_options_reach_json_report_and_sbom(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (src / "requirements.txt").write_text("flask==3.1.3\n", encoding="utf-8")
    out, sbom = tmp_path / "r.json", tmp_path / "r.sbom.cdx.json"
    cli.main(["scan", str(src), "--format", "json", "-o", str(out), "--sbom", str(sbom),
              "--project-version", " v2.0 ", "--declared-scope", "Python 서버\u200b"])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["project_version"] == "v2.0" and data["declared_scope"] == "Python 서버"
    if sbom.exists():   # 패키지 검사 결과가 있을 때만 SBOM 을 쓴다(위협정보 없음 등)
        doc = json.loads(sbom.read_text(encoding="utf-8"))
        assert doc["metadata"]["component"]["version"] == "v2.0"
        assert _props(doc["metadata"])["gvskb:declared_scope"] == "Python 서버"
    html = render_html(ScanReport.model_validate(data))
    assert "<td>v2.0</td>" in html and "<td>Python 서버</td>" in html


def test_form_result_badges_keep_their_style_rule() -> None:
    """결과 배지 규칙의 선택자가 다른 규칙에 끼여 깨지면 색 배지가 조용히 사라진다."""
    page = render_html(_report())
    assert "table.rtbl.form tr>td:nth-child(2) b,table.rtbl td.res b,.st{display:inline-block" in page

"""0.8-6 — 「검토 범위 및 한계」에 언어·파일 유형 × 엔진 × 깊이 표와 '보지 않는 것'.

왜. 보고서는 "파일 N건(.py 3건 · .js 2건)"까지만 말했다. 받는 사람은 **그 파일을 어느 깊이로 봤는지**(변수 흐름까지 추적했는지,
패턴만 맞췄는지, 엔진이 안 돌았는지)를 알 수 없었고, 발견 0건을 '안전'으로 읽었다. 이 시험은 표가 실제 돈 엔진으로 깊이를 적고,
엔진이 안 돌았으면 '패턴만'으로 낮춰 적으며, 데이터 파일은 개인정보 룰만임을 밝히고, '보지 않는 것'이 MD·HTML 모두에 있음을 고정한다.
"""
from __future__ import annotations

from pathlib import Path

from gvskb import report as report_mod
from gvskb.report import render_html
from gvskb.scanner import scan_path
from gvskb.schema import ScanReport


def _project(tmp_path: Path) -> Path:
    d = tmp_path / "proj"
    d.mkdir()
    (d / "app.py").write_text('import os\nos.system("ls " + input())\n', encoding="utf-8")
    (d / "web.js").write_text('const q = req.query.x;\nres.send("<b>" + q + "</b>");\n', encoding="utf-8")
    (d / "conf.yaml").write_text("key: value\n", encoding="utf-8")
    (d / "README.md").write_text("# hi\n", encoding="utf-8")
    (d / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    return d


def test_depth_rows_reflect_used_engines(tmp_path: Path) -> None:
    rep = scan_path(_project(tmp_path))
    rows = report_mod._scope_depth_rows(rep)
    by_label = {r[0]: r for r in rows}
    assert by_label["Python"][1] == 1 and "python-ast" in by_label["Python"][2]
    assert "AST 데이터 흐름" in by_label["Python"][3]
    js = by_label["JavaScript·TypeScript"]
    assert js[1] == 1 and "js-taint" in js[2] and "변수 추적" in js[3]
    assert by_label["설정·데이터(yaml·json·toml)"][3].startswith("패턴만")
    assert by_label["문서(markdown)"][3].startswith("패턴만")
    assert "데이터 파일(csv·tsv·txt·log·xlsx)" in by_label and "개인정보 룰만" in by_label["데이터 파일(csv·tsv·txt·log·xlsx)"][3]
    assert sum(r[1] for r in rows) == len(rep.scanned_files), "모든 검사 파일이 어느 행엔가 세어진다"


def test_depth_degrades_when_required_engine_missing(tmp_path: Path) -> None:
    rep = scan_path(_project(tmp_path))
    data = rep.model_dump(mode="json")
    data["engines"]["used"] = ["regex"]
    data["engines"]["failed"] = [{"name": "python-ast", "reason": "x"}, {"name": "js-taint", "reason": "y"}]
    degraded = ScanReport.model_validate(data)
    rows = {r[0]: r for r in report_mod._scope_depth_rows(degraded)}
    assert rows["Python"][2] == "regex" and "python-ast 미가동" in rows["Python"][3]
    assert rows["JavaScript·TypeScript"][2] == "regex" and "js-taint 미가동" in rows["JavaScript·TypeScript"][3]


def test_depth_rows_tolerate_report_without_engines() -> None:
    rep = ScanReport.model_validate({
        "target": ".", "scanned_files": ["a.py", "b.go", "c.unknownext"], "skipped_files": [], "findings": [],
        "summary": {"finding_count": 0, "blocked": False, "by_severity": {}, "by_decision": {}},
    })
    rows = report_mod._scope_depth_rows(rep)
    labels = [r[0] for r in rows]
    assert "Python" in labels and "그 밖의 소스(Java·Go·C# 등)" in labels
    assert sum(r[1] for r in rows) == 3


def test_markdown_and_html_carry_table_and_not_covered(tmp_path: Path) -> None:
    rep = scan_path(_project(tmp_path))
    md = report_mod.render_markdown(rep)
    assert "| 언어·파일 유형 | 파일 | 수행 엔진 | 검사 깊이 |" in md
    assert "| Python | 1 |" in md and "**이 도구가 보지 않는 것**" in md
    assert "코드를 실행하지 않습니다" in md and "키 관리·강도" in md
    idx_table = md.index("| 언어·파일 유형 |")
    assert md.index("## 검토 범위 및 한계") < idx_table < md.index("## 상세 검토 결과"), "표는 검토 범위 절 안에 있다"

    html = render_html(rep)
    assert 'class="scopetbl depthtbl"' in html and "<th>검사 깊이</th>" in html
    assert 'class="notcovered"' in html and "코드를 실행하지 않습니다" in html
    assert "**" not in html.split('class="notcovered"')[1].split("</div>")[0], "HTML 에 마크다운 강조 기호가 남지 않는다"
    assert "<td>Python</td>" in html and "python-ast" in html


def test_not_covered_list_is_fixed_and_honest() -> None:
    joined = " ".join(report_mod._SCOPE_NOT_COVERED)
    for must in ("실행하지 않습니다", "인프라", "바이너리", "암호", "권한 설계", "의존성"):
        assert must in joined, must
    assert len(report_mod._SCOPE_NOT_COVERED) >= 5

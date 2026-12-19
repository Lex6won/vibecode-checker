"""9회차 P5 — 개인정보 데이터 파일(csv·tsv·txt·log·xlsx)과 기관 개인정보 패턴(--pii-patterns).

전까지 데이터 파일은 "검사 대상 확장자 아님"으로 빠졌다 — 명단 CSV 한 장이 소스보다 위험한데 발견 0 이었다.
- 데이터 파일은 **개인정보 룰만** 돌린다(주입·비밀값 룰은 데이터에 뜻이 없다).
- 주민번호·휴대전화·카드번호 형식이 한 파일에 5건 이상이면 줄마다가 아니라 GOV-PII-DATAFILE-001 한 건(high·차단).
  5건 미만이면 줄 단위 개인정보 룰 그대로. 마스킹 값은 세지 않는다. 테스트 픽스처 경로는 낮춘다.
- xlsx 는 표준 zipfile 로 공유 문자열·셀 값만 읽는다.
- 기관 패턴 YAML 은 소스·데이터 모두에 대조, GOV-PII-ORGPATTERN-001, 보고서에 '기관 패턴 N건 적용'.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

from gvskb.gate import gate_status
from gvskb.report import render_markdown
from gvskb.scanner import load_pii_patterns, scan_path

RRNS = ["900101-1234567", "850315-2345678", "781122-1456789", "920505-2567891", "700707-1678912", "880808-2789123"]
# 안내문 대표 예시 번호(010-1234-5678 류)는 PHONE 룰의 exclude_patterns 가 뺀다 — 실제 번호 모양으로.
PHONES = ["010-7391-2846", "010-8402-1957", "010-9513-6028", "010-6204-7139", "010-5315-8240", "010-4426-9351"]


def _csv(rows: int) -> str:
    lines = ["이름,주민등록번호,휴대전화"]
    for i in range(rows):
        lines.append(f"사람{i},{RRNS[i]},{PHONES[i]}")
    return "\n".join(lines) + "\n"


def _xlsx_bytes(values: list[str]) -> bytes:
    """최소 xlsx — 공유 문자열 표 + 시트 하나(의존성 없이 zipfile 로)."""
    sst = "".join(f"<si><t>{v}</t></si>" for v in values)
    shared = f'<?xml version="1.0" encoding="UTF-8"?><sst xmlns="x" count="{len(values)}" uniqueCount="{len(values)}">{sst}</sst>'
    cells = "".join(f'<c r="A{i + 1}" t="s"><v>{i}</v></c>' for i in range(len(values)))
    sheet = f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="x"><sheetData><row r="1">{cells}</row></sheetData></worksheet>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", "<workbook/>")
        zf.writestr("xl/sharedStrings.xml", shared)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def _findings(report, rule_prefix: str = "GOV-PII-"):
    return [f for f in report.findings if f.rule_id.startswith(rule_prefix)]


def test_csv_with_many_records_is_one_datafile_finding(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.py").write_text("total = 1\n", encoding="utf-8")
    (src / "citizens.csv").write_text(_csv(6), encoding="utf-8")
    report = scan_path(src)
    pii = _findings(report)
    assert [f.rule_id for f in pii] == ["GOV-PII-DATAFILE-001"], [(f.rule_id, f.location.line) for f in pii]
    f = pii[0]
    assert f.location.file.endswith("citizens.csv") and f.decision.value == "block" and f.severity.value == "high"
    assert "주민등록번호 6건" in f.evidence and "휴대전화 6건" in f.evidence
    assert "900101" not in f.evidence and "1234-5678" not in f.evidence          # 값은 싣지 않는다
    assert any(s.endswith("citizens.csv") for s in report.scanned_files)
    assert report.pii_data_files == {"scanned": 1, "aggregated": 1, "threshold": 5, "extensions": [".csv", ".log", ".tsv", ".txt", ".xlsx"]}
    md = render_markdown(report)
    assert "데이터 파일" in md and "개인정보 집적 파일 1개" in md
    assert gate_status(report)["exposure"]["pii"] >= 1


def test_csv_below_threshold_keeps_line_level_findings(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "sample.csv").write_text(_csv(2), encoding="utf-8")
    report = scan_path(src)
    pii = _findings(report)
    assert sorted({f.rule_id for f in pii}) == ["GOV-PII-PHONE-001", "GOV-PII-RRN-001"]
    assert report.pii_data_files["aggregated"] == 0


def test_masked_values_and_injection_rules_do_not_fire_on_data_files(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    masked = "이름,주민등록번호,휴대전화\n" + "\n".join(f"사람{i},900101-1******,010-****-{5000 + i}" for i in range(8)) + "\n"
    (src / "masked.csv").write_text(masked, encoding="utf-8")
    # 데이터 파일 안의 SQL·셸 모양 — 코드가 아니라 값이다. 개인정보 룰만 돈다.
    (src / "notes.txt").write_text("SELECT * FROM users WHERE id = ' + userId; eval(input); rm -rf /\n", encoding="utf-8")
    report = scan_path(src)
    assert report.findings == [], [(f.rule_id, f.location.file) for f in report.findings]
    assert report.pii_data_files["scanned"] == 2


def test_xlsx_shared_strings_are_read_with_zipfile(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "members.xlsx").write_bytes(_xlsx_bytes(["이름", "주민등록번호", *RRNS, *PHONES]))
    report = scan_path(src)
    pii = _findings(report)
    assert [f.rule_id for f in pii] == ["GOV-PII-DATAFILE-001"] and pii[0].location.file.endswith("members.xlsx")
    assert "주민등록번호 6건" in pii[0].evidence


def test_broken_xlsx_is_skipped_with_reason(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "bad.xlsx").write_bytes(b"not a zip at all")
    report = scan_path(src)
    assert any(s.path.endswith("bad.xlsx") and "xlsx" in s.reason for s in report.skipped_files)
    assert report.pii_data_files is None


def test_log_file_with_pii_is_reported_and_fixture_paths_are_lowered(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "debug.log").write_text("\n".join(f"2026-12-05 INFO login rrn={r} phone={p}" for r, p in zip(RRNS, PHONES)) + "\n", encoding="utf-8")
    (src / "tests").mkdir()
    (src / "tests" / "fixture.csv").write_text(_csv(6), encoding="utf-8")
    report = scan_path(src)
    by_file = {f.location.file.replace("\\", "/"): f for f in _findings(report)}
    live = by_file["debug.log"]
    assert live.decision.value == "block" and not live.adjustments
    fixture = by_file["tests/fixture.csv"]
    assert fixture.decision.value == "warn" and fixture.adjustments[-1]["step"] == "test_path"


def test_org_patterns_apply_to_source_and_data_and_are_reported(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.py").write_text("owner = 'GG-2026001'\nnote = 'GG-*******'\n", encoding="utf-8")
    (src / "list.csv").write_text("사번,이름\nGG-2026002,홍\nGG-2026003,김\n", encoding="utf-8")
    patterns = tmp_path / "org.yaml"
    patterns.write_text(
        "name: 기관 패턴 시험\n"
        "patterns:\n"
        "  - { name: 사번, regex: '\\bGG-\\d{7}\\b', severity: high }\n"
        "  - { name: 카드형식, regex: '\\b\\d{4}-\\d{4}-\\d{4}-\\d{4}\\b', validator: luhn }\n"
        "  - { name: 깨진패턴, regex: '(' }\n"
        "  - { name: 모르는검증기, regex: 'x', validator: nope }\n",
        encoding="utf-8",
    )
    spec = load_pii_patterns(patterns)
    assert [p["name"] for p in spec["patterns"]] == ["사번", "카드형식"] and len(spec["invalid"]) == 2
    report = scan_path(src, pii_patterns=patterns)
    org = [f for f in report.findings if f.rule_id == "GOV-PII-ORGPATTERN-001"]
    assert sorted((f.location.file.replace("\\", "/"), f.location.line) for f in org) == [("app.py", 1), ("list.csv", 2), ("list.csv", 3)]
    assert all(f.severity.value == "high" and "기관 패턴:** 사번" in f.why_it_matters for f in org)
    assert "GG-2026001" not in report.model_dump_json()
    assert not report.coverage.complete
    assert report.pii_patterns == {"digest": spec["digest"], "truncated_files": 0, "source": "org.yaml", "name": "기관 패턴 시험", "count": 2, "hits": 3, "files": 2,
                                   "invalid": spec["invalid"]}
    md = render_markdown(report)
    assert "기관 개인정보 패턴" in md and "패턴 2건 적용" in md and "3건 발견" in md and "무시된 패턴 2건" in md
    assert "룰셋 지문에 포함되지 않음" in md


def test_without_patterns_nothing_changes(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.py").write_text("owner = 'GG-2026001'\n", encoding="utf-8")
    report = scan_path(src)
    assert report.pii_patterns is None and not [f for f in report.findings if f.rule_id == "GOV-PII-ORGPATTERN-001"]

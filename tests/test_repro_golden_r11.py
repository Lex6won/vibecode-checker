"""0.8-3 — 재현성 골든: 평가 말뭉치의 발견 목록·소스 판정이 커밋된 골든과 같고, 두 번 돌려도 같다.

왜. 탐지율(벤치)·미탐/오탐(홀드아웃)은 집계다. 발견 목록 자체(파일·줄·룰·결정)가 흔들려도 집계가 같으면 몰랐다.
이 시험은 지문(`gvskb.repro.fingerprint`)을 골든과 비교한다. 다르면 (1) 의도한 변경인지 확인하고 (2) `gvskb repro update`
로 골든을 갱신하고 (3) CHANGELOG 에 적는다. 필수 엔진이 없는 PC 는 그 프로젝트를 건너뛴다(통과가 아니다 — 결과에 남긴다).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb import repro
from gvskb.schema import ScanReport

GOLDEN = json.loads(repro.GOLDEN_PATH.read_text(encoding="utf-8"))
AVAILABLE = repro.available_engines()
PROJECTS = [p.name for p in repro.corpus_projects()]


def test_golden_lists_every_corpus_project() -> None:
    assert sorted(GOLDEN["projects"]) == PROJECTS, "말뭉치 프로젝트와 골든 목록이 다르다 — `gvskb repro update`"
    assert GOLDEN["golden_version"] == repro.GOLDEN_VERSION


@pytest.mark.parametrize("name", PROJECTS)
def test_project_fingerprint_matches_golden(name: str) -> None:
    golden = GOLDEN["projects"][name]
    lacking = sorted(set(golden.get("required_engines") or []) - AVAILABLE)
    if lacking:
        pytest.skip(f"{name}: 필수 엔진 없음 {lacking} — 대조하지 않음(통과 아님)")
    current = repro.fingerprint(repro.scan_project(repro.CORPUS_DIR / name))
    if current != golden:
        diff = repro._diff(golden, current)
        pytest.fail(f"{name} 지문이 골든과 다르다 — 의도한 변경이면 `gvskb repro update` + CHANGELOG\n"
                    + json.dumps(diff, ensure_ascii=False, indent=1)[:4000])


def test_fingerprint_is_deterministic_across_runs() -> None:
    # 가장 작은 프로젝트 둘을 두 번씩 — 순서·시각·경로에 흔들리지 않는다.
    for name in PROJECTS[:2]:
        a = repro.fingerprint(repro.scan_project(repro.CORPUS_DIR / name))
        b = repro.fingerprint(repro.scan_project(repro.CORPUS_DIR / name))
        assert a == b, name


def test_fingerprint_excludes_environment_noise(tmp_path: Path) -> None:
    # 절대 경로·intel 사유·선택 엔진 발견은 지문 밖. 같은 소스를 다른 폴더에서 돌려도 같다.
    src = 'import os\nos.system("ls " + input())\n'
    for sub in ("one", "two"):
        d = tmp_path / sub / "proj"
        d.mkdir(parents=True)
        (d / "a.py").write_text(src, encoding="utf-8")
    fa = repro.fingerprint(repro.scan_project(tmp_path / "one" / "proj"))
    fb = repro.fingerprint(repro.scan_project(tmp_path / "two" / "proj"))
    assert fa == fb
    assert fa["findings"], "명령 주입 소스에서 발견이 있어야 지문 비교가 뜻이 있다"
    assert all("/" not in row[0] or not row[0].startswith(("C:", "/")) for row in fa["findings"]), "절대 경로가 지문에 들어갔다"
    text = json.dumps(fa, ensure_ascii=False)
    for noise in ("generated_at", "engine_version", "ruleset_digest", "intel_stale", "unchecked"):
        assert noise not in text, noise


def test_fingerprint_drops_intel_criteria_and_optional_engine() -> None:
    rep = ScanReport.model_validate({
        "target": "/x/proj", "scanned_files": ["/x/proj/a.py"], "skipped_files": [],
        "findings": [{
            "id": "f1", "rule_id": "R-1", "title": "t", "plain_title": "t", "severity": "high", "decision": "warn",
            "category": "injection", "engine": "semgrep", "location": {"file": "/x/proj/a.py", "line": 3},
            "evidence": "x", "why_it_matters": "m",
        }],
        "summary": {"finding_count": 1, "blocked": False, "by_severity": {"high": 1}, "by_decision": {"warn": 1}},
    })
    fp = repro.fingerprint(rep)
    assert fp["findings"] == [] and fp["finding_count"] == 0, "선택 엔진(semgrep) 발견은 지문 밖"
    assert fp["scanned_files"] == ["a.py"], "대상 기준 상대 경로"
    for key in fp["gate"]["conditional_criteria"]:
        assert key not in repro._INTEL_DEPENDENT_CRITERIA


def test_compare_skips_when_required_engine_missing() -> None:
    g = {"projects": {"p": {"required_engines": ["js-taint"], "findings": [["a.js", 1, "R", "warn", "high", "js-taint", False]]}}}
    c = {"projects": {"p": {"required_engines": ["js-taint"], "findings": []}}}
    r = repro.compare(g, c, available={"regex"})
    assert r["skipped"] == {"p": "필수 엔진 없음: js-taint"} and not r["changed"] and repro.is_clean(r)
    r2 = repro.compare(g, c, available={"regex", "js-taint"})
    assert "p" in r2["changed"] and not repro.is_clean(r2)
    assert r2["changed"]["p"]["findings_removed"] == [["a.js", 1, "R", "warn", "high", "js-taint", False]]
    txt = repro.format_result(r2)
    assert "DIFF  p" in txt and "- a.js:1 R warn/high [js-taint]" in txt


def test_compare_flags_missing_and_extra_projects() -> None:
    r = repro.compare({"projects": {"a": {}}}, {"projects": {"b": {}}}, available=set())
    assert r["missing"] == ["a"] and r["extra"] == ["b"] and not repro.is_clean(r)


def test_cli_repro_check_and_update(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    corpus = tmp_path / "corpus"
    (corpus / "p1").mkdir(parents=True)
    (corpus / "p1" / "a.py").write_text('import subprocess\nsubprocess.call(input(), shell=True)\n', encoding="utf-8")
    golden = tmp_path / "golden.json"
    assert cli.main(["repro", "check", "--corpus", str(corpus), "--golden", str(golden)]) == 66, "골든 없음 = not found"
    assert cli.main(["repro", "update", "--corpus", str(corpus), "--golden", str(golden)]) == 0
    data = json.loads(golden.read_text(encoding="utf-8"))
    assert set(data["projects"]) == {"p1"} and data["meta"]["contract_version"]
    capsys.readouterr()
    assert cli.main(["repro", "check", "--corpus", str(corpus), "--golden", str(golden), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["clean"] is True and out["same"] == ["p1"]
    # 소스가 바뀌면 다르다고 말한다(종료 1).
    (corpus / "p1" / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert cli.main(["repro", "check", "--corpus", str(corpus), "--golden", str(golden)]) == 1
    assert "DIFF  p1" in capsys.readouterr().out

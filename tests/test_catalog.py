"""설계 21(2026-12-12) 1단계 — 엔진 등록부·룰 머리말 `engines:`/`tests:`·점검 카탈로그.

원칙: 선언(머리말) ↔ 코드(등록부) ↔ 문서(CATALOG.md)가 한 벌. 어긋나면 validate-rules 가 ERROR, 이 시험이 실패.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from gvskb import catalog, engines
from gvskb.loader import load_all_rules
from gvskb.validation import validate_rules_dir

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "rules"


def test_registry_names_are_unique_and_match_finding_engine_strings() -> None:
    names = engines.names()
    assert len(names) == len(set(names))
    # 어댑터의 name / 수집기의 ENGINE 상수와 같은 문자열이어야 보고서의 `engine` 과 카탈로그가 이어진다
    from gvskb.scanners import agent_surface, authz_posture, autoexec_surface, ci_workflow, ecosystem_surface, npm_surface, runtime_version
    for mod in (agent_surface, authz_posture, autoexec_surface, ci_workflow, ecosystem_surface, npm_surface, runtime_version):
        assert mod.ENGINE in names, mod.ENGINE
        spec = engines.by_name(mod.ENGINE)
        assert set(spec.rule_ids) == set(mod.RULE_IDS), mod.ENGINE
    for adapter_name in ("regex", "python-ast", "js-taint", "hidden-text", "semgrep"):
        assert adapter_name in names


def test_every_registered_rule_exists_and_declares_its_engine() -> None:
    rules = {r.id: r for r in load_all_rules(RULES)}
    for rid, names in engines.claimed_rule_ids().items():
        assert rid in rules, rid
        assert set(names) <= set(rules[rid].engines), (rid, names, rules[rid].engines)
    # 반대 방향: 머리말이 적은 엔진은 등록부가 안다(regex 는 패턴 유무로)
    for r in rules.values():
        for name in r.engines:
            assert engines.by_name(name) is not None, (r.id, name)
            if name != "regex":
                assert r.id in engines.by_name(name).rule_ids, (r.id, name)


def test_declared_test_files_exist() -> None:
    for r in load_all_rules(RULES):
        for t in r.tests:
            assert (REPO / t).exists(), (r.id, t)


def test_validate_rules_has_no_engine_issues() -> None:
    report = validate_rules_dir(RULES)
    codes = {i["code"] for i in report["issues"] if i["code"].startswith(("engine-", "tests-"))}
    assert not codes, [i for i in report["issues"] if i["code"] in codes]


def test_validation_catches_undeclared_and_mismatched_engine(tmp_path: Path) -> None:
    """패턴 없는 승인 룰에 engines 가 없으면 ERROR, 등록부에 없는 엔진·등록 안 된 짝도 ERROR."""
    from gvskb.validation import _check_engine_declaration
    from gvskb.loader import load_rule

    src = (RULES / "scanner-builtin" / "GOV-AUTHZ-OBJECT-001.md").read_text(encoding="utf-8")
    p = tmp_path / "GOV-AUTHZ-OBJECT-001.md"
    p.write_text(src.replace("engines: [authz-posture]", "engines: []"), encoding="utf-8")
    codes = [i["code"] for i in _check_engine_declaration(load_rule(p), "x.md", None)]
    assert "engine-undeclared" in codes and "engine-not-declared" in codes
    p.write_text(src.replace("engines: [authz-posture]", "engines: [no-such-engine, ci-workflow]"), encoding="utf-8")
    codes = [i["code"] for i in _check_engine_declaration(load_rule(p), "x.md", None)]
    assert "engine-unknown" in codes and "engine-not-claiming" in codes and "engine-not-declared" in codes
    # 정상 선언은 깨끗
    p.write_text(src, encoding="utf-8")
    assert _check_engine_declaration(load_rule(p), "x.md", None) == []


def test_catalog_rows_cover_all_approved_detection_rules() -> None:
    rows = catalog.build_rows(RULES, corpus_dir=REPO / "eval_corpus")
    approved = [x for x in rows if x["status"] == "approved"]
    assert not [x for x in approved if x["kind"] == "침묵"], "패턴도 엔진도 없는 승인 룰"
    detect = [x for x in approved if x["kind"] == "탐지"]
    ref = [x for x in approved if x["kind"] == "참조"]
    assert len(detect) >= 160 and len(ref) >= 100
    by_id = {x["id"]: x for x in rows}
    assert by_id["GOV-AUTHZ-OBJECT-001"]["engines"] == ["authz-posture"]
    assert by_id["GOV-AUTHZ-OBJECT-001"]["scope"] == "프로젝트"
    assert by_id["GOV-AUTHZ-OBJECT-001"]["depth"] == ["맥락"]
    assert by_id["GOV-AUTHZ-OBJECT-001"]["corpus_cases"] >= 2        # 홀드아웃 l 의 P33·J25
    assert by_id["KISA-PY-INPUT-01"]["engines"] == ["regex"]
    assert by_id["KISA-PY-INPUT-03"]["engines"][:2] == ["regex", "python-flow"]
    assert "흐름" in by_id["KISA-PY-INPUT-03"]["depth"]
    assert by_id["GOV-HIDDEN-UNICODE-001"]["scope"] == "코드"


def test_committed_catalog_is_fresh() -> None:
    """rules/CATALOG.md 는 생성물 — 룰·등록부를 고치고 다시 만들지 않으면 여기서 깨진다(RULESET.lock 과 같은 규율)."""
    from gvskb import ruleset
    lock = ruleset.read_lock(RULES) or {}
    ok, msg = catalog.check(RULES, ruleset_version=lock.get("version"))
    assert ok, msg


def test_cli_catalog_check_and_json() -> None:
    env_path = str(REPO / "src")
    r = subprocess.run([sys.executable, "-m", "gvskb", "catalog", "--rules-dir", str(RULES), "--check"],
                       capture_output=True, text=True, encoding="utf-8", env={**__import__("os").environ, "PYTHONPATH": env_path})
    assert r.returncode == 0, r.stdout + r.stderr
    r = subprocess.run([sys.executable, "-m", "gvskb", "catalog", "--rules-dir", str(RULES), "--format", "json"],
                       capture_output=True, text=True, encoding="utf-8", env={**__import__("os").environ, "PYTHONPATH": env_path})
    assert r.returncode == 0
    import json
    data = json.loads(r.stdout)
    assert {e["name"] for e in data["engines"]} == set(engines.names())
    assert any(x["id"] == "GOV-AUTHZ-STATE-CHANGE-001" for x in data["rules"])

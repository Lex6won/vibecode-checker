"""의존성 파일만 든 폴더의 게이트 판정 (2026-11-29).

하네스는 패키지를 설치하기 전에 임시 폴더에 `requirements.txt`(해시 고정) 또는 `package-lock.json` 하나만 두고 검사한다.
실측: `package-lock.json` 은 JSON 이라 소스 검사 대상에 들어가 판정(승인·조건부·차단)이 났지만, 같은 깨끗한 목록을
`requirements.txt` 로 주면 소스 파일 0개라 '판정 불가 — 검사된 파일이 0개'였다. 의존성 감사가 패키지를 실제로 대조했으면
소스가 없어도 그 결과로 판정한다. 소스도 의존성도 없으면 지금처럼 판정 불가다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gvskb.gate import gate_status
from gvskb.intel.cache import IntelCache
from gvskb.scanner import scan_path

ESSENTIAL = ("osv-malicious", "osv-vulns", "cisa-kev")
_HASH = "sha256:" + "0" * 64


def _seed_cache(cache_dir: Path) -> None:
    cache = IntelCache(cache_dir)
    for sid in ESSENTIAL:
        cache.save(sid, f"https://example/{sid}", [], ecosystems=["PyPI", "npm"])


def _scan(src: Path, out: Path) -> dict:
    from gvskb import cli

    cli.main(["scan", str(src), "--format", "json", "-o", str(out), "--deps", "local", "--fail-on", "never",
              "--env", "E1"])
    return json.loads(out.read_text(encoding="utf-8"))


def _empty_report(tmp_path: Path, audit: dict | None):
    d = tmp_path / "empty"
    d.mkdir(exist_ok=True)
    r = scan_path(str(d))
    assert r.scanned_files == []
    r.dependency_audit = audit
    return r


def _audit(**check) -> dict:
    base = {"name": "six", "version": "1.17.0", "ecosystem": "pypi", "checked": True,
            "verdict": "checked_clean", "version_resolution": "pinned"}
    base.update(check)
    return {"audits": [{"ecosystem": "pypi", "manifest": "requirements.txt", "blocked": False, "parsed_count": 1,
                        "checked_count": 1, "unchecked_count": 0, "truncated_count": 0, "checks": [base]}]}


# ---------------------------------------------------------------------------
# 끝에서 끝까지 — CLI 가 하네스와 같은 옵션으로 돈다
# ---------------------------------------------------------------------------


def test_requirements_only_clean_is_approved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    _seed_cache(cache_dir)
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "requirements.txt").write_text(f"six==1.17.0 --hash={_HASH}\n", encoding="utf-8")
    data = _scan(src, tmp_path / "r.json")
    assert data["scanned_files"] == []
    assert data["dependency_audit"]["audits"][0]["checked_count"] == 1
    gate = data["gate"]
    assert gate["verdict"] == "approved", gate["reason"]
    assert gate["complete"] is True
    assert "검사된 파일이 0개" not in gate["reason"]


def test_package_lock_only_clean_matches_requirements(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """npm 은 원래 판정이 났다 — 같은 판정을 유지한다(두 생태계가 같은 말을 한다)."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    _seed_cache(cache_dir)
    src = tmp_path / "pkg"
    src.mkdir()
    lock = {"name": "t", "version": "1.0.0", "lockfileVersion": 3, "requires": True, "packages": {
        "": {"name": "t", "version": "1.0.0", "dependencies": {"ms": "2.1.3"}},
        "node_modules/ms": {"version": "2.1.3", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
                            "integrity": "sha512-" + "A" * 86 + "=="},
    }}
    (src / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    assert _scan(src, tmp_path / "r.json")["gate"]["verdict"] == "approved"


def test_nothing_at_all_stays_undetermined(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    _seed_cache(cache_dir)
    src = tmp_path / "pkg"
    src.mkdir()
    gate = _scan(src, tmp_path / "r.json")["gate"]
    assert gate["verdict"] == "undetermined"
    assert "검사된 파일이 0개" in gate["reason"]


def test_unparsable_requirements_is_never_approved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """매니페스트에서 패키지를 하나도 읽지 못했으면 승인이 아니다 — 기존대로 '판정 불가 1종'(조건부)."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    _seed_cache(cache_dir)
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "requirements.txt").write_text("# 비어 있음\n", encoding="utf-8")
    gate = _scan(src, tmp_path / "r.json")["gate"]
    assert gate["verdict"] == "conditional" and "unchecked" in gate["conditional_criteria"]


def test_requirements_only_without_intel_stays_undetermined(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """위협정보가 없으면 패키지를 대조하지 못한 것이다 — 그 사유로 판정 불가."""
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(tmp_path / "nocache"))
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "requirements.txt").write_text(f"six==1.17.0 --hash={_HASH}\n", encoding="utf-8")
    gate = _scan(src, tmp_path / "r.json")["gate"]
    assert gate["verdict"] == "undetermined"


# ---------------------------------------------------------------------------
# 게이트 단위 — 감사 결과별
# ---------------------------------------------------------------------------


def test_gate_deps_only_clean_is_approved(tmp_path: Path) -> None:
    assert gate_status(_empty_report(tmp_path, _audit()))["verdict"] == "approved"


def test_gate_deps_only_vulnerable_is_conditional(tmp_path: Path) -> None:
    g = gate_status(_empty_report(tmp_path, _audit(verdict="vulnerable", vulnerability_count=1, max_cve="HIGH",
                                                   advisories=[{"id": "GHSA-x", "severity": "HIGH"}])))
    assert g["verdict"] == "conditional" and "vulnerable" in g["conditional_criteria"]


def test_gate_deps_only_critical_is_blocked(tmp_path: Path) -> None:
    g = gate_status(_empty_report(tmp_path, _audit(verdict="vulnerable", vulnerability_count=1, max_cve="CRITICAL",
                                                   advisories=[{"id": "GHSA-y", "severity": "CRITICAL"}])))
    assert g["verdict"] == "blocked"


def test_gate_deps_only_unchecked_is_conditional(tmp_path: Path) -> None:
    audit = _audit(checked=False, verdict="unchecked")
    audit["audits"][0].update(checked_count=0, unchecked_count=1)
    g = gate_status(_empty_report(tmp_path, audit))
    assert g["verdict"] == "conditional" and "unchecked" in g["conditional_criteria"]


def test_gate_no_audit_and_no_source_is_undetermined(tmp_path: Path) -> None:
    assert gate_status(_empty_report(tmp_path, None))["verdict"] == "undetermined"
    zero = {"audits": [{"ecosystem": "pypi", "parsed_count": 0, "checked_count": 0, "unchecked_count": 0,
                        "truncated_count": 0, "checks": []}]}
    assert gate_status(_empty_report(tmp_path, zero))["verdict"] == "undetermined"

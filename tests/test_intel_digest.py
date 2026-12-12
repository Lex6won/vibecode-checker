"""scripts/intel_digest.py — 월간 초안 다이제스트(설계 20 후속 5단계 개편).

카드마다 패키지(생태계)·「의존성 검사가 덮음」·관련 체커 룰(같은 CWE)을 표로 보여 주고,
생태계 미확인 카드와 30일 내 폐기 예정을 따로 센다. 스크립트는 저장소 바깥 폴더에도
그대로 돌아야 하므로 서브프로세스로 실행해 확인한다.
"""
from __future__ import annotations

import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "intel_digest.py"


def _card(cve: str, *, severity: str = "high", osv_line: str | None = None, related: str = "[]",
          cwe: str = "['CWE-287']", review_due: str | None = None, status: str = "proposed") -> str:
    due = review_due or (date.today() + timedelta(days=80)).isoformat()
    refs = f"    - {cve}\n    - CISA KEV (2026-12-01)\n" + (f"    - '{osv_line}'\n" if osv_line else "")
    return (
        "---\n"
        f"id: INTEL-KEV-{cve}\n"
        f"title_ko: 'CISA KEV 등재: {cve} — Vendor Product'\n"
        f"status: {status}\n"
        "sources:\n  - publisher: CISA\n    document: Known Exploited Vulnerabilities Catalog\n"
        f"cwe: {cwe}\n"
        f"related_baseline: {related}\n"
        f"severity: {severity}\n"
        f"verified_at: {date.today().isoformat()}\n"
        f"review_due: {due}\n"
        "detection:\n  patterns: []\n  category: vulnerability-intel\n  why_it_matters: w\n"
        f"  references:\n{refs}"
        "  can_auto_fix: false\n"
        "---\n\n본문\n"
    )


def _run(rules_dir: Path) -> str:
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(rules_dir)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_digest_shows_packages_coverage_and_related_rules(tmp_path: Path) -> None:
    rules = tmp_path / "intel-proposed"
    rules.mkdir()
    (rules / "INTEL-KEV-CVE-2026-1.md").write_text(_card(
        "CVE-2026-1", severity="critical",
        osv_line="OSV: GHSA-aaaa-bbbb-cccc, PYSEC-2026-1 — PyPI: litellm, npm: @acme/widget",
        related="['GOV-AUTH-JWT-VERIFY-001', 'KISA-PY-SEC-01']",
    ), encoding="utf-8")
    (rules / "INTEL-KEV-CVE-2026-2.md").write_text(_card("CVE-2026-2"), encoding="utf-8")   # 생태계 미확인
    (rules / "INTEL-KEV-CVE-2026-3.md").write_text(_card(
        "CVE-2026-3", osv_line="OSV: GHSA-dddd — npm: left-pad",
        review_due=(date.today() + timedelta(days=10)).isoformat(),
    ), encoding="utf-8")
    (rules / "INTEL-KEV-CVE-2026-4.md").write_text(_card("CVE-2026-4", status="approved"), encoding="utf-8")

    out = _run(rules)
    assert "| 대기 중 초안(proposed) | 3 |" in out
    assert "| 의존성 검사가 덮음(OSV PyPI·npm 등록) | 2 |" in out
    assert "| 같은 CWE 를 보는 승인 탐지 룰이 있음 | 1 |" in out
    assert "| 30일 내 자동 폐기 예정 | 1 |" in out
    assert "| 승격 완료(approved) | 1 |" in out
    # 랜섬웨어(critical) 우선 검토 표에 패키지·덮음·관련 룰이 한 줄로
    assert "### 우선 검토 후보 — 랜섬웨어 악용 확인(critical)" in out
    assert "| `INTEL-KEV-CVE-2026-1` | `PyPI: litellm`, `npm: @acme/widget` | 예 | CWE-287 | `GOV-AUTH-JWT-VERIFY-001`, `KISA-PY-SEC-01` |" in out
    # 교차 없이 만든 카드는 '미확인' + 별도 절
    assert "| `INTEL-KEV-CVE-2026-2` | — | 미확인 | CWE-287 | 없음 |" in out
    assert "### 생태계 미확인 카드" in out and "`INTEL-KEV-CVE-2026-2`" in out
    assert "### 30일 내 자동 폐기 예정" in out and "INTEL-KEV-CVE-2026-3" in out
    assert "OSV PyPI·npm 권고에 같은 CVE 가 등록된 항목" in out


def test_digest_empty_dir_says_nothing_to_do(tmp_path: Path) -> None:
    out = _run(tmp_path / "none")
    assert "| 대기 중 초안(proposed) | 0 |" in out
    assert "이번 달 조치 필요 없음" in out
    assert "체커 대상 밖 KEV 는 애초에 카드가 되지 않습니다" in out


def test_digest_on_repo_drafts_every_card_is_in_scope() -> None:
    """저장소의 실제 초안은 모두 생태계 교차를 거친 카드여야 한다(미확인 0)."""
    out = _run(REPO / "rules" / "intel-proposed")
    assert "### 생태계 미확인 카드" not in out
    assert "| 의존성 검사가 덮음(OSV PyPI·npm 등록) | " in out

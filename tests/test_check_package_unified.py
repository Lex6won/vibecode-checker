"""check_package 통일 결과 스키마 + 실재확인·쿨다운·KEV 교차대조 테스트.

핵심 회귀 방지:
- **존재하지 않는 패키지가 '깨끗함'으로 보이던 역효과 제거** — 과거 OSV 빈
  응답이 "취약점 0건"으로 렌더돼 슬롭스쿼팅 이름이 가장 안전해 보였다.
- 온라인/오프라인이 같은 키(PackageCheckResult)를 반환한다.
- 결과에 엔진 버전·검사 시각이 각인된다(출처 증명).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import gvskb.tools.check_package as cp
from gvskb.schema import PackageCheckResult, PackageRegistryMetadata


def _run(coro):
    return asyncio.run(coro)


def _meta(**kw) -> PackageRegistryMetadata:
    return PackageRegistryMetadata(**kw)


def _patch_metadata(monkeypatch: pytest.MonkeyPatch, meta: PackageRegistryMetadata) -> None:
    async def fake_fetch(name, ecosystem="pypi", version=None, timeout=10.0):
        return meta
    monkeypatch.setattr(cp, "fetch_registry_metadata", fake_fetch)


class _FakeResponse:
    def __init__(self, payload: dict):
        self._payload = payload
        self.status_code = 200

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


class _FakeAsyncClient:
    """OSV 질의를 가로채는 가짜 httpx.AsyncClient."""

    payload: dict = {"vulns": []}

    def __init__(self, *a, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, json=None):
        return _FakeResponse(type(self).payload)


@pytest.fixture
def osv(monkeypatch: pytest.MonkeyPatch):
    """OSV 응답을 테스트가 지정하게 한다. 반환된 setter 로 payload 를 바꾼다."""
    # 모의 OSV 계약은 실행 PC의 폐쇄망 설정과 분리한다. HTTP는 항상 가짜 클라이언트다.
    monkeypatch.delenv("GVSKB_MODE", raising=False)
    _FakeAsyncClient.payload = {"vulns": []}
    monkeypatch.setattr(cp.httpx, "AsyncClient", _FakeAsyncClient)

    def set_payload(p: dict) -> None:
        _FakeAsyncClient.payload = p
    return set_payload


# ---------------------------------------------------------------------------
# ① 실재 확인 — 슬롭스쿼팅 역효과 제거 (P0)
# ---------------------------------------------------------------------------


def test_nonexistent_package_is_blocked_not_clean(monkeypatch, osv) -> None:
    """미존재 패키지는 not_found/high — 과거처럼 '취약점 0건'으로 보이면 안 된다."""
    _patch_metadata(monkeypatch, _meta(exists=False))
    r = _run(cp.check_package_impl("fake-ai-invented-pkg", "pypi"))
    assert r["verdict"] == "not_found"
    assert r["verdict_severity"] == "high"          # VCPS-C4-EXISTENCE: BLOCK
    assert r["exists"] is False
    assert r["checked"] is False                     # 취약점 검사 자체가 무의미
    assert r["requires_review"] is True
    assert "존재하지 않" in (r["note"] or "")


def test_existing_clean_package_is_checked_clean(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100, license="MIT"))
    r = _run(cp.check_package_impl("goodpkg", "pypi", version="1.0.0"))
    assert r["verdict"] == "checked_clean"
    assert r["requires_review"] is False
    assert r["exists"] is True
    assert r["license_verdict"] == "allowed"


def test_metadata_fetch_failure_is_review_not_pass(monkeypatch, osv) -> None:
    """실재 미확인(조회 실패)은 checked_clean 이라도 검토 대상으로 남는다."""
    _patch_metadata(monkeypatch, _meta(exists=None, error="timeout"))
    r = _run(cp.check_package_impl("somepkg", "pypi", version="1.0.0"))
    assert r["exists"] is None
    assert r["requires_review"] is True


# ---------------------------------------------------------------------------
# ② 쿨다운(C1) — 발행 직후 버전 HOLD
# ---------------------------------------------------------------------------


def test_fresh_version_gets_cooldown_hold(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=1))
    r = _run(cp.check_package_impl("newpkg", "pypi", version="9.9.9", env_grade="E1"))
    assert r["verdict"] == "cooldown_hold"
    assert r["verdict_severity"] == "medium"        # HOLD 는 차단이 아니라 대기
    assert r["requires_review"] is True
    assert r["cooldown"]["ok"] is False
    assert r["cooldown"]["cooldown_days"] == 7


def test_cooldown_not_applied_when_aged(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=60))
    r = _run(cp.check_package_impl("oldpkg", "pypi", version="1.0.0", env_grade="E2"))
    assert r["verdict"] == "checked_clean"
    assert r["cooldown"]["ok"] is True


# ---------------------------------------------------------------------------
# ③ 취약점 심각도(C6) — max_cve 와 차단 판정
# ---------------------------------------------------------------------------


def test_high_cve_with_version_blocks(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    osv({"vulns": [{"id": "GHSA-x", "database_specific": {"severity": "HIGH"},
                    "summary": "prototype pollution"}]})
    r = _run(cp.check_package_impl("vulnpkg", "npm", version="4.17.15"))
    assert r["verdict"] == "vulnerable"
    assert r["max_cve"] == "HIGH"
    assert r["verdict_severity"] == "high"           # Critical/High → 차단급(C6)


def test_low_cve_with_version_is_review(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    osv({"vulns": [{"id": "GHSA-y", "database_specific": {"severity": "LOW"}}]})
    r = _run(cp.check_package_impl("mildpkg", "npm", version="1.0.0"))
    assert r["verdict"] == "vulnerable"
    assert r["verdict_severity"] == "medium"


def test_versionless_vulns_capped_to_review(monkeypatch, osv) -> None:
    """버전도 없고 최신판 정보도 없는 조회(`unresolved`)는 전체 이력 취약점 — 집계하지 않고 '판정 불가'.

    예전에는 verdict=vulnerable/medium 으로 캡핑했지만 게이트는 advisory 의 CRITICAL 을 읽어 **차단**했다
    (36차 실측). 역대 이력은 설치본의 취약점이 아니다 — 악성(MAL-)만 남기고 취약점은 세지 않는다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))   # latest_version 없음
    osv({"vulns": [{"id": "GHSA-z", "database_specific": {"severity": "CRITICAL"}}]})
    r = _run(cp.check_package_impl("requests", "pypi"))  # version=None
    assert r["version_resolution"] == "unresolved"
    assert r["verdict"] == "unknown" and r["verdict_severity"] == "low"
    assert r["vulnerability_count"] == 0 and r["max_cve"] in (None, "NONE")
    assert r["requires_review"] is True
    assert "버전 미확정" in (r["note"] or "") and "역대 이력 1건" in (r["note"] or "")


def test_unresolved_still_reports_malicious(monkeypatch, osv) -> None:
    """패키지 전체 악성 판정은 버전 미확정이라도 면제하지 않는다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    whole = [{"package": {"name": "evil", "ecosystem": "PyPI"},
              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]
    osv({"vulns": [{"id": "MAL-2025-1", "affected": whole, "database_specific": {"severity": "CRITICAL"}},
                   {"id": "GHSA-old", "database_specific": {"severity": "HIGH"}}]})
    r = _run(cp.check_package_impl("evil", "pypi"))
    assert r["is_malicious_package"] is True and r["verdict"] == "malicious"
    assert r["vulnerability_count"] == 1          # MAL- 만 남고 역대 이력은 빠진다


def test_unresolved_version_specific_mal_is_possible_not_malicious(monkeypatch, osv) -> None:
    """버전을 모를 때 특정 버전 오염 권고는 확정이 아니다 — 로컬 경로와 같은 판정(온라인·로컬이 갈리지 않게)."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    osv({"vulns": [{"id": "MAL-2026-2", "summary": "s", "affected": [
        {"package": {"name": "axios", "ecosystem": "npm"}, "versions": ["1.14.1"]}]}]})
    r = _run(cp.check_package_impl("axios", "npm"))
    assert r["is_malicious_package"] is False and r["verdict"] != "malicious"
    assert r["malicious_possible"][0]["id"] == "MAL-2026-2" and r["malicious_possible"][0]["versions"] == ["1.14.1"]


def test_online_withdrawn_advisory_is_ignored(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    osv({"vulns": [{"id": "MAL-2024-9", "withdrawn": "2024-07-01T00:00:00Z", "affected": [
        {"package": {"name": "react", "ecosystem": "npm"}, "versions": ["18.3.1"]}]}]})
    r = _run(cp.check_package_impl("react", "npm", version="18.3.1"))
    assert r["is_malicious_package"] is False and r["vulnerability_count"] == 0


def test_install_script_flagged_for_review(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(
        exists=True, version_age_days=300,
        install_scripts="present", install_script_names=["postinstall"],
    ))
    r = _run(cp.check_package_impl("scripty", "npm", version="1.0.0"))
    assert r["verdict"] == "checked_clean"           # 스크립트 자체는 차단 아님(C2=WARN)
    assert r["requires_review"] is True
    assert "설치 스크립트" in (r["note"] or "")


# ---------------------------------------------------------------------------
# ④ 통일 스키마 + 출처 증명
# ---------------------------------------------------------------------------


def test_result_validates_against_unified_model(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    r = _run(cp.check_package_impl("goodpkg", "pypi", version="1.0.0"))
    parsed = PackageCheckResult.model_validate(r)    # 스키마 계약 — 레지스트리 저장 전제
    assert parsed.engine_version                     # 엔진 버전 각인
    assert parsed.checked_at                         # 검사 시각 각인


def test_offline_result_also_validates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """오프라인(캐시 없음) 결과도 같은 모델로 파싱돼야 한다 — 온/오프 키 통일."""
    monkeypatch.setenv("GVSKB_MODE", "offline")
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(tmp_path))
    r = _run(cp.check_package_impl("anything", "pypi", version="1.0", env_grade="E1"))
    parsed = PackageCheckResult.model_validate(r)
    assert parsed.verdict == "unknown"
    assert parsed.exists is None                     # 실재 미확인 명시
    assert parsed.max_cve == "UNKNOWN"               # CVE 미확인 — NONE 아님
    assert r["cooldown"]["ok"] is None               # 발행일 미상 — '통과' 아님


# ---------------------------------------------------------------------------
# ⑤ KEV 교차 대조 (온라인 + 로컬 캐시)
# ---------------------------------------------------------------------------


def _write_kev_cache(cache_dir: Path, items: list[dict]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    blob = json.dumps(items, sort_keys=True, ensure_ascii=False).encode("utf-8")
    envelope = {
        "schema_version": 2,
        "source_id": "cisa-kev",
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "url": "https://example/kev",
        "sha256": hashlib.sha256(blob).hexdigest(),
        "item_count": len(items),
        "items": items,
    }
    (cache_dir / "cisa-kev.json").write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")


def test_kev_cve_alias_match_escalates_to_high(tmp_path, monkeypatch, osv) -> None:
    """취약점의 CVE alias 가 KEV 에 있으면 실제 악용 중 — 심각도 불문 차단급."""
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(tmp_path))
    _write_kev_cache(tmp_path, [{"cveID": "CVE-2026-9999", "vulnerabilityName": "RCE", "dateAdded": "2026-07-01"}])
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=300))
    osv({"vulns": [{"id": "GHSA-k", "aliases": ["CVE-2026-9999"],
                    "database_specific": {"severity": "MODERATE"}}]})
    r = _run(cp.check_package_impl("kevpkg", "npm", version="2.0.0"))
    assert r["in_kev"] is True
    assert r["verdict_severity"] == "high"           # MEDIUM 이어도 KEV 면 차단급
    assert r["kev_signals"][0]["match"] == "cve_alias"


# ---------------------------------------------------------------------------
# ⑥ audit_manifest 집계 — not_found/hold 카운트
# ---------------------------------------------------------------------------


def test_audit_manifest_counts_not_found_and_hold(monkeypatch) -> None:
    results = {
        "fakepkg": {"name": "fakepkg", "ecosystem": "pypi", "checked": False,
                    "verdict": "not_found", "verdict_severity": "high", "requires_review": True},
        "newpkg": {"name": "newpkg", "ecosystem": "pypi", "checked": True,
                   "verdict": "cooldown_hold", "verdict_severity": "medium", "requires_review": True},
        "okpkg": {"name": "okpkg", "ecosystem": "pypi", "checked": True,
                  "verdict": "checked_clean", "verdict_severity": "info", "requires_review": False},
    }

    async def fake_check(name, ecosystem="pypi", version=None, timeout=10.0,
                         env_grade=None, **_kw):
        # **_kw 로 받는다 — 실제 시그니처에 인자가 붙어도(예: 연결 재사용용 client)
        # 더블이 먼저 깨져서 진짜 회귀를 가리지 않도록.
        return dict(results[name])
    monkeypatch.setattr(cp, "check_package_impl", fake_check)

    audit = _run(cp.audit_manifest("fakepkg\nnewpkg\nokpkg\n", ecosystem="pypi", env_grade="E1"))
    assert audit["not_found_count"] == 1
    assert audit["hold_count"] == 1
    assert audit["env_grade"] == "E1"
    assert audit["blocked"] is True                  # not_found(high) → 차단
    assert audit["engine_version"]


# ---------------------------------------------------------------------------
# ⑥ 취약점 내역 — 숫자만 남기고 목록을 잘라내던 결함
#
# 실측 질문: "취약·악성 3건인데 26건·8건·2건은 뭔가? 뭐가 26건인지 알 수가 없다."
# 원인은 세 겹이었다. ① 보고서가 내역을 렌더하지 않았고 ② 결과에 `vulns[:5]` 로
# **5건만** 남겼으며(26건이라 적고 내역은 5건 — 조용한 절단) ③ advisory 마다
# 심각도·고쳐진 버전을 버려서 "어느 버전으로 올려야 하는가"를 말할 수 없었다.
# ---------------------------------------------------------------------------


def _osv_vuln(vid: str, severity: str | None = None, fixed: str | None = None,
              name: str = "pillow", ecosystem: str = "PyPI") -> dict:
    v: dict = {"id": vid, "summary": f"{vid} summary", "modified": "2026-01-01T00:00:00Z"}
    if severity:
        v["database_specific"] = {"severity": severity}
    affected: dict = {"package": {"name": name, "ecosystem": ecosystem}}
    if fixed:
        affected["ranges"] = [{"type": "ECOSYSTEM",
                               "events": [{"introduced": "0"}, {"fixed": fixed}]}]
    v["affected"] = [affected]
    return v


def test_all_advisories_are_kept_not_truncated(monkeypatch, osv) -> None:
    """조회한 만큼 남긴다 — 26건이라 적고 5건만 남기면 나머지는 어디에도 없다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_vuln(f"GHSA-{i:03d}", "HIGH", "12.3.0") for i in range(26)]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="12.2.0"))
    assert r["vulnerability_count"] == 26
    assert len(r["advisories"]) == 26        # 집계 수와 내역 수가 같아야 한다


def test_advisory_carries_severity_and_fixed_version(monkeypatch, osv) -> None:
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_vuln("GHSA-aaa", "HIGH", "12.3.0")]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="12.2.0"))
    a = r["advisories"][0]
    assert a["id"] == "GHSA-aaa"
    assert a["severity"] == "HIGH"
    assert a["fixed_versions"] == ["12.3.0"]


def test_missing_severity_is_unknown_not_low(monkeypatch, osv) -> None:
    """심각도 표기가 없으면 '미상'이다 — 낮음으로 낮춰 적으면 안 된다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_vuln("GHSA-nosev", None, "1.2.3")]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["advisories"][0]["severity"] == "UNKNOWN"


def test_recommended_version_is_highest_fix(monkeypatch, osv) -> None:
    """여러 취약점을 모두 넘어서는 최소 상한을 고른다(문자열이 아니라 숫자 비교)."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [
        _osv_vuln("GHSA-a", "HIGH", "12.3.0"),
        _osv_vuln("GHSA-b", "MEDIUM", "12.10.0"),   # 문자열 비교면 12.3.0 이 이긴다
        _osv_vuln("GHSA-c", "LOW", "12.9.0"),
    ]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="12.2.0"))
    assert r["recommended_version"] == "12.10.0"


def test_recommended_version_is_none_when_any_fix_unknown(monkeypatch, osv) -> None:
    """하나라도 고쳐진 버전을 모르면 목표 버전을 말하지 않는다 — 잘못된 안심 금지."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [
        _osv_vuln("GHSA-a", "HIGH", "12.3.0"),
        _osv_vuln("GHSA-b", "HIGH", None),          # fixed 없음
    ]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="12.2.0"))
    assert r["recommended_version"] is None


def _osv_multi_branch(vid: str, ranges: list[tuple[str, str]], severity: str = "HIGH",
                      name: str = "pillow", ecosystem: str = "PyPI") -> dict:
    """브랜치별 수정본이 여러 개인 advisory — ``[(introduced, fixed), ...]``.

    실제 OSV 는 이 형태가 흔하다(7.x 는 7.29.6 에서, 8.x 는 8.0.0-rc.6 에서 수정).
    평탄화하면 어느 수정이 내 브랜치의 것인지 알 수 없어진다.
    """
    return {
        "id": vid,
        "summary": f"{vid} summary",
        "modified": "2026-01-01T00:00:00Z",
        "database_specific": {"severity": severity},
        "affected": [{
            "package": {"name": name, "ecosystem": ecosystem},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [e for intro, fixed in ranges
                           for e in ({"introduced": intro}, {"fixed": fixed})],
            }],
        }],
    }


def test_recommendation_stays_on_my_branch(monkeypatch, osv) -> None:
    """내 브랜치의 수정본을 권고한다 — 불필요한 메이저 업그레이드를 요구하지 않는다.

    실측(2026-08-08): ``ajv 6.12.6`` 에 ``8.18.0`` 을 권고했다. 정작 ``6.14.0`` 이면
    끝나는데 파괴적 마이그레이션을 요구한 것이다. 담당자는 "이건 못 하겠다" 하고
    **조치를 포기**한다 — 오탐보다 나쁜 결과다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_multi_branch("GHSA-a", [("0", "6.14.0"), ("7.0.0", "8.18.0")])]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="6.12.6"))
    assert r["recommended_version"] == "6.14.0"


def test_recommendation_does_not_drop_below_my_branch(monkeypatch, osv) -> None:
    """**미탐 금지** — 내 브랜치가 아닌 낮은 수정본을 고르면 안 된다.

    앞 테스트의 반대 방향이다. '가장 가까운 것'을 고르라고만 하면 8.0.1 사용자에게
    7.29.6 을 권고해 취약점이 그대로 남는다. 구간 포함 여부로 판단해야 한다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_multi_branch("GHSA-a", [("0", "7.29.6"), ("8.0.0", "8.2.0")])]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="8.0.1"))
    assert r["recommended_version"] == "8.2.0"


def test_recommendation_avoids_prerelease_when_stable_exists(monkeypatch, osv) -> None:
    """안정판이 있으면 rc·alpha·beta 를 권고하지 않는다.

    실측: ``multer 2.0.2`` 에 ``3.0.0-alpha.2`` 를 권고했다. 같은 권고문에 ``2.2.0``
    이 있었다. 공공기관 운영에 alpha 를 올리라는 조언이 나간 것이다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_multi_branch(
        "GHSA-a", [("0", "2.2.0"), ("3.0.0-alpha.1", "3.0.0-alpha.2")])]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="2.0.2"))
    assert r["recommended_version"] == "2.2.0"


def test_recommendation_uses_prerelease_only_when_nothing_else(monkeypatch, osv) -> None:
    """프리릴리스뿐이면 그것이라도 알려준다 — 정보를 버리지 않는다.

    '안정판만' 을 원칙으로 삼으면 유일한 수정본이 rc 일 때 권고가 사라져,
    고칠 방법이 있는데 없다고 말하게 된다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_multi_branch("GHSA-a", [("2.0.0", "3.0.0-rc.1")])]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="2.0.2"))
    assert r["recommended_version"] == "3.0.0-rc.1"


def test_recommendation_still_covers_every_advisory(monkeypatch, osv) -> None:
    """advisory **사이**에서는 최댓값을 유지한다 — 하나라도 안 넘으면 남는다.

    브랜치 안에서 최소를 고르는 수정이 이 성질을 깨뜨리면 미탐이 된다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [
        _osv_multi_branch("GHSA-a", [("0", "7.29.6"), ("8.0.0", "8.1.0")]),
        _osv_multi_branch("GHSA-b", [("0", "7.31.0"), ("8.0.0", "8.4.0")]),
    ]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="7.28.4"))
    assert r["recommended_version"] == "7.31.0"


def test_osv_references_are_stored_for_remediation(monkeypatch, osv) -> None:
    """OSV ``references`` 를 저장한다 — 권고 버전이 없을 때 유일한 조치 단서다.

    실측: ``xlsx 0.18.5`` 는 npm 에 수정 버전이 없어 권고가 None 이었다. 그런데
    수정본은 제작사 CDN 에 있었고 그 안내가 ``references`` 에 들어 있었는데,
    이 필드를 버리고 있어 담당자에게 전달되지 못했다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    v = _osv_vuln("GHSA-a", "HIGH", "1.2.3")
    v["references"] = [
        {"type": "WEB", "url": "https://blog.example.invalid/post"},
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-1"},
        {"type": "FIX", "url": "https://cdn.vendor.invalid/advisories/CVE-1"},
    ]
    osv({"vulns": [v]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    refs = r["advisories"][0]["references"]
    # ADVISORY·FIX 가 앞선다 — WEB 은 뉴스·블로그가 섞여 조치에 쓰기 어렵다.
    assert refs == ["https://nvd.nist.gov/vuln/detail/CVE-1",
                    "https://cdn.vendor.invalid/advisories/CVE-1"]


def test_non_http_references_are_dropped(monkeypatch, osv) -> None:
    """http(s) 가 아닌 주소는 버린다 — 보고서는 결재에 붙는 문서다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    v = _osv_vuln("GHSA-a", "HIGH", "1.2.3")
    v["references"] = [{"type": "ADVISORY", "url": "javascript:alert(1)"},
                       {"type": "FIX", "url": "ftp://x.invalid/patch"}]
    osv({"vulns": [v]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["advisories"][0]["references"] == []


def _row(ranges: list[tuple[str, str]]) -> dict:
    """``_advisory_target`` 단위 시험용 advisory row."""
    return {"fixed_ranges": ranges, "fixed_versions": [f for _, f in ranges]}


# ── 아래 4건은 `_advisory_target` 을 **직접** 부른다.
#
# 파이프라인 전체로만 시험했더니 변이 검사에서 3건이 빠져나갔다: 구간 매칭이 죽어도
# 폴백(현재보다 높은 최소 안정판)이 같은 답을 내서 테스트가 통과했다. 겹친 방어층은
# 서로를 가린다 — 층마다 독립으로 고정해야 한다.

def test_target_prefers_my_branch_over_a_lower_other_branch() -> None:
    """다른 브랜치의 더 낮은 수정본을 집어오면 **미탐**이다.

    1.5.0 은 ``[1.0.0, 3.0.0)`` 구간에 있으므로 3.0.0 으로 올려야 한다.
    단순히 '현재보다 높은 최소'를 고르면 2.1.0 을 집는데, 그건 2.x 브랜치의
    수정이라 1.x 사용자에게는 아무 소용이 없다.
    """
    row = _row([("1.0.0", "3.0.0"), ("2.0.0", "2.1.0")])
    assert cp._advisory_target(row, "1.5.0") == "3.0.0"


def test_target_skips_prerelease_inside_matched_ranges() -> None:
    """구간이 여럿 걸릴 때, 낮다는 이유로 프리릴리스를 고르면 안 된다."""
    row = _row([("0", "3.0.0-rc.1"), ("0", "3.1.0")])
    assert cp._advisory_target(row, "2.0.2") == "3.1.0"


def test_target_skips_prerelease_in_fallback_path() -> None:
    """구간 정보가 없어 폴백으로 갈 때도 프리릴리스는 뒤로 미룬다."""
    row = {"fixed_ranges": [], "fixed_versions": ["3.0.0-rc.1", "3.1.0"]}
    assert cp._advisory_target(row, "2.0.2") == "3.1.0"


def test_target_keeps_my_branch_prerelease_over_another_branch_stable() -> None:
    """내 브랜치의 유일한 수정본이 rc 면, 무관한 상위 브랜치의 안정판으로 튀지 않는다.

    2.0.2 는 ``[2.0.0, 3.0.0-rc.1)`` 구간이다. 안정판을 선호한다는 이유로 6.0.0 을
    고르면 5.x 브랜치의 수정을 2.x 사용자에게 권고하는 셈이라 **미탐**이 된다.
    """
    row = _row([("2.0.0", "3.0.0-rc.1"), ("5.0.0", "6.0.0")])
    assert cp._advisory_target(row, "2.0.2") == "3.0.0-rc.1"


def test_target_returns_prerelease_when_it_is_the_only_fix_at_all() -> None:
    """구간 정보 없이 후보가 rc 하나뿐이면 그것이라도 알려준다."""
    assert cp._advisory_target(
        {"fixed_ranges": [], "fixed_versions": ["3.0.0-rc.1"]}, "2.0.2") == "3.0.0-rc.1"


def test_other_packages_fixed_versions_are_not_borrowed(monkeypatch, osv) -> None:
    """전이 의존성의 fixed 를 우리 패키지 권고로 내면 안 된다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_vuln("GHSA-other", "HIGH", "99.0.0", name="other-pkg")]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="12.2.0"))
    assert r["advisories"][0]["fixed_versions"] == []
    assert r["recommended_version"] is None


def test_cvss_vector_is_passed_through_not_computed(monkeypatch, osv) -> None:
    """OSV 가 준 CVSS 벡터를 그대로 싣는다 — 점수를 우리가 만들지 않는다.

    `max_cve` 는 "HIGH" 같은 라벨이라 게이트가 임계값 정책을 쓸 수 없다. 그렇다고
    벡터에서 점수를 산출하면 **틀린 CVSS 를 우리 이름으로** 내보내게 된다.
    """
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    v = _osv_vuln("GHSA-a", "HIGH", "1.2.3")
    v["severity"] = [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    osv({"vulns": [v]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["advisories"][0]["cvss_vector"] == \
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_cvss_vector_absent_is_none_not_guessed(monkeypatch, osv) -> None:
    """벡터가 없으면 None — 라벨에서 역산해 지어내지 않는다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": [_osv_vuln("GHSA-a", "HIGH", "1.2.3")]})
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["advisories"][0]["cvss_vector"] is None


# ---------------------------------------------------------------------------
# ⑧ OSV 조회 신뢰성 — 일시 실패를 판정 불가로 굳히지 않는다
# ---------------------------------------------------------------------------


class _FlakyClient(_FakeAsyncClient):
    """앞의 N 회는 지정한 예외를 던지고, 그다음 정상 응답."""

    fail_times = 0
    exc: Exception | None = None
    attempts = 0

    async def post(self, url, json=None):
        type(self).attempts += 1
        if type(self).attempts <= type(self).fail_times:
            raise type(self).exc
        return _FakeResponse(type(self).payload)


def _flaky(monkeypatch, osv, exc: Exception, fail_times: int):
    import httpx as _httpx

    osv({"vulns": []})
    _FlakyClient.attempts = 0
    _FlakyClient.fail_times = fail_times
    _FlakyClient.exc = exc
    _FlakyClient.payload = {"vulns": []}
    monkeypatch.setattr(cp.httpx, "AsyncClient", _FlakyClient)
    monkeypatch.setattr(cp, "_OSV_BACKOFF", (0.0, 0.0))  # 테스트를 재우지 않는다
    return _httpx


def test_transient_dns_failure_is_retried(monkeypatch, osv) -> None:
    """DNS 일시 실패는 다시 묻는다.

    실측: `kordoc` 의 375개 중 **117개(31%)** 가 error 였고 그중 77건이
    ``getaddrinfo failed`` 였다. 한 번만 다시 물었으면 대부분 회수됐을 것을
    재시도 없이 '판정 불가'로 굳혔다.
    """
    import httpx as _httpx

    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    _flaky(monkeypatch, osv, _httpx.ConnectError("getaddrinfo failed"), fail_times=1)
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["verdict"] == "checked_clean"      # 회수됐다
    assert _FlakyClient.attempts == 2           # 1회 실패 + 1회 성공


def test_client_error_is_not_retried(monkeypatch, osv) -> None:
    """4xx 는 다시 물어도 같은 답이다 — 서버를 괴롭히고 실패를 늦게 알게 된다."""
    import httpx as _httpx

    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    resp = _httpx.Response(400, request=_httpx.Request("POST", cp.OSV_QUERY_URL))
    _flaky(monkeypatch, osv, _httpx.HTTPStatusError("bad", request=resp.request,
                                                    response=resp), fail_times=9)
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["verdict"] == "error"
    assert _FlakyClient.attempts == 1           # 재시도 없음


def test_retry_gives_up_and_reports_error(monkeypatch, osv) -> None:
    """계속 실패하면 포기하되 '판정 불가'로 정직하게 남긴다 — 무한 재시도 금지."""
    import httpx as _httpx

    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    _flaky(monkeypatch, osv, _httpx.ConnectError("getaddrinfo failed"), fail_times=99)
    slept: list[float] = []
    real_sleep = cp.asyncio.sleep

    async def counting_sleep(sec, *a, **kw):
        slept.append(sec)
        return await real_sleep(0)

    monkeypatch.setattr(cp.asyncio, "sleep", counting_sleep)
    r = _run(cp.check_package_impl("pillow", "pypi", version="1.0.0"))
    assert r["verdict"] == "error"
    assert r["requires_review"] is True
    assert _FlakyClient.attempts == cp._OSV_RETRIES + 1
    # 마지막 시도가 실패한 뒤에는 **기다리지 않는다** — 어차피 포기할 것이라
    # 대기가 순수 낭비다. 락파일 수백 건이면 그 낭비가 분 단위로 쌓인다.
    assert len(slept) == cp._OSV_RETRIES


def test_server_error_and_timeout_are_transient(monkeypatch, osv) -> None:
    """5xx·타임아웃도 일시 실패로 본다."""
    import httpx as _httpx

    req = _httpx.Request("POST", cp.OSV_QUERY_URL)
    for exc in (_httpx.HTTPStatusError("500", request=req,
                                       response=_httpx.Response(500, request=req)),
                _httpx.HTTPStatusError("429", request=req,
                                       response=_httpx.Response(429, request=req)),
                _httpx.ReadTimeout("slow"), _httpx.ConnectTimeout("slow")):
        assert cp._is_transient(exc), exc
    resp404 = _httpx.Response(404, request=req)
    assert not cp._is_transient(
        _httpx.HTTPStatusError("404", request=req, response=resp404))


def test_lockfile_limit_covers_real_world_trees() -> None:
    """락파일 기본 상한이 실무 규모를 덮는다.

    실측: `lexdiff` 의 pnpm-lock 은 전이 의존성 906개였는데 상한 500 이라 406개가
    잘렸고, 그 사실이 보고서에 없었다.
    """
    assert cp._LOCKFILE_DEFAULT_LIMIT >= 906
    assert cp._LOCKFILE_DEFAULT_LIMIT <= cp._MAX_PACKAGES   # 방어 상한을 넘지 않는다


def test_progress_callback_reports_every_package(monkeypatch, osv) -> None:
    """진행 표시는 전수 검사의 대가(시간)를 사용자가 견딜 수 있게 한다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": []})
    seen: list[tuple[int, int, str]] = []
    text = "a==1.0.0\nb==2.0.0\nc==3.0.0\n"
    _run(cp.audit_manifest(text, ecosystem="pypi", on_progress=lambda *a: seen.append(a)))
    assert [s[0] for s in seen] == [1, 2, 3]
    assert all(s[1] == 3 for s in seen)
    assert {s[2] for s in seen} == {"a", "b", "c"}


def test_progress_callback_failure_does_not_break_scan(monkeypatch, osv) -> None:
    """진행 표시가 터져도 검사는 계속된다 — 곁가지가 본체를 막으면 안 된다."""
    _patch_metadata(monkeypatch, _meta(exists=True, version_age_days=100))
    osv({"vulns": []})

    def boom(*_a):
        raise RuntimeError("progress bar exploded")

    r = _run(cp.audit_manifest("a==1.0.0\n", ecosystem="pypi", on_progress=boom))
    assert r["checked_count"] == 1

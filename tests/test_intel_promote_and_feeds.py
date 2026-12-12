"""promote (KEV→proposed MD), NVD adapter, EPSS adapter, and CLI integration."""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

import pytest

from gvskb import cli
from gvskb.intel import (
    IntelCache,
    cwe_rule_index,
    osv_package_index,
    promote_kev_to_rules,
    prune_expired_proposed,
    prune_out_of_scope_proposed,
    related_rules_for,
    render_kev_rule,
)
from gvskb.intel.sources import epss, nvd
from gvskb.loader import load_rule


def _days_ago(days: int) -> str:
    return (date.today() - timedelta(days=days)).isoformat()


# ---------------------------------------------------------------------------
# Render + promote
# ---------------------------------------------------------------------------

def _kev_sample() -> dict:
    return {
        "cveID": "CVE-2025-99999",
        "vendorProject": "ExampleCorp",
        "product": "Widget",
        "vulnerabilityName": "Authentication Bypass",
        "dateAdded": _days_ago(10),  # 최근 등재 — 기본 90일 필터를 통과해야 한다
        "shortDescription": "Allows remote attackers to ...",
        "requiredAction": "Apply vendor patch",
        "dueDate": "2026-05-01",
        "knownRansomwareCampaignUse": "Known",
        "cwes": ["CWE-287"],
    }


def _osv_sample(cve: str = "CVE-2025-99999", ecosystem: str = "PyPI", name: str = "widget-py") -> dict:
    """osv-vulns 캐시 항목 모양(_normalize_vuln: affected[].package 중첩 유지)."""
    return {
        "id": "GHSA-test-0001",
        "summary": "Authentication bypass in widget",
        "aliases": [cve],
        "affected": [{"package": {"name": name, "ecosystem": ecosystem},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}],
    }


# ---------------------------------------------------------------------------
# 생태계 교차(설계 20 후속 5단계) — OSV PyPI·npm 에 있는 CVE 만 초안, 덮음 표기, CWE 관련 룰
# ---------------------------------------------------------------------------

def test_osv_package_index_maps_cve_to_scope_packages_only(tmp_path: Path) -> None:
    items = [
        _osv_sample(),
        _osv_sample("CVE-2025-11111", "npm", "left-pad"),
        _osv_sample("CVE-2025-22222", "Maven", "org.example:lib"),   # 대상 밖 생태계
        {"id": "GHSA-no-cve", "aliases": [], "affected": [{"package": {"name": "x", "ecosystem": "PyPI"}}]},
    ]
    cache = IntelCache(tmp_path / "c")
    cache.save("osv-vulns", "u", items)
    index = osv_package_index(cache.load("osv-vulns"))
    assert set(index) == {"CVE-2025-99999", "CVE-2025-11111"}
    assert index["CVE-2025-99999"] == {"packages": [("PyPI", "widget-py")], "advisories": ["GHSA-test-0001"]}
    assert index["CVE-2025-11111"]["packages"] == [("npm", "left-pad")]
    assert osv_package_index(None) is None       # 캐시 없음 ≠ 빈 색인


def test_promote_filters_cves_not_in_osv_scope(tmp_path: Path) -> None:
    other = dict(_kev_sample(), cveID="CVE-2025-55555", vendorProject="RouterCo", product="Gateway")
    cache = IntelCache(tmp_path / "c")
    cache.save("cisa-kev", "x", [_kev_sample(), other])
    entry = cache.load("cisa-kev")
    index = {"CVE-2025-99999": {"packages": [("PyPI", "widget-py")], "advisories": ["GHSA-test-0001"]}}
    result = promote_kev_to_rules(entry, tmp_path / "rules", osv_index=index)
    assert result.created == ["INTEL-KEV-CVE-2025-99999"]
    assert result.skipped_out_of_scope == 1
    assert result.scope_checked is True
    assert result.to_dict()["skipped_out_of_scope_count"] == 1
    assert not (tmp_path / "rules" / "INTEL-KEV-CVE-2025-55555.md").exists()


def test_promote_without_index_keeps_legacy_behaviour(tmp_path: Path) -> None:
    other = dict(_kev_sample(), cveID="CVE-2025-55555")
    cache = IntelCache(tmp_path / "c")
    cache.save("cisa-kev", "x", [_kev_sample(), other])
    result = promote_kev_to_rules(cache.load("cisa-kev"), tmp_path / "rules")
    assert len(result.created) == 2 and result.scope_checked is False
    card = (tmp_path / "rules" / "INTEL-KEV-CVE-2025-55555.md").read_text(encoding="utf-8")
    assert "생태계 미확인" in card


def test_render_kev_rule_marks_dependency_coverage_and_related_rules(tmp_path: Path) -> None:
    coverage = {"packages": [("PyPI", "widget-py"), ("npm", "@acme/widget")], "advisories": ["GHSA-test-0001", "PYSEC-2025-1"]}
    related = [("GOV-AUTH-JWT-VERIFY-001", "JWT 서명 검증을 끔", "CWE-287")]
    _, md = render_kev_rule(_kev_sample(), coverage=coverage, related=related)
    (tmp_path / "r.md").write_text(md, encoding="utf-8")
    rule = load_rule(tmp_path / "r.md")
    assert rule.related_baseline == ["GOV-AUTH-JWT-VERIFY-001"]
    assert rule.detection.references[-1] == "OSV: GHSA-test-0001, PYSEC-2025-1 — PyPI: widget-py, npm: @acme/widget"
    assert "## 의존성 검사와의 관계" in md and "**의존성 검사가 덮음**" in md
    assert "- **npm** `@acme/widget`" in md
    assert "## 관련 체커 룰 (같은 CWE)" in md and "`GOV-AUTH-JWT-VERIFY-001` — JWT 서명 검증을 끔 (CWE-287)" in md
    assert "패키지(의존성) 검사가 영향 버전을 직접 가려냅니다" in rule.detection.why_it_matters


def test_render_kev_rule_without_related_rules_says_so(tmp_path: Path) -> None:
    _, md = render_kev_rule(_kev_sample(), coverage={"packages": [("PyPI", "w")], "advisories": ["GHSA-1"]}, related=[])
    assert "같은 CWE 를 보는 승인 탐지 룰이 없습니다" in md
    _, md2 = render_kev_rule(dict(_kev_sample(), cwes=[]), coverage=None, related=[])
    assert "CWE 가 없어 대조하지 못했습니다" in md2
    (tmp_path / "r.md").write_text(md2, encoding="utf-8")
    assert load_rule(tmp_path / "r.md").related_baseline == []


def test_cwe_rule_index_uses_approved_detection_rules_only(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    def write(name: str, *, status: str = "approved", cwe: str = "CWE-287", patterns: str = "['x']", rule_id: str | None = None) -> None:
        rid = rule_id or name
        (rules / f"{name}.md").write_text(
            "---\n"
            f"id: {rid}\ntitle_ko: '{name} 제목'\nstatus: {status}\n"
            "sources:\n  - publisher: P\n    document: D\n"
            f"cwe: ['{cwe}']\nseverity: high\nverified_at: 2026-01-01\n"
            f"detection:\n  patterns: {patterns}\n  category: c\n  why_it_matters: w\n"
            "---\n본문\n", encoding="utf-8")
    write("GOV-A-001")
    write("GOV-B-001", status="proposed")                        # 미승인 — 제외
    write("REF-C-001", patterns="[]")                             # 패턴·엔진 없음(참조 룰) — 제외
    write("INTEL-KEV-CVE-2025-1", rule_id="INTEL-KEV-CVE-2025-1")  # 자동 초안 — 제외
    write("GOV-D-001", cwe="cwe-78")                              # 소문자도 대문자로 색인
    index = cwe_rule_index(rules)
    assert index == {"CWE-287": [("GOV-A-001", "GOV-A-001 제목")], "CWE-78": [("GOV-D-001", "GOV-D-001 제목")]}
    assert cwe_rule_index(tmp_path / "missing") == {}
    related = related_rules_for({"cwes": ["CWE-287", "CWE-78", "CWE-999"]}, index)
    assert related == [("GOV-A-001", "GOV-A-001 제목", "CWE-287"), ("GOV-D-001", "GOV-D-001 제목", "CWE-78")]
    assert related_rules_for({"cwes": ["CWE-287"]}, None) == []


def test_related_rules_capped_and_deduplicated() -> None:
    index = {"CWE-1": [(f"R-{i:02d}", "t") for i in range(10)], "CWE-2": [("R-00", "t"), ("R-99", "t")]}
    related = related_rules_for({"cwes": ["CWE-1", "CWE-2"]}, index)
    assert len(related) == 8 and len({r[0] for r in related}) == 8


def test_prune_out_of_scope_removes_only_proposed_kev_cards_outside_index(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    def write(cve: str, status: str) -> Path:
        p = rules / f"INTEL-KEV-{cve}.md"
        p.write_text(f"---\nid: INTEL-KEV-{cve}\nstatus: {status}\nreview_due: 2099-01-01\n---\n", encoding="utf-8")
        return p
    inside = write("CVE-2025-1", "proposed")
    outside = write("CVE-2025-2", "proposed")
    approved_outside = write("CVE-2025-3", "approved")
    (rules / "GOV-OTHER-001.md").write_text("---\nid: GOV-OTHER-001\nstatus: proposed\n---\n", encoding="utf-8")
    index = {"CVE-2025-1": {"packages": [], "advisories": []}}
    result = prune_out_of_scope_proposed(rules, index)
    assert result["pruned"] == ["INTEL-KEV-CVE-2025-2"] and result["kept"] == 2
    assert inside.exists() and not outside.exists() and approved_outside.exists()
    assert (rules / "GOV-OTHER-001.md").exists()                 # KEV 접두가 아닌 파일은 대상 아님
    # 색인이 None(OSV 캐시 없음)이면 아무것도 지우지 않는다
    outside2 = write("CVE-2025-4", "proposed")
    assert prune_out_of_scope_proposed(rules, None)["pruned_count"] == 0 and outside2.exists()
    assert prune_out_of_scope_proposed(tmp_path / "nope", index)["pruned_count"] == 0


def test_render_kev_rule_produces_valid_loader_input(tmp_path: Path) -> None:
    rule_id, md = render_kev_rule(_kev_sample())
    assert rule_id == "INTEL-KEV-CVE-2025-99999"
    f = tmp_path / f"{rule_id}.md"
    f.write_text(md, encoding="utf-8")
    rule = load_rule(f)
    assert rule.id == rule_id
    assert rule.status.value == "proposed"
    assert rule.source_layer.value == "realtime"
    assert rule.severity.value == "critical"  # ransomware-linked
    assert any("CISA" in s.publisher for s in rule.sources)


def test_render_kev_rule_severity_high_when_no_ransomware() -> None:
    item = _kev_sample()
    item["knownRansomwareCampaignUse"] = "Unknown"
    _, md = render_kev_rule(item)
    assert "severity: high" in md


def test_render_kev_rule_skips_when_no_cve_id() -> None:
    with pytest.raises(ValueError):
        render_kev_rule({"vendorProject": "x"})


def test_promote_creates_files_and_skips_existing(tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "https://example.com", [_kev_sample(), {
        "cveID": "CVE-2026-1111",
        "vendorProject": "Y",
        "product": "Z",
        "vulnerabilityName": "Path traversal",
        "dateAdded": _days_ago(3),
        "knownRansomwareCampaignUse": "Unknown",
    }])
    rules_dir = tmp_path / "rules"
    result = promote_kev_to_rules(entry, rules_dir)
    assert result.created == ["INTEL-KEV-CVE-2025-99999", "INTEL-KEV-CVE-2026-1111"]
    assert (rules_dir / "INTEL-KEV-CVE-2025-99999.md").exists()

    # Second run skips existing files
    result2 = promote_kev_to_rules(entry, rules_dir)
    assert result2.created == []
    assert sorted(result2.skipped_existing) == sorted(result.created)


def test_promote_overwrite_replaces_files(tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "x", [_kev_sample()])
    rules_dir = tmp_path / "rules"
    promote_kev_to_rules(entry, rules_dir)
    # tamper with the file
    p = rules_dir / "INTEL-KEV-CVE-2025-99999.md"
    original = p.read_text(encoding="utf-8")
    p.write_text("changed", encoding="utf-8")
    promote_kev_to_rules(entry, rules_dir, overwrite=True)
    assert p.read_text(encoding="utf-8") == original


def test_promote_rejects_non_kev_cache(tmp_path: Path) -> None:
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("osv-malicious", "x", [])
    with pytest.raises(ValueError):
        promote_kev_to_rules(entry, tmp_path / "rules")


# ---------------------------------------------------------------------------
# 최근 등재 필터 — 카탈로그 전체(2002년~) 백필 방지
# ---------------------------------------------------------------------------

def _kev_item(cve: str, date_added: str | None) -> dict:
    item = {"cveID": cve, "vendorProject": "V", "product": "P",
            "vulnerabilityName": "Test vuln", "knownRansomwareCampaignUse": "Unknown"}
    if date_added is not None:
        item["dateAdded"] = date_added
    return item


def test_promote_filters_out_old_kev_entries(tmp_path: Path) -> None:
    """기본 90일 필터 — 옛 등재분(2002년 등)은 초안으로 만들지 않는다."""
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "x", [
        _kev_item("CVE-2002-0001", "2002-06-13"),      # 백필 대상 — 제외
        _kev_item("CVE-2026-2222", _days_ago(400)),     # 1년 전 — 제외
        _kev_item("CVE-2026-3333", _days_ago(5)),       # 최근 — 포함
    ])
    result = promote_kev_to_rules(entry, tmp_path / "rules")
    assert result.created == ["INTEL-KEV-CVE-2026-3333"]
    assert result.skipped_old == 2


def test_promote_skips_items_without_date_added(tmp_path: Path) -> None:
    """등재일을 검증할 수 없는 항목은 보수적으로 제외한다."""
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "x", [_kev_item("CVE-2026-4444", None)])
    result = promote_kev_to_rules(entry, tmp_path / "rules")
    assert result.created == []
    assert result.skipped_old == 1


def test_promote_since_days_zero_disables_filter(tmp_path: Path) -> None:
    """since_days=0 → 전체 승격(의도적 백필용)."""
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "x", [_kev_item("CVE-2002-0001", "2002-06-13")])
    result = promote_kev_to_rules(entry, tmp_path / "rules", since_days=0)
    assert result.created == ["INTEL-KEV-CVE-2002-0001"]


def test_promote_window_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GVSKB_KEV_PROMOTE_SINCE_DAYS 로 기관 정책에 맞게 기간 조정."""
    monkeypatch.setenv("GVSKB_KEV_PROMOTE_SINCE_DAYS", "500")
    cache = IntelCache(tmp_path / "cache")
    entry = cache.save("cisa-kev", "x", [_kev_item("CVE-2026-2222", _days_ago(400))])
    result = promote_kev_to_rules(entry, tmp_path / "rules")
    assert result.created == ["INTEL-KEV-CVE-2026-2222"]


# ---------------------------------------------------------------------------
# 만료 초안 자동 폐기 — 승인되지 않은 카드는 기한이 지나면 스스로 정리된다
# ---------------------------------------------------------------------------

def _write_proposed(rules_dir: Path, rule_id: str, *, status: str, review_due: str) -> Path:
    rules_dir.mkdir(parents=True, exist_ok=True)
    p = rules_dir / f"{rule_id}.md"
    p.write_text(
        f"---\nid: {rule_id}\nstatus: {status}\nreview_due: {review_due}\n---\nbody\n",
        encoding="utf-8",
    )
    return p


def test_prune_deletes_expired_proposed_only(tmp_path: Path) -> None:
    rules_dir = tmp_path / "proposed"
    expired = _write_proposed(rules_dir, "INTEL-KEV-CVE-1", status="proposed", review_due=_days_ago(1))
    fresh = _write_proposed(rules_dir, "INTEL-KEV-CVE-2", status="proposed",
                            review_due=(date.today() + timedelta(days=30)).isoformat())
    approved = _write_proposed(rules_dir, "INTEL-KEV-CVE-3", status="approved", review_due=_days_ago(9))

    result = prune_expired_proposed(rules_dir)

    assert not expired.exists(), "기한 지난 proposed 초안은 삭제"
    assert fresh.exists(), "기한 남은 초안은 보존"
    assert approved.exists(), "사람이 승격한(approved) 룰은 절대 삭제하지 않는다"
    assert result["pruned_count"] == 1
    assert result["pruned"] == ["INTEL-KEV-CVE-1"]


def test_prune_ignores_non_intel_files_and_missing_due(tmp_path: Path) -> None:
    rules_dir = tmp_path / "proposed"
    manual = rules_dir / "GOV-CUSTOM-001.md"          # 수동 작성 — INTEL- 접두 아님
    rules_dir.mkdir(parents=True)
    manual.write_text("---\nid: GOV-CUSTOM-001\nstatus: proposed\nreview_due: 2000-01-01\n---\n",
                      encoding="utf-8")
    no_due = rules_dir / "INTEL-KEV-CVE-9.md"
    no_due.write_text("---\nid: INTEL-KEV-CVE-9\nstatus: proposed\n---\n", encoding="utf-8")

    result = prune_expired_proposed(rules_dir)

    assert manual.exists(), "자동 생성분(INTEL-)만 폐기 대상"
    assert no_due.exists(), "기한을 못 읽으면 지우지 않는다(보수적)"
    assert result["pruned_count"] == 0


def test_prune_missing_dir_is_noop(tmp_path: Path) -> None:
    result = prune_expired_proposed(tmp_path / "nope")
    assert result == {"pruned_count": 0, "pruned": [], "kept": 0}


# ---------------------------------------------------------------------------
# NVD adapter
# ---------------------------------------------------------------------------

class FakeResp:
    def __init__(self, payload, status_code=200):
        self._p = payload
        self.status_code = status_code

    def json(self):
        return self._p

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http error")


def test_nvd_adapter_normalizes_cve_records() -> None:
    payload = {
        "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
        "vulnerabilities": [
            {"cve": {
                "id": "CVE-2026-12345",
                "published": "2026-05-01T00:00:00",
                "lastModified": "2026-05-30T00:00:00",
                "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "Description here"}],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-89"}]}],
            }},
        ]
    }

    class FakeClient:
        def get(self, url, params=None, headers=None):
            assert url.startswith("https://services.nvd.nist.gov")
            assert "lastModStartDate" in params
            return FakeResp(payload)

    url, items = nvd.fetch_nvd_recent(FakeClient())
    assert url.startswith("https://services.nvd.nist.gov")
    assert items[0]["id"] == "CVE-2026-12345"
    assert items[0]["cvss31_base_score"] == 9.8
    assert items[0]["cwes"] == [{"value": "CWE-89"}]


def test_nvd_adapter_sends_api_key_header_when_env_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NVD_API_KEY", "test-key")
    seen_headers: dict = {}

    class FakeClient:
        def get(self, url, params=None, headers=None):
            seen_headers.update(headers or {})
            return FakeResp({"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
                             "vulnerabilities": []})

    nvd.fetch_nvd_recent(FakeClient())
    assert seen_headers.get("apiKey") == "test-key"


# ---------------------------------------------------------------------------
# EPSS adapter
# ---------------------------------------------------------------------------

def test_epss_adapter_normalizes_records() -> None:
    payload = {
        "status": "OK",
        "data": [
            {"cve": "CVE-2026-11111", "epss": "0.85", "percentile": "0.99", "date": "2026-05-31"},
            {"cve": "CVE-2026-22222", "epss": "0.05", "percentile": "0.50", "date": "2026-05-31"},
        ],
    }

    class FakeClient:
        def get(self, url, params=None, headers=None):
            assert "epss" in url
            assert "days" in params
            return FakeResp(payload)

    url, items = epss.fetch_epss_recent(FakeClient())
    assert url.startswith("https://api.first.org")
    assert items[0]["cve"] == "CVE-2026-11111"
    assert items[0]["epss"] == 0.85


def test_epss_adapter_returns_empty_on_non_ok_status() -> None:
    class FakeClient:
        def get(self, url, params=None, headers=None):
            return FakeResp({"status": "error", "data": []})

    _, items = epss.fetch_epss_recent(FakeClient())
    assert items == []


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------

def test_cli_update_intel_promote_warns_without_kev_cache(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = cli.main([
        "update-intel", "--source", "cisa-kev",
        "--from-cache", "--promote", "--json",
        "--cache-dir", str(tmp_path / "cache"),
        "--rules-dir", str(tmp_path / "rules"),
    ])
    out = capsys.readouterr().out
    payload = json.loads(out)
    statuses = {r["source_id"]: r["status"] for r in payload}
    # cisa-kev cache absent → warn; promote step also warns because cache missing
    assert statuses["cisa-kev"] == "warn"
    assert statuses["promote-kev"] == "warn"
    assert rc == cli.EXIT_FINDINGS_WARN


def test_cli_update_intel_promote_warns_without_osv_cache(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """KEV 캐시만 있고 OSV 캐시가 없으면 생태계 교차를 못 하므로 초안을 만들지 않는다(모르면 침묵)."""
    cache_dir = tmp_path / "cache"
    IntelCache(cache_dir).save("cisa-kev", "x", [_kev_sample()])
    rules_dir = tmp_path / "rules"
    rc = cli.main([
        "update-intel", "--source", "cisa-kev",
        "--from-cache", "--promote", "--json",
        "--cache-dir", str(cache_dir),
        "--rules-dir", str(rules_dir),
    ])
    payload = json.loads(capsys.readouterr().out)
    promote = next(r for r in payload if r["source_id"] == "promote-kev")
    assert promote["status"] == "warn"
    assert "osv-vulns" in promote["error"]
    assert not list(rules_dir.glob("*.md")) if rules_dir.exists() else True
    assert rc == cli.EXIT_FINDINGS_WARN


def test_cli_update_intel_promote_writes_proposed_rules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cache = IntelCache(cache_dir)
    cache.save("cisa-kev", "x", [_kev_sample()])
    cache.save("osv-vulns", "y", [_osv_sample()])
    rules_dir = tmp_path / "rules"

    rc = cli.main([
        "update-intel", "--source", "cisa-kev",
        "--from-cache", "--promote", "--json",
        "--cache-dir", str(cache_dir),
        "--rules-dir", str(rules_dir),
    ])
    out = capsys.readouterr().out
    payload = json.loads(out)
    promote = next(r for r in payload if r["source_id"] == "promote-kev")
    assert promote["status"] == "ok"
    assert promote["delta"] == 1
    assert promote["scope_checked"] is True
    assert promote["pruned_out_of_scope_count"] == 0
    card = (rules_dir / "INTEL-KEV-CVE-2025-99999.md").read_text(encoding="utf-8")
    assert "의존성 검사가 덮음" in card and "PyPI" in card and "widget-py" in card
    assert rc == cli.EXIT_OK

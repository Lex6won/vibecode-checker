"""9회차 P1 — 위협정보 번들 서명 **기본 필수**(0.7.0).

46차(2026-11-02)는 서명을 만들고 검증했지만 "없으면 허용"이 기본이었다. 공식 주소 자동 수신만 강제했고,
수동 반입(`intel-bundle import`·`registry-meta import`)과 공유 폴더 자동 반입은 환경변수를 켠 PC 에서만
서명을 요구했다 — 그 값을 빠뜨린 PC 는 서명 없는 빈 번들을 받아 악성 판정이 사라졌다(2026-11-07 적대적 검증).

여기서 고정하는 것:
1. 서명 없는 번들(빈 번들·축소 번들·평범한 번들)은 **아무 설정이 없을 때 거부**된다 — 수동 반입·공유 폴더·verify 모두.
2. 예외는 `--allow-unsigned`(함수 인자) 와 `GVSKB_INTEL_ALLOW_UNSIGNED=1` 두 가지뿐이고, 공식 주소는 예외도 막는다.
3. 예외로 받은 캐시는 스탬프에 `unsigned_import` 가 남아 intel_state → 게이트(`intel_unsigned` 조건부) → 보고서
   (머리표 「서명 없음」·환경 배너) → doctor(WARN) 까지 같은 말을 한다. 직접 수집본(update-intel)은 표시가 없다.
4. 예외는 '없음'에만 — 모르는 키·틀린 서명은 어떤 예외로도 받지 않는다. 옛 `GVSKB_INTEL_REQUIRE_SIGNATURE=1` 은 허용 변수를 이긴다.
"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from gvskb.cli import EXIT_FINDINGS_WARN, EXIT_OK
from gvskb.deps_check import intel_state
from gvskb.intel import autopull, signing
from gvskb.intel.bundle import MANIFEST_NAME, export_bundle, import_bundle, verify_bundle
from gvskb.intel.cache import IntelCache
from gvskb.intel.signing import SIG_MEMBER, public_key_from_seed, sign_manifest

ESSENTIAL = ("osv-malicious", "osv-vulns", "cisa-kev")
_SEED = bytes(range(1, 33))
_PUB = public_key_from_seed(_SEED)
_KID = "r9-test-key"


def _seed(cache_dir: Path, n_mal: int = 3) -> IntelCache:
    cache = IntelCache(cache_dir)
    cache.save("osv-malicious", "https://example/osv",
               [{"id": f"MAL-{i}", "affected": [{"package": f"evil{i}", "ecosystem": "PyPI"}]} for i in range(n_mal)],
               ecosystems=["PyPI", "npm"])
    cache.save("osv-vulns", "https://example/vulns", [], ecosystems=["PyPI", "npm"])
    cache.save("cisa-kev", "https://example/kev", [])
    return cache


def _unsigned_bundle(tmp_path: Path, name: str = "b.zip", n_mal: int = 3) -> Path:
    src = tmp_path / f"src-{name}"
    _seed(src, n_mal)
    bundle = tmp_path / name
    assert export_bundle(bundle, cache_dir=src)["ok"]
    return bundle


def _signed_bundle(tmp_path: Path, seed: bytes = _SEED, kid: str = _KID, name: str = "s.zip") -> Path:
    src = tmp_path / f"src-{name}"
    _seed(src)
    bundle = tmp_path / name
    assert export_bundle(bundle, cache_dir=src, sign_seed=seed, key_id=kid)["ok"]
    return bundle


@pytest.fixture
def trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(signing, "TRUSTED_PUBLIC_KEYS", {_KID: _PUB.hex()})


# ---------------------------------------------------------------------------
# 1. 기본값 = 거부
# ---------------------------------------------------------------------------

def test_default_policy_is_signature_required() -> None:
    assert signing.signature_required() is True
    assert signing.unsigned_allowed_by_env() is False


def test_unsigned_plain_bundle_rejected_by_default(tmp_path: Path) -> None:
    bundle = _unsigned_bundle(tmp_path)
    dst = tmp_path / "dst"
    res = import_bundle(bundle, cache_dir=dst)
    assert res["ok"] is False and res["signed"] is False
    assert "서명 없는 번들" in res["error"] and "--allow-unsigned" in res["error"]
    assert not dst.exists() or not list(dst.glob("*.json")), "거부면 아무것도 쓰지 않는다"


def test_unsigned_empty_bundle_cannot_wipe_cache_by_default(tmp_path: Path) -> None:
    """핵심 시나리오 — 악성 목록을 비운 서명 없는 번들을 공유 폴더에 놓아도 기본값에서 받지 않는다."""
    cache_dir = tmp_path / "cache"
    _seed(cache_dir, n_mal=50)
    empty = _unsigned_bundle(tmp_path, "empty.zip", n_mal=0)
    res = import_bundle(empty, cache_dir=cache_dir)
    assert res["ok"] is False and "서명 없는 번들" in res["error"]
    assert IntelCache(cache_dir).load("osv-malicious").item_count == 50


def test_unsigned_shrunk_bundle_rejected_by_default_even_with_allow_shrink(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    _seed(cache_dir, n_mal=50)
    small = _unsigned_bundle(tmp_path, "small.zip", n_mal=5)
    res = import_bundle(small, cache_dir=cache_dir, allow_shrink=True)
    assert res["ok"] is False and "서명 없는 번들" in res["error"]
    assert IntelCache(cache_dir).load("osv-malicious").item_count == 50


def test_shared_folder_unsigned_bundle_rejected_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """공유 폴더 자동 반입 — 환경변수를 빠뜨린 PC 도 서명 없는 번들을 받지 않는다(46차의 구멍)."""
    share = tmp_path / "share"
    share.mkdir()
    bundle = _unsigned_bundle(tmp_path)
    (share / "gvskb-intel-bundle.zip").write_bytes(bundle.read_bytes())
    res = autopull._pull_from_dir(share, tmp_path / "cache")
    assert res.ok is False and "서명 없는 번들" in (res.error or "")
    assert not (tmp_path / "cache" / "cisa-kev.json").exists()


def test_verify_follows_the_same_policy(tmp_path: Path) -> None:
    """verify 는 통과했는데 import 는 거부 — 그런 엇갈림이 없다."""
    bundle = _unsigned_bundle(tmp_path)
    assert verify_bundle(bundle)["ok"] is False
    assert verify_bundle(bundle, allow_unsigned=True)["ok"] is True


# ---------------------------------------------------------------------------
# 2. 예외 두 가지 — 그리고 예외가 통하지 않는 곳
# ---------------------------------------------------------------------------

def test_allow_unsigned_argument_accepts_and_marks(tmp_path: Path) -> None:
    bundle = _unsigned_bundle(tmp_path)
    dst = tmp_path / "dst"
    res = import_bundle(bundle, cache_dir=dst, allow_unsigned=True)
    assert res["ok"] is True and res["signed"] is False and res["unsigned_import"] is True
    assert "--allow-unsigned" in res["signature"]
    assert "서명 없는 번들을 반입" in res["warning"]
    cache = IntelCache(dst)
    for sid in ESSENTIAL:
        assert cache.provenance(sid)["unsigned_import"] is True, sid
        assert cache.guard_info(sid)["unsigned_import"] is True, sid
    stamp = json.loads((dst / "cisa-kev.json.verified").read_text(encoding="utf-8"))
    assert stamp["unsigned_import"] is True and "signed_key" not in stamp


def test_allow_unsigned_env_accepts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _unsigned_bundle(tmp_path)
    monkeypatch.setenv(signing.ENV_ALLOW_UNSIGNED, "1")
    assert signing.signature_required() is False
    res = import_bundle(bundle, cache_dir=tmp_path / "dst")
    assert res["ok"] is True and res["unsigned_import"] is True and signing.ENV_ALLOW_UNSIGNED in res["signature"]


def test_legacy_require_env_beats_allow_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """옛 GVSKB_INTEL_REQUIRE_SIGNATURE=1 을 켜 둔 운영 PC 는 누가 허용 변수를 더해도 필수다."""
    bundle = _unsigned_bundle(tmp_path)
    monkeypatch.setenv(signing.ENV_ALLOW_UNSIGNED, "1")
    monkeypatch.setenv(signing.ENV_REQUIRE_SIGNATURE, "1")
    assert signing.signature_required() is True
    res = import_bundle(bundle, cache_dir=tmp_path / "dst")
    assert res["ok"] is False and "서명 없는 번들" in res["error"]


def test_official_url_rejects_unsigned_even_with_every_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    bundle = _unsigned_bundle(tmp_path)
    payload = bundle.read_bytes()

    class _Resp:
        def raise_for_status(self) -> None:
            return None

        def iter_bytes(self):
            yield payload

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            return None

    class _Client:
        def __init__(self, *a, **k) -> None:
            pass

        def stream(self, method: str, url: str) -> _Resp:
            return _Resp()

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            return None

    monkeypatch.setattr(httpx, "Client", _Client)
    monkeypatch.setenv(signing.ENV_ALLOW_UNSIGNED, "1")
    res = autopull._pull_from_url(autopull.DEFAULT_BUNDLE_URL, tmp_path / "cache", timeout=5)
    assert res.ok is False and "공식 배포 주소" in (res.error or "")
    # 함수 인자 예외도 공식 주소(require) 앞에서는 통하지 않는다.
    assert import_bundle(bundle, cache_dir=tmp_path / "c2", require_signature=True, allow_unsigned=True)["ok"] is False


def test_unknown_key_and_bad_signature_are_rejected_regardless_of_exceptions(tmp_path: Path, trusted: None,
                                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """예외는 '서명 없음'에만 — 모르는 키(철회된 키)·틀린 서명은 언제나 위조 의심이다."""
    other_seed = bytes(range(100, 132))
    foreign = _signed_bundle(tmp_path, seed=other_seed, kid="revoked-key", name="foreign.zip")
    monkeypatch.setenv(signing.ENV_ALLOW_UNSIGNED, "1")
    res = import_bundle(foreign, cache_dir=tmp_path / "d1", allow_unsigned=True)
    assert res["ok"] is False and "신뢰 목록에 없는 서명 키" in res["error"]

    good = _signed_bundle(tmp_path)
    forged = tmp_path / "forged.zip"
    with zipfile.ZipFile(good) as zin, zipfile.ZipFile(forged, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == SIG_MEMBER:
                doc = json.loads(data)
                doc["sig"] = ("00" * 64)
                data = json.dumps(doc).encode("utf-8")
            zout.writestr(info.filename, data)
    res = import_bundle(forged, cache_dir=tmp_path / "d2", allow_unsigned=True)
    assert res["ok"] is False and "서명 불일치" in res["error"]

    # 신뢰 키 서명 문서를 **내용이 다른** 서명 없는 번들(악성 1건만)에 옮겨 붙여도 manifest 가 다르니 통하지 않는다.
    unsigned = _unsigned_bundle(tmp_path, "shrunk.zip", n_mal=1)
    grafted = tmp_path / "grafted.zip"
    with zipfile.ZipFile(good) as zgood:
        sig_doc = zgood.read(SIG_MEMBER)
    with zipfile.ZipFile(unsigned) as zin, zipfile.ZipFile(grafted, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info.filename, zin.read(info.filename))
        zout.writestr(SIG_MEMBER, sig_doc)
    res = import_bundle(grafted, cache_dir=tmp_path / "d3", allow_unsigned=True)
    assert res["ok"] is False and "서명 불일치" in res["error"]


def test_signed_bundle_imports_without_marks(tmp_path: Path, trusted: None) -> None:
    bundle = _signed_bundle(tmp_path)
    dst = tmp_path / "dst"
    res = import_bundle(bundle, cache_dir=dst)
    assert res["ok"] is True and res["signed"] is True and res["unsigned_import"] is False and res["key_id"] == _KID
    assert "서명 없는" not in (res.get("warning") or "")
    prov = IntelCache(dst).provenance("osv-malicious")
    assert prov == {"signed_key": _KID, "unsigned_import": False, "imported_at": prov["imported_at"]}
    assert prov["imported_at"]


def test_manual_signature_doc_with_matching_trusted_key_is_fine(tmp_path: Path, trusted: None) -> None:
    """서명 도우미로 직접 만든 문서도 같은 규칙 — key_id 가 목록과 같으면 통과(회귀 보호)."""
    src = tmp_path / "src"
    _seed(src)
    bundle = tmp_path / "b.zip"
    assert export_bundle(bundle, cache_dir=src)["ok"]
    with zipfile.ZipFile(bundle) as zin:
        manifest_bytes = zin.read(MANIFEST_NAME)
        members = {i.filename: zin.read(i.filename) for i in zin.infolist()}
    signed = tmp_path / "signed.zip"
    with zipfile.ZipFile(signed, "w") as zout:
        for name, data in members.items():
            zout.writestr(name, data)
        zout.writestr(SIG_MEMBER, json.dumps(sign_manifest(manifest_bytes, _SEED, key_id=_KID)))
    assert import_bundle(signed, cache_dir=tmp_path / "dst")["ok"] is True


# ---------------------------------------------------------------------------
# 3. 표시 — intel_state → 게이트 → 보고서 → doctor
# ---------------------------------------------------------------------------

def _project(tmp_path: Path) -> Path:
    src = tmp_path / "proj"
    src.mkdir()
    (src / "app.py").write_text("total = 1\n", encoding="utf-8")
    (src / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return src


def _scan(src: Path, out: Path) -> tuple[int, dict]:
    from gvskb import cli

    rc = cli.main(["scan", str(src), "--format", "json", "-o", str(out)])
    return rc, json.loads(out.read_text(encoding="utf-8"))


def test_unsigned_import_flows_into_state_gate_report_and_doctor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("GVSKB_INTEL_MAX_AGE_DAYS", "3650")
    # 빈 목록 번들(= 알려진 악성·취약 없음)을 서명 없이, 명시 예외로 반입한다.
    src_cache = tmp_path / "src-cache"
    cache = IntelCache(src_cache)
    for sid in ESSENTIAL:
        cache.save(sid, f"https://example/{sid}", [], ecosystems=["PyPI", "npm"])
    bundle = tmp_path / "b.zip"
    assert export_bundle(bundle, cache_dir=src_cache)["ok"]
    assert import_bundle(bundle, cache_dir=cache_dir, allow_unsigned=True)["ok"]

    state = intel_state(cache_dir)
    assert state["state"] == "ok" and set(state["unsigned"]) == set(ESSENTIAL)
    assert all(state["sources"][sid]["unsigned_import"] is True for sid in ESSENTIAL)

    rc, data = _scan(_project(tmp_path), tmp_path / "r.json")
    gate = data["gate"]
    assert rc == EXIT_FINDINGS_WARN and gate["verdict"] == "conditional", gate["reason"]
    assert "intel_unsigned" in gate["conditional_criteria"]
    assert "서명 없는 위협정보" in gate["reason"] and "서명 없는 번들에서 받은 위협정보" in gate["reason"]
    assert set(data["dependency_check"]["intel"]["unsigned"]) == set(ESSENTIAL)

    from gvskb.report import render_markdown
    from gvskb.schema import ScanReport

    report = ScanReport.model_validate(data)
    md = render_markdown(report)
    assert "서명 없음" in md and "서명 없는 위협정보" in md and "intel-bundle import" in md

    from gvskb.diagnostics import check_intel_cache, intel_summary

    checks = {c["name"]: c for c in check_intel_cache()}
    for sid in ESSENTIAL:
        assert checks[f"Intel cache: {sid}"]["status"] == "warn"
        assert "서명 없는 번들에서 반입" in checks[f"Intel cache: {sid}"]["note"]
    assert checks["Intel bundle signature"]["status"] == "ok"
    assert "required (default)" in checks["Intel bundle signature"]["value"]
    summary = intel_summary()
    assert set(summary["unsigned"]) == set(ESSENTIAL)
    assert summary["signature"]["required"] is True and summary["signature"]["unsigned_allowed"] is False


def test_signed_import_and_direct_collection_are_not_marked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            trusted: None) -> None:
    """정탐만 늘어야 한다 — 서명 번들·직접 수집본은 조건부 사유를 받지 않는다."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("GVSKB_INTEL_MAX_AGE_DAYS", "3650")
    src_cache = tmp_path / "src-cache"
    cache = IntelCache(src_cache)
    for sid in ESSENTIAL:
        cache.save(sid, f"https://example/{sid}", [], ecosystems=["PyPI", "npm"])
    bundle = tmp_path / "s.zip"
    assert export_bundle(bundle, cache_dir=src_cache, sign_seed=_SEED, key_id=_KID)["ok"]
    assert import_bundle(bundle, cache_dir=cache_dir)["ok"]
    assert intel_state(cache_dir)["unsigned"] == []
    rc, data = _scan(_project(tmp_path), tmp_path / "r.json")
    assert rc == EXIT_OK and data["gate"]["verdict"] == "approved", data["gate"]["reason"]
    assert "intel_unsigned" not in data["gate"]["conditional_criteria"]

    # 직접 수집본(update-intel 이 이 PC 에 쓴 것)은 번들 출처 문제가 없다.
    direct = tmp_path / "direct"
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(direct))
    dc = IntelCache(direct)
    for sid in ESSENTIAL:
        dc.save(sid, f"https://example/{sid}", [], ecosystems=["PyPI", "npm"])
    assert intel_state(direct)["unsigned"] == []
    (tmp_path / "second").mkdir()
    rc, data = _scan(_project(tmp_path / "second"), tmp_path / "r2.json")
    assert rc == EXIT_OK and "intel_unsigned" not in data["gate"]["conditional_criteria"]

    from gvskb.diagnostics import check_intel_cache

    checks = {c["name"]: c for c in check_intel_cache()}
    assert all(checks[f"Intel cache: {sid}"]["status"] == "ok" for sid in ESSENTIAL)


def test_unsigned_mark_survives_restamp_after_copy(tmp_path: Path) -> None:
    """백업 복원·복사로 파일 시각만 바뀌어도(내용 해시 같음) 표시를 이어받는다 — 잃으면 다음 검사가 깨끗한 척한다."""
    import os
    import time

    bundle = _unsigned_bundle(tmp_path)
    dst = tmp_path / "dst"
    assert import_bundle(bundle, cache_dir=dst, allow_unsigned=True)["ok"]
    p = dst / "osv-malicious.json"
    later = time.time() + 120
    os.utime(p, (later, later))
    cache = IntelCache(dst)
    assert cache.provenance("osv-malicious")["unsigned_import"] is False, "어긋난 스탬프는 단정하지 않는다"
    assert cache.load("osv-malicious") is not None   # 재검증 + 스탬프 재작성
    assert cache.provenance("osv-malicious")["unsigned_import"] is True


def test_allow_unsigned_env_is_a_doctor_warning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GVSKB_CACHE_DIR", str(tmp_path / "empty"))
    monkeypatch.setenv(signing.ENV_ALLOW_UNSIGNED, "1")
    from gvskb.diagnostics import check_intel_cache, intel_summary

    checks = {c["name"]: c for c in check_intel_cache()}
    assert checks["Intel bundle signature"]["status"] == "warn"
    assert signing.ENV_ALLOW_UNSIGNED in checks["Intel bundle signature"]["note"]
    assert intel_summary()["signature"]["unsigned_allowed"] is True


# ---------------------------------------------------------------------------
# 4. CLI
# ---------------------------------------------------------------------------

def test_cli_import_rejects_unsigned_and_accepts_with_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gvskb import cli

    bundle = _unsigned_bundle(tmp_path)
    dst = tmp_path / "dst"
    rc = cli.main(["intel-bundle", "import", str(bundle), "--cache-dir", str(dst)])
    err = capsys.readouterr().err
    assert rc == EXIT_FINDINGS_WARN and "서명 없는 번들" in err and "--allow-unsigned" in err
    assert not list(dst.glob("*.json")) if dst.exists() else True

    rc = cli.main(["intel-bundle", "verify", str(bundle)])
    assert rc == EXIT_FINDINGS_WARN

    rc = cli.main(["intel-bundle", "import", str(bundle), "--cache-dir", str(dst), "--allow-unsigned", "--json"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK
    payload = json.loads(out)
    assert payload["ok"] is True and payload["unsigned_import"] is True

    rc = cli.main(["intel-bundle", "import", str(bundle), "--cache-dir", str(tmp_path / "dst2"), "--allow-unsigned"])
    out = capsys.readouterr().out
    assert rc == EXIT_OK and "명시 예외로 반입" in out and "서명 없는 위협정보" in out


def test_cli_registry_meta_has_allow_unsigned_flag() -> None:
    from gvskb.cli import build_parser

    ns = build_parser().parse_args(["registry-meta", "import", "x.zip", "--allow-unsigned"])
    assert ns.allow_unsigned is True
    ns = build_parser().parse_args(["intel-bundle", "import", "x.zip"])
    assert ns.allow_unsigned is False

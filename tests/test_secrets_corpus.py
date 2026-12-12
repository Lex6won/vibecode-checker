"""공급자 토큰 형식 룰 + 비밀값 말뭉치(m_secrets_2026) — 설계 20 후속 4단계(2026-12-12).

낱말형 룰(GOV-SECRET-APIKEY-001)은 `api_key = "…"` 처럼 이름이 있어야 보고, 벤더 접두사 10종만 값으로 봤다.
공급자가 발급하는 토큰은 접두·길이가 정해져 있어 **값만으로** 식별되므로, gitleaks 기본 룰 설정(v8.30.1)의 정규식과
대조한 50여 형식을 GOV-SECRET-PROVIDER-TOKEN-001 로 더한다. 겹치는 형식은 넣지 않고(같은 줄 2건 방지), 같은 줄에
두 룰이 걸리면 dedup_group 으로 하나로 합친다. 자리표시자·형식 설명·정규식 리터럴은 제외한다.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
import yaml

from gvskb.loader import load_all_rules
from gvskb.scanner import scan_code
from gvskb.sources import by_key

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "rules"
CORPUS = REPO / "eval_corpus" / "projects" / "m_secrets_2026"
PROV, APIKEY = "GOV-SECRET-PROVIDER-TOKEN-001", "GOV-SECRET-APIKEY-001"


def _rule(rule_id: str):
    return next(r for r in load_all_rules(RULES) if r.id == rule_id)


def _hits(code: str, filename: str = "a.py") -> dict[str, set[str]]:
    """{대표 룰: {병합된 룰…}} — dedup 으로 합쳐진 쪽도 같은 발견이다."""
    return {f.rule_id: set(f.also_matched or []) for f in scan_code(code, filename=filename).findings}


def _seen(code: str, filename: str = "a.py") -> set[str]:
    out: set[str] = set()
    for rep, also in _hits(code, filename).items():
        out |= {rep, *also}
    return out


# ── 값만으로 식별되는 자리(변수 이름 없음) ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("code,filename", [
    ('headers = {"Authorization": "Bearer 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"}', "a.py"),
    ('fetch(u, { headers: { Authorization: "Bearer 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" } });', "a.ts"),
    ('PPLX_API_KEY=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', ".env"),
    ('  GITLAB_DEPLOY: gldt-Ab3dEf6hIj9kLmN0pQrS2', "deploy.yml"),
    ('{"postman": "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01"}', "config.json"),
    ('url = "https://hooks.slack.com/services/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"', "a.py"),
    ('const k = "ASIAQ7XYZ2ABCDEFGHIJ";', "a.js"),
])
def test_provider_token_detected_without_keyword(code: str, filename: str) -> None:
    assert PROV in _seen(code, filename)


def test_provider_rule_is_warn_likely() -> None:
    r = _rule(PROV)
    assert r.decision_default.value == "warn" and r.detection.confidence == "likely"


# ── 낱말형 룰과 한 묶음 ────────────────────────────────────────────────────────────────────────────────

def test_same_line_merges_with_apikey_rule() -> None:
    hits = _hits('HF_TOKEN = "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"')
    secret = {k: v for k, v in hits.items() if k.startswith("GOV-SECRET-")}
    assert len(secret) == 1, secret
    rep, also = next(iter(secret.items()))
    assert {rep, *also} >= {PROV, APIKEY}


def test_no_pattern_overlap_with_apikey_vendor_prefixes() -> None:
    """APIKEY 룰이 이미 보는 접두사는 PROVIDER 패턴이 다시 맞지 않아야 한다(같은 줄 2건 방지)."""
    pats = [re.compile(p) for p in _rule(PROV).detection.patterns]
    already = ["sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90", "sk_live_Ab12Cd34Ef56Gh78Ij90",
               "AKIAQ7XYZ2ABCDEFGHIJ", "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78",
               "github_pat_" + "A1" * 32, "glpat-Ab12Cd34Ef56Gh78Ij90", "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
               "npm_" + "Ab12" * 9, "dop_v1_" + "ab12" * 16, "SG.Ab12Cd34Ef56Gh78Ij90Kl.Ab12Cd34Ef56Gh78Ij90Kl"]
    for v in already:
        assert not any(p.search(f'x = "{v}"') for p in pats), v


# ── 자리표시자·형식 설명·정규식은 값이 아니다 ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("code,filename", [
    ('ANTHROPIC_API_KEY = "sk-ant-api03-' + "X" * 93 + 'AA"', "a.py"),
    ('SLACK_WEBHOOK = "https://hooks.slack.com/services/<team>/<channel>/<token>"', "a.py"),
    ('HF_TOKEN = "${HF_TOKEN}"', "a.py"),
    ('# 예: hf_ 로 시작하는 34자 토큰', "a.py"),
    ('TOKEN_RE = re.compile(r"hf_[A-Za-z]{34}")', "a.py"),
    ('region = "ASIA-PACIFIC-1"; tag = "hf_small"; sku = "SK000123"', "a.py"),
    ('digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"', "a.py"),
    ('- Postman 키 형식: PMAK-xxxxxxxxxxxxxxxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', "README.md"),
    ('const token = process.env.HF_TOKEN; const h = { Authorization: `Bearer ${token}` };', "a.ts"),
])
def test_provider_token_quiet_on_placeholders(code: str, filename: str) -> None:
    assert PROV not in _seen(code, filename)


def test_apikey_rule_skips_x_filled_vendor_prefix_placeholder() -> None:
    """접두사 패턴은 값만 보므로 `sk-ant-api03-XXXX…` 형식 설명이 치명·차단으로 올라왔다 — X 8개 이상은 자리표시자."""
    assert APIKEY not in _seen('ANTHROPIC_API_KEY = "sk-ant-api03-' + "X" * 93 + 'AA"')
    assert APIKEY in _seen('GITHUB_TOKEN = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"')


# ── 출처: gitleaks 룰 ID 를 적고, 등록부에 있다 ──────────────────────────────────────────────────────────

def test_sources_cite_gitleaks_rule_ids() -> None:
    r = _rule(PROV)
    gl = [s for s in r.sources if s.publisher == "gitleaks"]
    assert len(gl) == 1 and by_key(RULES)["gitleaks-default-config"].kind == "공식문서"
    ids = [x.strip() for x in (gl[0].item or "").split("·")]
    assert len(ids) >= 40 and all(re.fullmatch(r"[a-z0-9][a-z0-9-]+", x) for x in ids), ids[:5]


# ── 말뭉치 ──────────────────────────────────────────────────────────────────────────────────────────

def test_manifest_points_at_existing_files() -> None:
    m = yaml.safe_load((CORPUS / "manifest.yaml").read_text(encoding="utf-8"))
    ids = [c["id"] for c in m["cases"]]
    assert len(ids) == len(set(ids)) >= 17
    for c in m["cases"]:
        assert (CORPUS / c["root"] / c["file"]).is_file(), c["id"]
    for root in m["negative_roots"]:
        assert (CORPUS / root).is_dir()


def test_secrets_corpus_scores_clean() -> None:
    sys.path.insert(0, str(REPO / "scripts"))
    import run_holdout

    out = run_holdout.run("m_secrets_2026")
    c = out["counts"]
    assert c["miss"] == 0 and c["news"] == 0 and out["false_positives"] == [], out
    assert out["recall"] == "17/17"

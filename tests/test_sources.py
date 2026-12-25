"""설계 20(2026-12-12) 1단계 — 출처 등록부(`rules/SOURCES.yaml`) · 출처 표기 정규화 · 카탈로그 6절(기준 ↔ 조항 ↔ 룰).

원칙: 룰 머리말 `sources:` 는 등록부의 정본 이름과 글자 그대로 같다. 어긋나면 normalize --check 가 1, validate-rules 가 WARN,
이 시험이 실패. 출처 표기는 룰셋 잠금 요약에 들어가지 않으므로 정규화는 판정·잠금을 바꾸지 않는다.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from gvskb import catalog, sources
from gvskb.loader import load_all_rules

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "rules"
PY = sys.executable


def test_registry_loads_with_unique_keys_and_valid_kinds() -> None:
    entries = sources.registry(RULES)
    assert len(entries) >= 40
    keys = [e.key for e in entries]
    assert len(keys) == len(set(keys)), "등록부 key 중복"
    pairs = [(e.publisher, e.document) for e in entries]
    assert len(pairs) == len(set(pairs)), "발행처·문서 쌍 중복"
    kinds = {e.kind for e in entries}
    assert kinds <= set(catalog._KIND_ORDER), kinds - set(catalog._KIND_ORDER)
    for e in entries:
        if e.items_dir:
            assert (RULES / e.items_dir).is_dir(), (e.key, e.items_dir)


def test_every_rule_source_is_registered_and_canonical() -> None:
    rules = load_all_rules(RULES)
    assert rules
    bad: list[tuple[str, str, str]] = []
    for r in rules:
        for pub, doc in sources.unregistered_sources(RULES, list(r.sources)):
            bad.append((r.id, pub, doc))
    assert not bad, bad[:10]


def test_rule_files_are_already_normalized() -> None:
    """normalize_sources.py --check 와 같은 뜻: 다시 써도 바뀌는 항목이 없다."""
    changed: list[str] = []
    unknown: list[str] = []
    for md in sorted(RULES.rglob("*.md")):
        if md.name.upper() in {"README.MD", "CHANGELOG.MD", "CATALOG.MD"}:
            continue
        text = md.read_bytes().decode("utf-8")
        new, n, unk = sources.rewrite_frontmatter(RULES, text)
        if n or new != text:
            changed.append(md.relative_to(RULES).as_posix())
        if unk:
            unknown.append(md.relative_to(RULES).as_posix())
    assert not changed, changed[:10]
    assert not unknown, unknown[:10]


def test_rewrite_handles_zero_indent_items_and_keeps_other_keys(tmp_path: Path) -> None:
    text = (
        "---\n"
        "id: X-001\n"
        "sources:\n"
        "- publisher: 국정원\n"
        "  document: 국가·공공기관 AI보안 가이드북\n"
        "  version: '2025.12'\n"
        "  item: M02\n"
        "# 주석은 남는다\n"
        "cwe:\n"
        "- CWE-494\n"
        "---\n"
        "본문\n"
    )
    new, changed, unknown = sources.rewrite_frontmatter(RULES, text)
    assert changed == 1 and not unknown
    assert "  - publisher: 국가정보원\n    document: 국가·공공기관 AI보안 가이드북\n" in new
    assert "# 주석은 남는다\ncwe:\n- CWE-494\n---\n본문\n" in new
    again, n2, _ = sources.rewrite_frontmatter(RULES, new)
    assert n2 == 0 and again == new


def test_rewrite_preserves_crlf() -> None:
    text = "---\r\nid: X\r\nsources:\r\n  - publisher: KISA\r\n    document: Python 시큐어코딩 가이드(2023년 개정본)\r\n---\r\nbody\r\n"
    new, changed, _ = sources.rewrite_frontmatter(RULES, text)
    assert changed == 1
    assert "\n" not in new.replace("\r\n", "")
    assert "    version: 2023년 개정본\r\n" in new


def test_resolve_aliases_fold_variants_to_canonical() -> None:
    e = sources.resolve(RULES, "한국인터넷진흥원", "Python 시큐어코딩 가이드")
    assert e is not None and e.key == "kisa-python-secure-coding"
    norm = sources.normalize(RULES, {"publisher": "KISA", "document": "Python 시큐어코딩 가이드(2023년 개정본)", "item": "제2장"})
    assert norm is not None and len(norm) == 1
    assert norm[0]["publisher"] == "한국인터넷진흥원" and norm[0]["version"] == "2023년 개정본" and norm[0]["item"] == "제2장"
    assert sources.normalize(RULES, {"publisher": "없는곳", "document": "없는 문서"}) is None


def test_standards_rows_count_items_per_folder() -> None:
    rows = catalog.build_rows(RULES)
    std = {s["key"]: s for s in catalog.standards_rows(RULES, rows)}
    mois = std["mois-sw-dev-guide"]
    assert mois["items_total"] == 50 and mois["items_covered"] >= 49
    assert set(mois["items_uncovered"]) <= {"MOIS-49-CODE-04"}
    nis = std["nis-ai-security-guidebook"]
    assert nis["items_total"] == 45 and 0 < nis["items_covered"] < 45
    assert nis["items_covered"] + len(nis["items_uncovered"]) == 45
    assert std["owasp-llm-top10-2025"]["items_total"] is None
    llm = std["owasp-llm-top10-2026"]
    assert llm["items_total"] == 10, "폴더에 섞인 탐지 룰은 조항으로 세지 않는다"
    for key, n in (("kisa-python-secure-coding", 45), ("kisa-javascript-secure-coding", 36)):
        assert std[key]["items_total"] == n and std[key]["items_covered"] == n, key
    # 인용 룰은 승인 룰만, 탐지/참조로 갈린다
    assert len(mois["rules_ref"]) == 50 and len(mois["rules_detect"]) > 0
    assert std["cisa-kev"]["rules_detect"] == [] and std["cisa-kev"]["rules_ref"] == []  # 초안은 승인 전


def test_catalog_renders_standards_section_and_json() -> None:
    rows = catalog.build_rows(RULES)
    std = catalog.standards_rows(RULES, rows)
    md = catalog.render_markdown(rows, standards=std)
    assert "## 6. 기준 ↔ 룰" in md
    assert "| 한국인터넷진흥원 「Python 시큐어코딩 가이드」 | 2023년 개정본 |" in md
    assert "자동 탐지가 닿지 않는 조항" in md and "`NIS-AI-" in md
    assert "공식 문서·사고 사례·기관 내부 근거" in md
    data = json.loads(catalog.render_json(rows, standards=std))
    assert "standards" in data and any(s["key"] == "mois-sw-dev-guide" for s in data["standards"])


def test_normalize_script_check_passes() -> None:
    r = subprocess.run([PY, str(REPO / "scripts" / "normalize_sources.py"), "--check"],
                       capture_output=True, text=True, encoding="utf-8", cwd=str(REPO),
                       env={**os.environ, "PYTHONPATH": str(REPO / "src"), "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stdout + r.stderr


# ── 후속 2단계: 최신판 확인(checked_at) · 후속 판(superseded_by) · 검토 기한 갱신 스크립트 ──────────────────────────


def test_registry_checked_at_and_superseded_by_are_parsed() -> None:
    reg = sources.by_key(RULES)
    assert reg["mois-sw-dev-guide"].checked_at is not None
    llm25 = reg["owasp-llm-top10-2025"]
    assert llm25.superseded_by == "owasp-llm-top10-2026" and "owasp-llm-top10-2026" in reg
    for e in reg.values():
        if e.superseded_by:
            assert e.superseded_by in reg, e.key


def _old_llm_rules(tmp_path: Path) -> Path:
    """후속 판으로 이관한 뒤에도 과거 자료를 읽었을 때의 경고와 보류를 검증한다."""
    import re
    import shutil
    folder = tmp_path / "rules"
    shutil.copytree(RULES, folder)
    for relative in ("owasp-llm-2025/LLM01_prompt_injection.md", "scanner-builtin/GOV-LLM-OUTPUT-HANDLING-001.md"):
        path = folder / relative
        text = path.read_text(encoding="utf-8")
        text = text.replace("Applications 2026", "Applications 2025").replace("version: '2026'", "version: '2025'")
        text = text.replace('version: "2026"', 'version: "2025"').replace("item: LLM10", "item: LLM05")
        text = re.sub(r"(?m)^review_due: .*", "review_due: 2026-11-30", text)
        path.write_text(text, encoding="utf-8")
    return folder


def test_llm_stable_ids_follow_2026_edition():
    rules = {r.id: r for r in load_all_rules(RULES)}
    mapping = [1, 2, 4, 5, 10, 3, 8, 9, 7, 6]
    expected = {f"OWASP-LLM-2025-{i:02}": n for i, n in enumerate(mapping, 1)}
    expected.update({"GOV-LLM-OUTPUT-HANDLING-001": 10, "GOV-LLM-PII-PROMPT-001": 2,
                     "GOV-LLM-PROMPT-INJECTION-001": 1})
    for rule_id, number in expected.items():
        reference = next(s for s in rules[rule_id].sources if s.publisher == "OWASP")
        assert reference.document == "OWASP Top 10 for LLM Applications 2026"
        assert str(reference.version) == "2026"
        assert reference.item.split()[0] == f"LLM{number:02}"


def test_validate_warns_source_superseded_for_rules_citing_old_edition(tmp_path: Path) -> None:
    from gvskb.validation import validate_rules_dir
    report = validate_rules_dir(_old_llm_rules(tmp_path))
    sup = [i for i in report["issues"] if i["code"] == "source-superseded"]
    assert sup, "2025판 인용 룰에 후속 판 경고가 나야 한다"
    assert all(i["status"] == "warn" for i in sup)
    assert {i["rule_id"] for i in sup} >= {"OWASP-LLM-2025-01", "GOV-LLM-OUTPUT-HANDLING-001"}
    assert not [i for i in report["issues"] if i["status"] == "error"]


def test_review_rules_classification_blocks_superseded_and_unchecked(tmp_path: Path) -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location("review_rules", REPO / "scripts" / "review_rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    from datetime import date
    ok, hold = mod.classify(_old_llm_rules(tmp_path), date(2026, 12, 19))
    ok_ids = {r.id for r, _ in ok}
    held = {r.id: reason for reason, items in hold.items() for r, _ in items}
    # 2025판 인용 룰은 기한을 늘리지 않는다
    assert "OWASP-LLM-2025-01" in held and "후속 판" in held["OWASP-LLM-2025-01"]
    assert "OWASP-LLM-2025-01" not in ok_ids
    # 확인 안 된 기준(nist-ssdf 등)만 인용하면 보류
    for rid, reason in held.items():
        assert rid not in ok_ids, rid
    # 갱신 가능 룰은 전부 승인 룰이고 인용 기준의 checked_at 이 있다
    reg = sources.by_key(RULES)
    for r, keys in ok:
        assert keys and all(reg[k].checked_at is not None and not reg[k].superseded_by for k in keys), r.id


def test_review_rules_rewrites_only_the_two_date_lines() -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location("review_rules", REPO / "scripts" / "review_rules.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    from datetime import date
    text = "---\r\nid: X\r\nverified_at: 2026-05-31\r\nreview_due: 2026-11-30\r\nseverity: high\r\n---\r\nbody verified_at: no\r\n"
    new = mod._rewrite_dates(text, date(2026, 12, 12), date(2027, 6, 12))
    assert new == "---\r\nid: X\r\nverified_at: 2026-12-12\r\nreview_due: 2027-06-12\r\nseverity: high\r\n---\r\nbody verified_at: no\r\n"
    assert mod._rewrite_dates("---\r\nid: X\r\n---\r\n", date(2026, 12, 12), date(2027, 6, 12)) is None

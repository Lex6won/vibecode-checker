"""점검 카탈로그 — "어떤 룰을 어느 엔진이 어떤 깊이로 점검하고, 무엇이 그것을 검증하나"를 한 표로.

룰 머리말(``rules/*.md``)과 엔진 등록부(``gvskb.engines``)에서 **생성**한다. 손으로 쓰는 문서가 아니라서
룰·엔진을 고치면 표도 따라 바뀌고, ``gvskb catalog --check`` 가 저장소의 ``rules/CATALOG.md`` 가 낡았는지 잡는다
(RULESET.lock 과 같은 방식). 설계 21(2026-12-12) 1단계.

열의 뜻
- 엔진: 머리말 ``engines:`` 선언 + 등록부 추론(패턴이 있으면 regex). 둘이 어긋나면 validate-rules 가 ERROR.
- 깊이: 패턴 · 구조 · 흐름 · 문자 · 맥락(``gvskb.engines`` 참고)
- 범위: 코드 = 코드 조각으로 재현 · 프로젝트 = 파일 이름·구성 맥락 필요
- 검증: ``tests:`` 선언 파일, 없으면 예시(positive/negative)로 자동 시험되는지, 정답표(eval_corpus) 사례 수
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from . import engines as _eng
from .loader import load_all_rules
from .schema import Rule

CATALOG_FILENAME = "CATALOG.md"
_DOC_LAYERS = ("mois-49", "nis-ai", "owasp-llm-2025", "owasp-agentic-2026", "owasp-aitg-v1")


def _rel_dir(rule_path: Path, rules_dir: Path) -> str:
    return rule_path.parent.relative_to(rules_dir).as_posix()


def _rule_paths(rules_dir: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for p in rules_dir.rglob("*.md"):
        if p.name.upper() in {"README.MD", "CHANGELOG.MD", "INDEX.MD", "NOTICE.MD", CATALOG_FILENAME.upper()}:
            continue
        rid = _read_id(p)
        out[rid or p.stem] = p
    return out


_ID_RE = re.compile(r"^id:\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*$", re.M)


def _read_id(p: Path) -> str | None:
    """머리말 `id:` 를 읽는다(파일명과 id 가 다른 참조 룰 — 예 `API-01_*.md` → MOIS-49-API-01 — 를 위해)."""
    try:
        head = p.read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError:
        return None
    m = _ID_RE.search(head)
    return m.group(1) if m else None


_CASE_RULE_RE = re.compile(r"\brule:\s*([A-Z][A-Z0-9-]+)|expected_rule_ids:\s*\[([^\]]*)\]")


def corpus_case_counts(corpus_dir: Path | None) -> Counter:
    """정답표(eval_corpus/**/manifest.yaml)에서 룰별 사례 수. 폴더가 없으면 빈 카운터(설치본에는 말뭉치가 없다)."""
    c: Counter = Counter()
    if not corpus_dir or not corpus_dir.is_dir():
        return c
    for mf in sorted(corpus_dir.rglob("manifest.yaml")):
        for line in mf.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.lstrip().startswith("- {"):
                continue
            for m in _CASE_RULE_RE.finditer(line):
                if m.group(1):
                    c[m.group(1)] += 1
                elif m.group(2):
                    for rid in re.findall(r"[A-Z][A-Z0-9-]+", m.group(2)):
                        c[rid] += 1
    return c


def build_rows(rules_dir: Path, *, corpus_dir: Path | None = None) -> list[dict]:
    rules: list[Rule] = load_all_rules(rules_dir)
    paths = _rule_paths(rules_dir)
    cases = corpus_case_counts(corpus_dir)
    project_ids = _eng.project_scope_rule_ids()
    rows: list[dict] = []
    for r in rules:
        has_pat = bool(r.detection and r.detection.patterns)
        inferred = _eng.engines_for_rule(r.id, has_pat)
        declared = tuple(r.engines or ())
        names = tuple(dict.fromkeys((*declared, *inferred)))
        kind = "참조" if r.detection is None else ("탐지" if names else "침묵")
        p = paths.get(r.id)
        rows.append({
            "id": r.id,
            "dir": _rel_dir(p, rules_dir) if p else "",
            "title": r.title_ko,
            "status": r.status.value,
            "kind": kind,
            "severity": r.severity.value,
            "decision": r.decision_default.value if r.decision_default else "",
            "confidence": (r.detection.confidence.value if r.detection and getattr(r.detection, "confidence", None)
                           and hasattr(r.detection.confidence, "value") else (str(r.detection.confidence) if r.detection and r.detection.confidence else "")),
            "languages": list(r.languages or []),
            "engines": list(names),
            "engines_declared": list(declared),
            "depth": list(_eng.depth_of(names)),
            "scope": "프로젝트" if r.id in project_ids else ("코드" if names else ""),
            "sources": sorted({s.publisher for s in r.sources}),
            "cwe": list(r.cwe or []),
            "tests": list(r.tests or []),
            "examples": (len(r.examples.positive), len(r.examples.negative)) if r.examples else (0, 0),
            "corpus_cases": cases.get(r.id, 0),
        })
    rows.sort(key=lambda x: (x["dir"], x["id"]))
    return rows


def _md_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(rows: list[dict], *, ruleset_version: str | None = None, standards: list[dict] | None = None) -> str:
    engines = _eng.registry()
    approved = [x for x in rows if x["status"] == "approved"]
    detect = [x for x in approved if x["kind"] == "탐지"]
    ref = [x for x in approved if x["kind"] == "참조"]
    drafts = [x for x in rows if x["status"] != "approved"]
    by_engine: Counter = Counter()
    for x in detect:
        for e in x["engines"]:
            by_engine[e] += 1
    out: list[str] = []
    out.append("# 점검 카탈로그 — 어떤 룰을 어느 엔진이 어떻게 점검하나")
    out.append("")
    out.append("> 이 파일은 `gvskb catalog --out rules/CATALOG.md` 가 룰 머리말과 엔진 등록부(`src/gvskb/engines.py`)에서 **생성**합니다. "
               "손으로 고치지 마세요. 낡았는지는 `gvskb catalog --check` 와 시험이 잡습니다.")
    if ruleset_version:
        out.append(f">\n> 룰셋 {ruleset_version}")
    out.append("")
    out.append(f"승인 룰 **{len(approved)}** = 탐지 {len(detect)} + 참조 {len(ref)} · 초안(판정에 안 쓰임) {len(drafts)}")
    out.append("")
    out.append("## 1. 엔진 — 점검 방식")
    out.append("")
    out.append("| 엔진 | 깊이 | 범위 | 계층 | 언어 | 발행 룰 | 실행 자리 | 코드 | 하는 일 |")
    out.append("|---|---|---|---|---|---|---|---|---|")
    for e in engines:
        n = by_engine.get(e.name, 0)
        tier = {"required": "필수", "builtin": "기본", "optional": "선택"}[e.tier]
        if e.install:
            tier += f"({e.install})"
        scope = "코드" if e.scope == "code" else "프로젝트"
        if e.adapter:
            runs = "어댑터(자기)"
        elif e.collector:
            runs = "수집기(자기)"
        else:
            runs = f"`{e.host}` 안"
        out.append(f"| `{e.name}` {e.label_ko} | {e.depth} | {scope} | {tier} | {', '.join(e.languages)} | {n} | {runs} | `{e.module}` | {_md_cell(e.description)} |")
    out.append("")
    out.append("깊이 — 패턴: 줄 단위 정규식 · 구조: 구문 트리·설정 구조 해석 · 흐름: 요청 값·개인정보 흐름 추적 · 문자: 코드포인트 · 맥락: 파일 이름·프로젝트 구성을 함께 봄. "
               "범위 — 코드: 코드 조각으로 재현 가능 · 프로젝트: 파일 이름·구성 맥락이 필요. 계층 — 필수 엔진이 돌지 않으면 보고서가 '판정 불가'로 적습니다. "
               "실행 자리 — 표의 순서가 곧 실행 순서입니다(`scanner.py` 는 등록부를 돌기만 합니다): 코드 범위 어댑터는 파일마다 위에서 아래로, "
               "프로젝트 범위 수집기는 `scan_path` 가 순회를 마친 뒤 같은 순서로. 자기 어댑터·수집기가 없는 엔진은 적힌 엔진 안에서 함께 돕니다.")
    out.append("")
    out.append("## 2. 탐지 룰 — 룰 ↔ 엔진 ↔ 검증")
    out.append("")
    out.append("검증 열: `tests:` 선언 시험 파일 · 예시(+양성/−음성 수, `tests/test_rule_examples.py` 가 자동 시험) · 정답표 사례 수(`eval_corpus`).")
    out.append("")
    cur = None
    for x in detect:
        if x["dir"] != cur:
            cur = x["dir"]
            out.append("")
            out.append(f"### rules/{cur}/")
            out.append("")
            out.append("| 룰 | 제목 | 심각도 | 결정 | 근거 | 언어 | 엔진(깊이) | 범위 | 검증 |")
            out.append("|---|---|---|---|---|---|---|---|---|")
        eng = ", ".join(f"`{e}`" for e in x["engines"]) + (f" ({'·'.join(x['depth'])})" if x["depth"] else "")
        ver: list[str] = []
        if x["tests"]:
            ver.append(" ".join(f"`{t.split('/')[-1]}`" for t in x["tests"]))
        pos, neg = x["examples"]
        if pos or neg:
            ver.append(f"예시 +{pos}/−{neg}")
        if x["corpus_cases"]:
            ver.append(f"정답표 {x['corpus_cases']}")
        out.append(f"| `{x['id']}` | {_md_cell(x['title'])} | {x['severity']} | {x['decision']} | {x['confidence']} | "
                   f"{', '.join(x['languages'])} | {eng} | {x['scope']} | {' · '.join(ver) or '—'} |")
    out.append("")
    out.append("## 3. 참조 룰 — 발견의 근거·출처로 인용되는 지식 룰")
    out.append("")
    ref_by_dir: Counter = Counter(x["dir"] for x in ref)
    out.append("| 폴더 | 룰 수 | 출처 |")
    out.append("|---|---|---|")
    for d, n in sorted(ref_by_dir.items()):
        pubs = sorted({p for x in ref if x["dir"] == d for p in x["sources"]})
        out.append(f"| `rules/{d}/` | {n} | {', '.join(pubs)} |")
    out.append("")
    out.append("## 4. 초안 — 사람이 승인하기 전에는 판정에 쓰이지 않음")
    out.append("")
    draft_by_dir: Counter = Counter(x["dir"] for x in drafts)
    for d, n in sorted(draft_by_dir.items()):
        out.append(f"- `rules/{d}/` {n}건")
    out.append("")
    out.extend(_render_intel_sources())
    if standards is not None:
        out.extend(_render_standards(standards))
    silent = [x for x in approved if x["kind"] == "침묵"]
    if silent:
        out.append("## 침묵하는 룰(패턴도 엔진도 없음 — 고쳐야 함)")
        out.append("")
        for x in silent:
            out.append(f"- `{x['id']}`")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def intel_source_rows() -> list[dict]:
    """외부 정보 소스 선언(`intel/sources/*.py` 의 register_source)을 한 표로 — 소스 ↔ 보내는 것 ↔ 쓰는 판정."""
    from .intel.autopull import ESSENTIAL_SOURCES
    from .intel.sources.base import ONLINE_LOOKUPS, SOURCES

    rows: list[dict] = []
    for sid, a in SOURCES.items():
        rows.append({
            "id": sid, "kind": "캐시", "label": a.label_ko or a.description, "tier": "필수" if sid in ESSENTIAL_SOURCES else "보조",
            "sends": a.sends, "refresh": a.refresh, "changes_verdict": a.changes_verdict, "used_by": list(a.used_by),
            "module": f"intel/sources/{getattr(a.fetch, 'func', a.fetch).__module__.rsplit('.', 1)[-1]}.py",
        })
    for o in ONLINE_LOOKUPS:
        rows.append({
            "id": o.id, "kind": "실시간", "label": o.label_ko, "tier": "온라인 모드만", "sends": o.sends,
            "refresh": "요청마다", "changes_verdict": True, "used_by": list(o.used_by), "module": o.module, "url": o.url,
        })
    return rows


def _render_intel_sources() -> list[str]:
    out: list[str] = []
    out.append("## 5. 외부 정보 — 소스 ↔ 보내는 것 ↔ 쓰는 판정")
    out.append("")
    out.append("`gvskb update-intel` 이 받아 로컬 캐시에 두는 소스(캐시)와, 온라인 모드에서 검사 중 직접 묻는 끝점(실시간). "
               "원칙 — 바깥으로 나가는 것은 패키지 이름·버전·생태계·CVE 만이며 소스코드·개인정보는 절대 나가지 않습니다. "
               "`GVSKB_MODE=offline` 이면 실시간 끝점은 부르지 않고 캐시만 봅니다. 쓰는 판정이 비어 있으면 '가져오기만 하는' 소스입니다.")
    out.append("")
    out.append("| 소스 | 종류 | 계층 | 보내는 것 | 갱신 | 판정 변경 | 쓰는 판정(코드 자리) | 코드 |")
    out.append("|---|---|---|---|---|---|---|---|")
    for r in intel_source_rows():
        used = "<br>".join(_md_cell(u) for u in r["used_by"]) or "—"
        verdict = "바꿈" if r["changes_verdict"] else "참고만"
        out.append(f"| `{r['id']}` {_md_cell(r['label'])} | {r['kind']} | {r['tier']} | {_md_cell(r['sends'])} | {_md_cell(r['refresh'])} | "
                   f"{verdict} | {used} | `{r['module']}` |")
    out.append("")
    return out


_KIND_ORDER = ("법령", "공공기준", "국제기준", "위협정보", "공식문서", "사고·연구", "기관내부")
_STANDARD_KINDS = frozenset({"법령", "공공기준", "국제기준", "위협정보"})


def _item_links(rules: list, item_rules: list, detection_ids: set[str]) -> dict[str, set[str]]:
    """기준 조항(참조 룰) → 그 조항을 실제로 보는 탐지 룰. mois_table 과 같은 세 근거의 합집합:
    탐지 룰의 related_baseline 이 조항을 가리킴 · 조항 룰의 related_baseline 이 탐지 룰을 가리킴 · CWE 겹침."""
    item_ids = {r.id for r in item_rules}
    links: dict[str, set[str]] = {i: set() for i in item_ids}
    cwe_index: dict[str, set[str]] = defaultdict(set)
    for it in item_rules:
        for c in it.cwe or ():
            cwe_index[c].add(it.id)
        for b in it.related_baseline or ():
            if b in detection_ids:
                links[it.id].add(b)
    for r in rules:
        if r.id not in detection_ids:
            continue
        for b in r.related_baseline or ():
            if b in item_ids:
                links[b].add(r.id)
        for c in r.cwe or ():
            for it_id in cwe_index.get(c, ()):
                links[it_id].add(r.id)
    return links


def standards_rows(rules_dir: Path, rows: list[dict]) -> list[dict]:
    """출처 등록부(rules/SOURCES.yaml)의 기준마다 — 인용 룰(탐지/참조), 인용 조항, 조항별 탐지 룰 연결·미연결.

    조항은 `items_dir` 폴더의 참조 룰 하나가 조항 하나다(행안부 49·국정원 45·OWASP). 탐지 룰 폴더(KISA)는 조항 = 탐지 룰.
    날짜에 따라 바뀌는 값(오늘 기준 '지남')은 넣지 않는다 — 카탈로그는 저장소에 저장되고 `--check` 가 낡음을 잡기 때문이다.
    대신 인용 룰의 가장 이른 review_due 를 적어 "언제까지 다시 봐야 하나"를 보이게 한다.
    """
    from .sources import registry, resolve

    entries = registry(rules_dir)
    if not entries:
        return []
    rules: list[Rule] = load_all_rules(rules_dir)
    kind_by_id = {x["id"]: x["kind"] for x in rows}
    status_by_id = {x["id"]: x["status"] for x in rows}
    dir_by_id = {x["id"]: x["dir"] for x in rows}
    approved = [r for r in rules if status_by_id.get(r.id) == "approved"]
    detection_ids = {r.id for r in approved if kind_by_id.get(r.id) == "탐지"}
    cite: dict[str, list] = defaultdict(list)
    for r in approved:
        seen: set[str] = set()
        for src in r.sources:
            e = resolve(rules_dir, src.publisher, src.document)
            if e is None or e.key in seen:
                continue
            seen.add(e.key)
            cite[e.key].append((r, src.item))
    out: list[dict] = []
    for e in entries:
        citing = cite.get(e.key, [])
        det = sorted({r.id for r, _ in citing if r.id in detection_ids})
        ref = sorted({r.id for r, _ in citing if r.id not in detection_ids})
        items_cited = sorted({str(it) for _, it in citing if it})
        dues = [r.review_due for r, _ in citing if r.review_due]
        row = {
            "key": e.key, "kind": e.kind, "publisher": e.publisher, "document": e.document, "version": e.version, "url": e.url,
            "note": e.note, "rules_detect": det, "rules_ref": ref, "items_cited": items_cited,
            "earliest_review_due": min(dues).isoformat() if dues else None,
            "items_total": None, "items_covered": None, "items_uncovered": [], "items_dir": e.items_dir,
            "checked_at": e.checked_at.isoformat() if e.checked_at else None, "superseded_by": e.superseded_by,
        }
        if e.items_dir:
            in_dir = sorted((r for r in approved if dir_by_id.get(r.id) == e.items_dir), key=lambda r: r.id)
            # 조항 = 그 폴더의 참조 룰. 참조 룰이 없는 폴더(KISA 처럼 조항마다 탐지 룰)는 탐지 룰 자체가 조항이고 전부 닿는다.
            item_rules = [r for r in in_dir if r.id not in detection_ids]
            if item_rules:
                links = _item_links(approved, item_rules, detection_ids)
                row["items_total"] = len(item_rules)
                row["items_covered"] = sum(1 for i in links.values() if i)
                row["items_uncovered"] = sorted(i for i, v in links.items() if not v)
            elif in_dir:
                row["items_total"] = len(in_dir)
                row["items_covered"] = len(in_dir)
        out.append(row)
    out.sort(key=lambda r: (_KIND_ORDER.index(r["kind"]) if r["kind"] in _KIND_ORDER else 99, r["key"]))
    return out


def _render_standards(standards: list[dict]) -> list[str]:
    out: list[str] = []
    out.append("## 6. 기준 ↔ 룰 — 어떤 기준의 어느 조항을 어느 룰이 보나")
    out.append("")
    out.append("출처 등록부 `rules/SOURCES.yaml`(정본 이름) 기준으로 센다. 룰 머리말의 `sources:` 는 등록부와 글자 그대로 같아야 하고"
               "(`gvskb validate-rules` WARN `source-unregistered`, `scripts/normalize_sources.py --check`), 조항은 `item:` 에 적는다. "
               "**조항** = 그 기준의 조항 하나를 참조 룰 하나로 옮긴 폴더의 룰 수. **탐지 룰이 닿는 조항** = 조항 룰과 탐지 룰이 "
               "related_baseline 또는 CWE 로 이어진 것(보고서의 행안부 49 결과표와 같은 근거). 닿지 않는 조항은 보고서에 "
               "\"자동 탐지 없음 — 사람 점검\"으로 적힌다. **다시 볼 때** = 인용 룰 중 가장 이른 `review_due`. "
               "**최신판 확인** = 등록부 `checked_at`(공식 배포처에서 최신판을 확인한 날); 후속 판이 나온 기준은 '→ 후속 key' 로 적고 "
               "그 기준을 인용하는 룰에는 validate-rules 가 WARN `source-superseded` 를 낸다.")
    out.append("")
    std = [r for r in standards if r["kind"] in _STANDARD_KINDS]
    other = [r for r in standards if r["kind"] not in _STANDARD_KINDS]
    out.append("| 기준 | 판 | 종류 | 인용 룰 (탐지 / 참조) | 인용 조항 | 조항 | 탐지 룰이 닿는 조항 | 다시 볼 때 | 최신판 확인 |")
    out.append("|---|---|---|---|---|---|---|---|---|")
    for r in std:
        name = f"{_md_cell(r['publisher'])} 「{_md_cell(r['document'])}」"
        if r["url"]:
            name = f"[{name}]({r['url']})"
        cov = "—"
        if r["items_total"] is not None:
            cov = f"{r['items_covered']}/{r['items_total']}"
        checked = r.get("checked_at") or "미확인"
        if r.get("superseded_by"):
            checked += f" → 후속 `{r['superseded_by']}`"
        out.append(f"| {name} | {_md_cell(r['version'] or '')} | {r['kind']} | {len(r['rules_detect'])} / {len(r['rules_ref'])} | "
                   f"{len(r['items_cited'])} | {r['items_total'] if r['items_total'] is not None else '—'} | {cov} | "
                   f"{r['earliest_review_due'] or '—'} | {checked} |")
    out.append("")
    unc = [r for r in std if r["items_uncovered"]]
    if unc:
        out.append("자동 탐지가 닿지 않는 조항(참조 룰로만 있음 — 보고서에서 사람 점검으로 넘김):")
        out.append("")
        for r in unc:
            out.append(f"- 「{_md_cell(r['document'])}」 {len(r['items_uncovered'])}곳: " + ", ".join(f"`{i}`" for i in r["items_uncovered"]))
        out.append("")
    if other:
        out.append("공식 문서·사고 사례·기관 내부 근거(기준이 아니라 룰의 계기·설명 근거):")
        out.append("")
        out.append("| 발행처 | 문서 | 종류 | 인용 룰 | 인용 항목 |")
        out.append("|---|---|---|---|---|")
        for r in other:
            n = len(r["rules_detect"]) + len(r["rules_ref"])
            out.append(f"| {_md_cell(r['publisher'])} | {_md_cell(r['document'])} | {r['kind']} | {n} | "
                       f"{'<br>'.join(_md_cell(i) for i in r['items_cited']) or '—'} |")
        out.append("")
    return out


def render_json(rows: list[dict], *, standards: list[dict] | None = None) -> str:
    data = {"engines": [e.__dict__ for e in _eng.registry()], "intel_sources": intel_source_rows(), "rules": rows}
    if standards is not None:
        data["standards"] = standards
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def default_corpus_dir(rules_dir: Path) -> Path | None:
    cand = rules_dir.parent / "eval_corpus"
    return cand if cand.is_dir() else None


def generate(rules_dir: Path, *, fmt: str = "markdown", corpus_dir: Path | None = None,
             ruleset_version: str | None = None) -> str:
    rows = build_rows(rules_dir, corpus_dir=corpus_dir if corpus_dir is not None else default_corpus_dir(rules_dir))
    standards = standards_rows(rules_dir, rows)
    return (render_json(rows, standards=standards) if fmt == "json"
            else render_markdown(rows, ruleset_version=ruleset_version, standards=standards))


def check(rules_dir: Path, path: Path | None = None, **kw) -> tuple[bool, str]:
    """저장된 카탈로그가 현재 룰·등록부와 같은가. (같음, 메시지)"""
    path = path or rules_dir / CATALOG_FILENAME
    if not path.exists():
        return False, f"카탈로그 파일이 없습니다: {path}"
    want = generate(rules_dir, **kw)
    have = path.read_text(encoding="utf-8")
    norm = lambda s: "\n".join(ln.rstrip() for ln in s.replace("\r\n", "\n").splitlines()).rstrip()  # noqa: E731
    if norm(want) == norm(have):
        return True, f"카탈로그 최신: {path}"
    return False, f"카탈로그가 낡았습니다 — `gvskb catalog --out {path}` 로 다시 생성하세요"

"""SBOM(CycloneDX JSON) → 사람이 읽는 HTML 보고서 — 보안성검토 「붙임 3 · SBOM 보고서」 모양(설계 A3, 결정 D4).

보안담당자는 HTML 로 보고, JSON 은 표준 원본으로 함께 둔다. 이 모듈은 **원본에 있는 값만** 옮긴다 —
없는 값은 「원본 미기재」로 적고, 새로 조회·판정·보강하지 않는다. 미기재 하위 관계를 '의존성 없음'으로 쓰지 않는다.

**근거 없는 칸은 「확인불가」**(설계 05 의 01-1). 명세검증 표의 「완료·정상·누락 없음」은 원본에 그 근거가 있을 때만
체크한다. 특히 PURL 이 있다고 "식별 완료"로 치지 않는다 — 체커는 모든 구성요소에 PURL 을 만든다(이름이 비어도
`pkg:generic/`). 식별·의존관계 근거는 체커가 SBOM 에 싣는 속성(`gvskb:identified`·`gvskb:dependency_source` 등)에서만 읽는다.

한 파일로 열린다(외부 스크립트·스타일·글꼴·네트워크 0). 스크립트가 없다 — 포털은 리포트를 `sandbox` CSP 로
보여 주므로 예전 판의 탭·검색·정렬·CSV·상세 창은 동작하지 않았다(사용자 결정 2026-11-29: 뺐다).
"""
from __future__ import annotations

import collections
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from .report_style import BASE_CSS, GYEOL_CSS, ICON, TABLE_ALIGN_CSS, document, embed_fonts, esc, fold, table, wrap_long_cells
from .sbom_html_assets import SBOM_REPORT_CSS

MISSING = "원본 미기재"
UNKNOWN = "확인불가(체커 검증 전)"
UNKNOWN_FORMAT = "확인불가(형식 검증 전)"
ATTACHMENT_LABEL = "붙임 3 · SBOM 보고서"
TITLE = "SBOM 구성요소·의존관계 보고서"

_RANK = {"critical": 5, "high": 4, "medium": 3, "moderate": 3, "low": 2, "info": 1, "informational": 1, "none": 0, "unknown": -1}
_SEVERITY_KO = {"critical": "치명", "high": "높음", "medium": "보통", "moderate": "보통", "low": "낮음", "info": "정보",
                "informational": "정보", "none": "없음", "unknown": "미기재"}
_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "Cargo", "nuget": "NuGet",
              "gem": "RubyGems", "composer": "Composer", "generic": "미상(generic)"}
_AREA_KO = {"frontend": "프런트엔드", "backend": "백엔드", "runtime": "실행환경", "unknown": "미기재"}
_KIND_KO = {"direct": "직접", "transitive": "간접", "indirect": "간접", "unknown": "미확인"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)
_SEV_CLS = {"critical": "badge badge--solid", "high": "badge badge--danger", "medium": "badge badge--warning badge--medium",
            "moderate": "badge badge--warning badge--medium", "low": "badge badge--low"}
_STATE_CLS = {"malicious": "badge badge--solid", "vulnerable": "badge badge--danger", "review": "badge badge--warning",
              "no-recorded-vulnerability": "badge"}
_STATE_ORDER = {"malicious": 0, "vulnerable": 1, "review": 2, "no-recorded-vulnerability": 3}
#: 의존관계 나무 그림에 그리는 노드 상한 — 공통 의존 패키지가 많은 락파일에서 그림이 끝없이 커지지 않게.
#: 전체 관계는 옆의 표에 모두 있다.
_TREE_NODE_LIMIT = 240
_TREE_DEPTH_LIMIT = 4


def _props(item: dict) -> dict[str, str]:
    return {p.get("name", ""): p.get("value", "") for p in item.get("properties") or [] if isinstance(p, dict)}


def _prop_list(item: dict, name: str) -> list[str]:
    return [str(p.get("value", "")) for p in item.get("properties") or [] if isinstance(p, dict) and p.get("name") == name]


def _prop(props: dict, *keys: str) -> str | None:
    return next((props[k] for k in keys if props.get(k) not in (None, "")), None)


def _truth(value: Any) -> bool:
    return str(value).lower() == "true"


def _safe_url(value: Any) -> str:
    return value if isinstance(value, str) and re.match(r"^https?://", value, re.I) else ""


def _organization(value: Any) -> str | None:
    if isinstance(value, dict):
        return value.get("name") or value.get("url")
    return value if isinstance(value, str) else None


def _severity(vuln: dict) -> str:
    ratings = vuln.get("ratings") or []
    return max((str(r.get("severity", "unknown")).lower() for r in ratings), key=lambda s: _RANK.get(s, -1), default="unknown")


def _ecosystem_key(purl: str) -> str | None:
    match = re.match(r"^pkg:([a-z0-9.+-]+)/", purl or "", re.I)
    return match.group(1).lower() if match else None


def _ecosystem(purl: str) -> str:
    key = _ecosystem_key(purl)
    return _ECOSYSTEM.get(key, key) if key else "미기재"


def _kst(timestamp: str | None) -> str | None:
    """원본 시각(ISO-8601) → 한국 시간 표기. 읽지 못하면 None(원본 글자를 그대로 쓴다)."""
    if not timestamp:
        return None
    try:
        when = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return when.astimezone(timezone(timedelta(hours=9))).strftime("%Y-%m-%d %H:%M (한국 시간)")


def _unidentified_reason(component: dict, props: dict) -> str | None:
    """미식별 구성요소의 사유(정본 4쪽 요구 3). 체커가 실은 사유가 있으면 그대로, 없으면 원본 값에서 정한다."""
    if props.get("gvskb:identified") == "false" and props.get("gvskb:unidentified_reason"):
        return props["gvskb:unidentified_reason"]
    name = str(component.get("name") or "").strip()
    verdict = props.get("gvskb:verdict")
    if not name or name == "(unknown)":
        return "이름을 확인하지 못함"
    if _ecosystem_key(component.get("purl") or "") in (None, "generic"):
        return "생태계를 확인하지 못함"
    if verdict == "not_found":
        return "레지스트리에 없는 이름"
    if verdict == "error":
        return "조회 오류로 확인하지 못함"
    if props.get("gvskb:identified") == "false":
        return "체커가 미식별로 기록함"
    return None


# --------------------------------------------------------------------------- 원본 → 보기 자료
def sbom_view(doc: dict) -> dict:
    """CycloneDX 문서 → 보고서가 그리는 값 전부(행·관계·명세검증 판단). 그리기와 나눠 둬 시험이 값을 직접 본다."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("CycloneDX JSON 이 필요합니다")
    metadata = doc.get("metadata") or {}
    meta_props = _props(metadata)
    root_component = metadata.get("component") or {}
    root_ref = root_component.get("bom-ref")
    root_name = root_component.get("name") or "대상 프로그램 미기재"
    components = [c for c in doc.get("components") or [] if isinstance(c, dict)]
    by_ref = {c.get("bom-ref"): c for c in components if c.get("bom-ref")}
    vulnerabilities = [v for v in doc.get("vulnerabilities") or [] if isinstance(v, dict)]

    vulns_by_ref: dict[str, list[dict]] = collections.defaultdict(list)
    for vuln in vulnerabilities:
        for affect in vuln.get("affects") or []:
            if affect.get("ref"):
                vulns_by_ref[affect["ref"]].append(vuln)

    graph: dict[str, list[str]] = {}
    parents: dict[str, list[str]] = collections.defaultdict(list)
    edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    for dep in doc.get("dependencies") or []:
        graph.setdefault(dep.get("ref"), [])
        for child in dep.get("dependsOn") or []:
            pair = (dep.get("ref"), child)
            if pair in seen_edges:
                continue
            seen_edges.add(pair)
            edges.append(pair)
            graph[dep.get("ref")].append(child)
            parents[child].append(dep.get("ref"))
    depth = {root_ref: 0} if root_ref else {}
    queue = collections.deque(depth)
    while queue:
        node = queue.popleft()
        for child in graph.get(node, []):
            if child not in depth:
                depth[child] = depth[node] + 1
                queue.append(child)

    def label(ref: str | None) -> str:
        if ref == root_ref:
            return root_name
        c = by_ref.get(ref)
        return f'{c.get("name", "미기재")} {c.get("version", "버전 미기재")}' if c else str(ref or "참조 미기재")

    rows: list[dict] = []
    for i, c in enumerate(components):
        ref = c.get("bom-ref") or f"component:{i}"
        props = _props(c)
        purl = c.get("purl") or ""
        licenses = []
        for lic in c.get("licenses") or []:
            if lic.get("expression"):
                licenses.append(lic["expression"])
            elif isinstance(lic.get("license"), dict):
                licenses.append(lic["license"].get("id") or lic["license"].get("name") or "")
        declared = _prop(props, "gvskb:dependency_kind")
        kind = "direct" if root_ref in parents.get(ref, []) else "indirect" if (depth.get(ref) or 0) > 1 else "unknown"
        found = vulns_by_ref.get(ref, [])
        sev = max((_severity(v) for v in found), key=lambda s: _RANK.get(s, -1), default="unknown")
        raw_verdict = _prop(props, "gvskb:verdict")
        checked = _prop(props, "gvskb:checked")
        review = _truth(_prop(props, "gvskb:requires_review"))
        malicious = raw_verdict == "malicious" or _truth(_prop(props, "gvskb:is_malicious_package"))
        possible = _prop(props, "gvskb:malicious_possible")
        status = ("malicious" if malicious else "vulnerable" if found
                  else "review" if review or possible or not _truth(checked) else "no-recorded-vulnerability")
        origin_refs = [(r.get("url"), r.get("type", "출처")) for r in c.get("externalReferences") or []
                       if isinstance(r, dict) and r.get("type") in ("distribution", "vcs", "website", "source-distribution", "documentation")]
        registry = _prop(props, "gvskb:source_registry")
        if (legacy := _prop(props, "gvskb:registry_url")) and _safe_url(legacy):
            origin_refs.insert(0, (legacy, "배포 출처"))
        areas = [a for a in (_prop(props, "gvskb:area", "gvskb:component_area") or "").split(",") if a]
        unident = _unidentified_reason(c, props)
        identified = "false" if unident else ("true" if props.get("gvskb:identified") == "true" else None)
        rows.append({
            "index": i + 1, "ref": ref, "name": c.get("name") or MISSING, "version": c.get("version") or MISSING,
            "ecosystem": _ecosystem(purl), "type": c.get("type") or MISSING,
            "area": " · ".join(_AREA_KO.get(a, a) for a in areas) or MISSING,
            "kind": kind, "kind_text": {"direct": "직접", "indirect": "간접", "unknown": "관계 미확인"}[kind],
            "declared_kind": _KIND_KO.get(declared, declared) if declared else None,
            "parent_refs": parents.get(ref, []),
            "parents": " / ".join(label(x) for x in parents.get(ref, [])) or MISSING,
            "licenses": " / ".join(x for x in licenses if x) or MISSING,
            "supplier": _organization(c.get("supplier")) or MISSING,
            "origin_refs": origin_refs, "registry": registry, "hashes": c.get("hashes") or [], "purl": purl or MISSING,
            "status": status,
            "status_text": ("악성 권고 — 버전 미확인" if malicious and _prop(props, "gvskb:malicious_kind") in ("unverified", "old_format")
                            else "악성 패키지" if malicious else "취약점 기록 있음" if found else "악성 권고 — 확인 필요" if possible
                            else "검토 필요" if status == "review" else "확인된 취약점 기록 없음"),
            "vulnerability_count": len(found), "severity": sev, "severity_rank": _RANK.get(sev, -1),
            "recommended": _prop(props, "gvskb:recommended_version") or MISSING,
            "raw_verdict": raw_verdict or MISSING, "checked": _truth(checked), "review": review,
            "version_exact": props.get("gvskb:version_exact") != "false",
            "identified": identified, "unidentified_reason": unident,
        })

    known_refs = set(by_ref) | ({root_ref} if root_ref else set())
    dangling = [(a, b) for a, b in edges if a not in known_refs or b not in known_refs]
    tools = metadata.get("tools")
    tool_list = tools.get("components", []) if isinstance(tools, dict) else tools if isinstance(tools, list) else []
    tool_text = " / ".join(f'{t.get("name", "")} {t.get("version", "")}'.strip() for t in tool_list if isinstance(t, dict)) or MISSING
    sources = []
    for raw in _prop_list(metadata, "gvskb:dependency_source"):
        try:
            item = json.loads(raw)
        except ValueError:
            continue
        if isinstance(item, dict):
            sources.append({"manifest": str(item.get("manifest") or "?"), "ecosystem": str(item.get("ecosystem") or ""),
                            "source_kind": str(item.get("source_kind") or ""), "truncated_count": int(item.get("truncated_count") or 0)})
    truncated = int(meta_props.get("gvskb:truncated_count") or 0) if str(meta_props.get("gvskb:truncated_count") or "0").isdigit() else 0
    return {
        "doc": doc, "metadata": metadata, "meta_props": meta_props, "root_ref": root_ref, "root_name": root_name,
        "root_version": root_component.get("version"), "declared_scope": meta_props.get("gvskb:declared_scope"),
        "components": components, "rows": rows, "by_ref": by_ref, "edges": edges, "graph": graph, "dangling": dangling,
        "vulnerabilities": vulnerabilities, "label": label, "tool_text": tool_text, "sources": sources, "truncated": truncated,
        "spec": f'{doc.get("bomFormat")} {doc.get("specVersion")}',
        "duplicate_refs": len([c for c in components if c.get("bom-ref")]) - len(by_ref),
    }


_PICK_TONE = {"완료": "pk-ok", "정상": "pk-ok", "누락 없음": "pk-ok", "해당 없음": "pk-un", "일부 미식별": "pk-rv",
              "일부 누락": "pk-rv", "실패": "pk-ng", "누락": "pk-ng", "오류": "pk-ng"}


def _checks(options: list[str], picked: str | None) -> str:
    return " ".join(f'<b class="pk {_PICK_TONE.get(o, "pk-un")}">☑ {o}</b>' if o == picked else f"□ {o}" for o in options)


def verification(view: dict) -> dict:
    """명세검증 판단 — 설계 05 의 01-1 규칙. 각 값은 (선택한 칸 | None, 수·설명). None 이면 「확인불가」.

    - 식별: 미식별(이름 없음·생태계 미상·레지스트리에 없음·조회 오류)이 있으면 「일부 미식별」(모두면 「실패」).
      모두 식별 확인(`gvskb:identified=true`)이면 「완료」. 그 밖은 확인불가 — PURL 유무는 근거가 아니다.
    - 출처·버전: 버전이 정확하고 레지스트리 실재가 확인된(식별=true) 구성요소만 확인된 것으로 센다.
      버전 미기재·범위 하한·미식별은 근거 있는 누락이다.
    - 직접·간접 의존관계: 모든 감사가 락파일이고 상한에 잘린 것이 없을 때만 「완료」, 하나라도 매니페스트거나
      잘렸으면 「일부 누락」, 구성요소가 0개면 「해당 없음」. 감사 출처 기록이 없는 원본(구판)은 확인불가.
    - 검사 범위 누락: 상한에 잘렸으면 「누락」. 「누락 없음」은 선언 범위와 분석 범위가 같다는 근거가 있어야 하는데
      선언 범위는 사람이 적은 글이라 체커가 같다고 증명하지 않는다 — 확인불가.
    - 유효성: 스키마 검증을 하지 않으므로 확인불가(형식 검증 전).
    """
    rows = view["rows"]
    n = len(rows)
    unident = [r for r in rows if r["identified"] == "false"]
    ident = [r for r in rows if r["identified"] == "true"]
    if n and len(unident) == n:
        ident_pick = "실패"
    elif unident:
        ident_pick = "일부 미식별"
    elif n and len(ident) == n:
        ident_pick = "완료"
    else:
        ident_pick = None
    unknown_ident = n - len(unident) - len(ident)

    missing_src = [r for r in rows if r["version"] == MISSING or not r["version_exact"] or r["identified"] == "false"]
    confirmed = [r for r in rows if r["identified"] == "true" and r["version_exact"] and r["version"] != MISSING]
    if n and len(confirmed) == n:
        src_pick = "완료"
    elif n and len(missing_src) == n:
        src_pick = "실패"
    elif missing_src:
        src_pick = "일부 누락"
    else:
        src_pick = None

    sources = view["sources"]
    if not n:
        dep_pick, dep_note = "해당 없음", "의존성 0개"
    elif not sources:
        dep_pick, dep_note = None, "원본에 의존관계의 출처(락파일·매니페스트) 기록이 없습니다"
    elif all(s["source_kind"] == "lockfile" for s in sources) and not any(s["truncated_count"] for s in sources) and not view["truncated"]:
        dep_pick, dep_note = "완료", "누락 0개 — 모든 의존성 목록이 락파일이고 상한에 잘린 것이 없습니다"
    else:
        cut = sum(s["truncated_count"] for s in sources) or view["truncated"]
        manifests = [s["manifest"] for s in sources if s["source_kind"] != "lockfile"]
        bits = []
        if manifests:
            bits.append("매니페스트에서 읽은 목록(" + ", ".join(manifests[:4]) + (f" 외 {len(manifests) - 4}" if len(manifests) > 4 else "")
                        + ")은 간접 의존관계를 담지 않습니다")
        if cut:
            bits.append(f"상한에 잘린 구성요소 {cut}개")
        dep_pick, dep_note = "일부 누락", "누락 수 확인불가 — " + " · ".join(bits)

    scope_pick = "누락" if view["truncated"] or any(s["truncated_count"] for s in sources) else None
    return {
        "total": n, "total_text": f"{n}개 이상(상한에 잘림)" if view["truncated"] else f"{n}개",
        "identified": len(ident), "unidentified": unident, "unknown_ident": unknown_ident, "ident_pick": ident_pick,
        "confirmed": len(confirmed), "missing_src": missing_src, "src_pick": src_pick,
        "dep_pick": dep_pick, "dep_note": dep_note, "scope_pick": scope_pick,
    }


def _area_summary(rows: list[dict]) -> str:
    counts = collections.Counter()
    for r in rows:
        if r["area"] == MISSING:
            counts["영역 미기재"] += 1
        else:
            for a in r["area"].split(" · "):
                counts[a] += 1
    eco = collections.Counter(r["ecosystem"] for r in rows)
    eco_s = " · ".join(f"{k} {v}개" for k, v in sorted(eco.items()))
    area_s = " · ".join(f"{k} {v}개" for k, v in counts.most_common())
    return (area_s + (f" (생태계: {eco_s})" if eco_s else "")) if rows else "구성요소 없음"


# --------------------------------------------------------------------------- 그리기
def _sev_badge(sev: str) -> str:
    return f'<span class="{_SEV_CLS.get(sev, "badge")}">{esc(_SEVERITY_KO.get(sev, sev))}</span>'


def _miss(value: Any) -> str:
    return f'<span class="missing">{esc(value)}</span>' if value == MISSING else esc(value)


def _unk(text: str = UNKNOWN) -> str:
    return f'<span class="badge badge--unknown">{esc(text)}</span>'


def _links(values: list[tuple[str, str]]) -> str:
    out = [f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(lab)}</a>' for url, lab in values if _safe_url(url)]
    return "<br>".join(out)


def _section(sid: str, title: str, body: str, count: str) -> str:
    """세부 구역 — 닫힌 접기. 바로가기는 접기 **안쪽**(`<sid>-body`)을 가리킨다: 브라우저가 스크립트 없이 펼쳐 준다."""
    return (f'<section class="sec sec--fold" id="{sid}">'
            + fold(f"<h2>{title}</h2>", f'<div class="sec-body" id="{sid}-body">{body}</div>', count=count) + "</section>")


def _ident_cell(r: dict) -> str:
    if r["identified"] == "true":
        return '<span class="badge badge--success">식별됨</span>'
    if r["identified"] == "false":
        return f'<span class="badge badge--warning">미식별</span><small>{esc(r["unidentified_reason"])}</small>'
    return _unk("확인불가")


def render_sbom_html(doc: dict, *, source_name: str, source_sha256: str) -> str:
    """CycloneDX 문서(dict) → 한 파일 HTML 문자열. ``source_name`` 은 같은 폴더의 원본 JSON 파일 이름."""
    v = sbom_view(doc)
    ver = verification(v)
    rows, edges, label = v["rows"], v["edges"], v["label"]
    root_ref, root_name = v["root_ref"], v["root_name"]
    n = len(rows)
    vulns = v["vulnerabilities"]
    meta, meta_props = v["metadata"], v["meta_props"]
    spec = v["spec"]
    direct = sum(r["kind"] == "direct" for r in rows)
    indirect = sum(r["kind"] == "indirect" for r in rows)
    affected = sum(bool(r["vulnerability_count"]) for r in rows)
    review_n = sum(r["review"] or not r["checked"] for r in rows)
    malicious_n = sum(r["status"] == "malicious" for r in rows)
    ecosystems = sorted({r["ecosystem"] for r in rows})
    eco_counts = " · ".join(f'{x} {sum(r["ecosystem"] == x for r in rows)}' for x in ecosystems) or "구성요소 없음"
    beyond_root = any(a != root_ref for a, _ in edges)
    scope_text = ("의존관계는 원본 dependencies 에 기록된 항목만 표시합니다. 미기재 하위 관계를 의존성 없음으로 판단하지 않습니다."
                  if beyond_root else
                  "원본에는 프로젝트의 직접 관계만 기재되어 있습니다. 간접 의존관계는 미기재입니다. 락파일·실제 설치 구성 기반 SBOM이 있어야 범위를 더 확인할 수 있습니다.")
    timestamp = meta.get("timestamp") or MISSING
    kst = _kst(meta.get("timestamp"))
    when = kst or timestamp
    version_cell = esc(v["root_version"]) if v["root_version"] else f'<span class="missing">{MISSING}</span><small>점검 때 버전을 입력하지 않았습니다</small>'
    scope_cell = esc(v["declared_scope"]) if v["declared_scope"] else f'<span class="missing">{MISSING}</span><small>점검 때 범위를 입력하지 않았습니다</small>'
    src_link = f'<a href="{esc(quote(source_name))}" download>{esc(source_name)}</a>'
    origin_n = sum(1 for r in rows if r["registry"] or r["supplier"] != MISSING or r["origin_refs"])
    top_sev = max((r["severity"] for r in rows if r["vulnerability_count"]), key=lambda x: _RANK.get(x, -1), default=None)
    direct_names = [label(b) for a, b in edges if a == root_ref]

    # ---- 머리
    strip = [("대상 프로그램", esc(root_name)), ("대상 버전", version_cell.replace("<small>", '<small class="note-sm">')),
             ("선언한 검사 범위", scope_cell.replace("<small>", '<small class="note-sm">')),
             ("생성 시각", esc(when)), ("생성 도구", esc(v["tool_text"])), ("형식 · 원본", f"{esc(spec)} · {src_link}")]
    head = ('<header class="doc-head"><div class="head-row"><div>'
            f'<p class="eyebrow attach">{esc(ATTACHMENT_LABEL)}</p><h1>{esc(TITLE)}</h1></div>'
            f'<p class="doc-sub">{esc(root_name)} · {esc(spec)} · 원본 데이터 기반 보기</p></div>'
            '<dl class="meta-strip">' + "".join(f"<div><dt>{k}</dt><dd>{val}</dd></div>" for k, val in strip) + "</dl></header>")

    # ---- 종합 한 줄
    chips = ""
    if malicious_n:
        chips += f'<span class="badge badge--solid">악성 패키지 {malicious_n}개</span>'
    if affected:
        chips += f'<span class="badge badge--danger">취약점 기록 있음 {affected}개</span>'
    if review_n:
        chips += f'<span class="badge badge--warning">추가 확인 {review_n}개</span>'
    if affected:
        lead = f"구성요소 {ver['total_text']} 가운데 {affected}개에 취약점 기록이 있습니다(최고 심각도 {_SEVERITY_KO.get(top_sev, top_sev)})."
    elif n:
        lead = f"구성요소 {ver['total_text']}에 원본 취약점 기록이 없습니다(취약점 미기록 ≠ 안전 보증)."
    else:
        lead = "원본에 구성요소가 없습니다(구성요소 0개 ≠ 의존성 없음 — 검사하지 않았을 수 있습니다)."
    tone = "o-ng" if malicious_n else ("o-hi" if affected else ("o-rv" if review_n else "o-no"))
    summary = (f'<section class="card overall {tone}"><p class="eyebrow">종합</p><h2 class="o-title">{esc(lead)}</h2>'
               + (f'<p class="badges">{chips}</p>' if chips else "")
               + '<p class="o-note"><b>이 보고서는 명세 검증의 종합 판정을 내리지 않습니다.</b> 체커가 만든 SBOM 원본(JSON)을 사람이 읽기 쉽게 옮긴 열람용이며, '
               "값과 권고 버전은 원본 생성 시점의 정보입니다. 이 화면에서 새로 조회·판정하지 않습니다. 배포 판정과 취약점 조치는 붙임 2(AI체커 점검 결과)에 있습니다.</p></section>")

    # ---- 수치 줄
    cells = [
        (ver["total_text"].replace("개", "", 1), "개", "구성요소", eco_counts, ""),
        (str(len(edges)), "건", "기록된 의존관계", f"직접 {direct}개 · 간접 {indirect}개 기재 · 미식별 참조 {len(v['dangling'])}건", ""),
        (str(len(vulns)), "건", "취약점 기록", f"영향 구성요소 {affected}개 · 원본 레코드 기준", "is-danger" if vulns else ""),
        (str(review_n), "개", "추가 확인", "원본의 검토 필요·미검사 표시 기준", "is-warning" if review_n else ""),
    ]
    stats = '<div class="stats">'
    for val, unit, lab, sub, cls in cells:
        stats += (f'<div class="stat-cell {cls}"><div class="stat-value">{esc(val)}<small>{unit}</small></div>'
                  f'<div class="stat-label">{esc(lab)}</div><div class="stat-sub">{esc(sub)}</div></div>')
    if ver["ident_pick"] in ("일부 미식별", "실패"):
        stats += (f'<div class="stat-cell is-warning"><div class="stat-value">{len(ver["unidentified"])}<small>개</small></div>'
                  '<div class="stat-label">미식별 구성요소</div><div class="stat-sub">사유는 1. 결과보고서</div></div>')
    elif ver["ident_pick"] == "완료":
        stats += '<div class="stat-cell"><div class="stat-value">0<small>개</small></div><div class="stat-label">미식별 구성요소</div><div class="stat-sub">모든 구성요소 식별 확인</div></div>'
    else:
        stats += ('<div class="stat-cell"><div class="stat-value stat-unk">확인불가</div><div class="stat-label">구성요소 식별</div>'
                  '<div class="stat-sub">레지스트리 실재를 확인한 기록이 없음</div></div>')
    if ver["scope_pick"]:
        stats += '<div class="stat-cell is-warning"><div class="stat-value stat-unk">누락</div><div class="stat-label">검사 범위</div><div class="stat-sub">상한에 잘린 구성요소가 있음</div></div>'
    else:
        stats += ('<div class="stat-cell"><div class="stat-value stat-unk">확인불가</div><div class="stat-label">검사 범위 누락</div>'
                  '<div class="stat-sub">선언 범위와의 대조는 사람이 확인</div></div>')
    stats += "</div>"
    scope_note = f'<div class="alerts"><div class="alert alert--info">{ICON["info"]}<div><b>관계 범위</b> — {esc(scope_text)}</div></div></div>'

    # ---- 명세검증 요약(정본 3쪽 8행)
    def pick_cell(options: list[str], picked: str | None, tail: str, *, unknown: str = UNKNOWN) -> str:
        if picked is None:
            return f'<span class="check">{_checks(options, None)}</span> / {_unk(unknown)}' + (f"<small>{tail}</small>" if tail else "")
        return f'<span class="check">{_checks(options, picked)}</span>' + (f" / {tail}" if tail else "")

    unident = ver["unidentified"]
    if ver["ident_pick"] is None:
        ident_tail = (f"레지스트리 실재를 확인한 기록이 없는 구성요소 {ver['unknown_ident']}개. 체커는 모든 구성요소에 PURL 을 만들므로 "
                      "PURL 유무로는 식별을 판단하지 않습니다")
    else:
        ident_tail = f"미식별 {len(unident)}개" + (f" · 확인불가 {ver['unknown_ident']}개" if ver["unknown_ident"] else "")
    if ver["src_pick"] is None:
        src_tail = (f"버전 미기재 {sum(r['version'] == MISSING for r in rows)}개 · 레지스트리 실재를 확인한 기록이 없는 구성요소 "
                    f"{n - ver['confirmed']}개. 출처 값(공급자·외부 참조)은 검증하지 않은 값입니다")
    else:
        src_tail = f"미확인 {n - ver['confirmed']}개" + (f" (버전·출처 누락 근거 {len(ver['missing_src'])}개)" if ver["missing_src"] else "")
    dep_tail = esc(ver["dep_note"])
    declared = esc(v["declared_scope"]) if v["declared_scope"] else "선언 범위 입력 없음"
    scope_tail = (f"선언: {declared} · 분석: {esc(_area_summary(rows))}. 「누락 없음」은 선언 범위와 분석 범위가 같다는 근거가 있을 때만 "
                  "체크합니다 — 사람이 대조하세요") if ver["scope_pick"] is None else "상한에 걸려 목록에서 빠진 구성요소가 있습니다"
    major = ", ".join(direct_names[:5]) + (f" 등 {len(direct_names)}개" if len(direct_names) > 5 else "")
    sum_rows = [
        ("SBOM 생성도구 / 생성일 / 대상 버전", f'{esc(v["tool_text"])} / {esc(when)} / '
         + (esc(v["root_version"]) if v["root_version"] else f'<span class="missing">{MISSING}</span>')),
        ("명세 형식 / 유효성", f'{esc(spec)} JSON / <span class="check">□ 정상 □ 오류</span> / {_unk(UNKNOWN_FORMAT)}'
         "<small>JSON 읽기와 CycloneDX 형식 표기만 확인했습니다. 스키마 검증은 하지 않았습니다</small>"),
        ("구성요소 총수", esc(ver["total_text"]) + ("<small>원본 속성 gvskb:truncated_count 가 있어 하한값입니다</small>" if v["truncated"] else "")),
        ("구성요소 식별 결과", pick_cell(["완료", "일부 미식별", "실패"], ver["ident_pick"], ident_tail)),
        ("구성요소 출처·버전 확인", pick_cell(["완료", "일부 누락", "실패"], ver["src_pick"], src_tail)),
        ("직접·간접 의존관계 식별", "해당 없음(의존성 0개)" if ver["dep_pick"] == "해당 없음"
         else pick_cell(["완료", "일부 누락", "실패"], ver["dep_pick"], dep_tail)),
        ("검사 대상 범위·누락 여부", f'{esc(v["declared_scope"]) if v["declared_scope"] else esc(_area_summary(rows))} / '
         + f'<span class="check">{_checks(["누락 없음", "누락", "확인불가"], ver["scope_pick"] or "확인불가")}</span>'
         + (f"<small>{scope_tail}</small>" if ver["scope_pick"] is None else f" / {scope_tail}")),
        ("주요 패키지·버전", (esc(major) if major else f'<span class="missing">{MISSING}</span>')
         + "<small>프로그램이 직접 쓰는 패키지(원본 dependencies 의 루트 관계) · 상세는 2. 패키지 리스트</small>"),
    ]
    sec0 = ('<section class="sec" id="summary"><h2>명세검증 요약</h2><p class="sec-lead">보안성검토 서식의 「SBOM – 명세검증보고서 포함 내용」 8개 항목입니다. '
            f"체크(☑)는 원본에 근거가 있을 때만 표시합니다. 근거가 없으면 체크를 비우고 「{UNKNOWN}」로 둡니다. 「완료·정상·누락 없음」은 근거가 있을 때만 나옵니다.</p>"
            '<div class="stack">' + table(["항목", "기재 내용"], [f'<tr><th scope="row">{esc(a)}</th><td>{b}</td></tr>' for a, b in sum_rows], "table--fit")
            + "</div></section>")

    # ---- 1. 결과보고서(정본 예시 그림 1, 12행)
    sha = str(source_sha256)
    unident_list = ""
    if unident:
        reasons = collections.Counter(r["unidentified_reason"] for r in unident)
        unident_list = ('<ul class="unident dot-list">' + "".join(f"<li>{esc(r['name'])} {esc(r['version'])} — {esc(r['unidentified_reason'])}</li>" for r in unident[:20])
                        + (f"<li>외 {len(unident) - 20}개</li>" if len(unident) > 20 else "") + "</ul>"
                        + "<small>사유별: " + " · ".join(f"{esc(k)} {c}개" for k, c in reasons.most_common()) + "</small>")
    ident_result = (f"{ver['identified']}개 식별 / 미식별 {len(unident)}개" if ver["ident_pick"] else _unk())
    dep_result = (f"직접 {direct}개 / 간접 {indirect}개 (기재)" + (f" — {ver['dep_pick']}" if ver["dep_pick"] else f" — 완료 여부 {UNKNOWN}"))
    r12 = [
        ("검사정보", "프로그램명 / 버전", f'{esc(root_name)} / ' + (esc(v["root_version"]) if v["root_version"] else f'<span class="missing">{MISSING}</span>'),
         "버전은 점검 시작 때 입력한 값입니다" if v["root_version"] else "점검 때 버전을 입력하지 않았습니다(추정하지 않음)"),
        ("검사정보", "검사 대상", (f"선언: {esc(v['declared_scope'])}<br>" if v["declared_scope"] else "") + f"분석: {esc(_area_summary(rows))}",
         "구성 영역은 매니페스트의 종류·위치로 정했습니다. 정할 수 없는 구성요소는 「영역 미기재」입니다"),
        ("검사정보", "생성도구 / 일시", f'{esc(v["tool_text"])} / {esc(when)}', "원본 표기 그대로" if not kst else f"원본 {esc(timestamp)}"),
        ("검사정보", "SBOM 형식 / 원본", f"{esc(spec)} JSON / <code>{esc(source_name)}</code>",
         f'원본 파일 SHA-256 <code>{esc(sha[:16])}…</code> (전체는 5. 원본과 확인 범위)'),
        ("명세검증", "전체 구성요소 수", esc(ver["total_text"]), "원본 components 수" + (" · 상한에 잘려 하한값" if v["truncated"] else "")),
        ("명세검증", "구성요소 이름·버전 식별", ident_result,
         (unident_list or "미식별 근거 없음") if ver["ident_pick"] else
         "레지스트리 실재를 확인한 기록이 없어 판단하지 않습니다. PURL 은 모든 구성요소에 만들어지므로 근거가 되지 않습니다"
         + (unident_list and f"<br>{unident_list}")),
        ("명세검증", "출처정보 기록", f"{origin_n}개 기재 / 미기재 {n - origin_n}개",
         "배포 레지스트리(PURL 의 생태계 npm·PyPI)·공급자·외부 참조 중 하나라도 적힌 수. 기재 여부만 확인하며 출처 신뢰성 검증과 별개입니다"),
        ("명세검증", "직접·간접 의존관계", dep_result,
         f"{esc(ver['dep_note'])}. 기록된 관계 {len(edges)}건 · 미식별 참조 {len(v['dangling'])}건. 이름 기준 근사 관계입니다"),
        ("명세검증", "검사 범위 누락", ("누락" if ver["scope_pick"] else _unk()),
         "상한에 걸려 목록에서 빠진 구성요소가 있습니다" if ver["scope_pick"] else
         "선언 범위와 실제 분석 범위가 같다는 근거가 없습니다. 「누락 없음」으로 적지 않습니다"),
        ("명세검증", "명세 형식 검증", _unk(UNKNOWN_FORMAT), "JSON 읽기와 CycloneDX 형식 표기만 확인했습니다"),
        ("종합", "종합 판정", "판정하지 않음", "열람용 보고서입니다. 취약점 유무를 뜻하지 않습니다"),
        ("별첨", "제출자료", f"SBOM 원본 JSON(<code>{esc(source_name)}</code>) · 이 보고서", "원본 JSON 은 이 보고서와 같은 폴더에 둡니다"),
    ]
    sec1 = ('<p class="sec-lead">변환 과정에서 자료를 보강하거나 보안 적합 여부를 새로 판정하지 않았습니다. '
            "결과 칸에는 원본에 있는 값과 그 값으로 센 수만 적습니다.</p>" + '<div class="stack">'
            + table(["구분", "검증 항목", "결과", "판정 / 비고"],
                    [f'<tr><td class="nowrap">{esc(a)}</td><th scope="row">{esc(b)}</th><td>{c}</td><td>{d}</td></tr>' for a, b, c, d in r12],
                    "table--wide") + "</div>")
    sec1 = _section("s1", "1. SBOM 명세 검증 결과보고서", sec1, f"검증 항목 {len(r12)}개")

    # ---- 2. 패키지 리스트
    risky = sorted([r for r in rows if r["status"] != "no-recorded-vulnerability"],
                   key=lambda r: (_STATE_ORDER[r["status"]], -r["severity_rank"], -r["vulnerability_count"], str(r["name"]).lower()))
    quiet = [r for r in rows if r["status"] == "no-recorded-vulnerability"]

    def risk_row(r: dict) -> str:
        cnt = (f'<b class="num">{r["vulnerability_count"]}건</b> {_sev_badge(r["severity"])}' if r["vulnerability_count"]
               else '<span class="muted">기록 없음</span>')
        return (f'<tr data-status="{esc(r["status"])}"><td class="num">{r["index"]}</td><td><b>{esc(r["name"])}</b> <span class="nowrap">{_miss(r["version"])}</span></td>'
                f'<td><span class="{_STATE_CLS[r["status"]]}">{esc(r["status_text"])}</span></td><td>{cnt}</td>'
                f'<td class="nowrap">{_miss(r["recommended"])}</td><td><code>{esc(r["raw_verdict"])}</code></td></tr>')

    risk_head = ["No.", "패키지 · 버전", "보안정보", "취약점 기록", "원본 권고 버전", "원본 결과"]
    sec2 = ('<p class="sec-lead">원본에 없는 정보는 「원본 미기재」로 표시합니다. '
            "보안정보가 있는 패키지를 먼저 보여 주고, 전체 목록은 서식이 요구하는 열 그대로 싣습니다.</p>")
    sec2 += f'<h3 class="sub-h">먼저 확인할 패키지 — {len(risky)}개</h3>'
    if risky:
        sec2 += table(risk_head, [risk_row(r) for r in risky])
    else:
        sec2 += '<p class="note">원본에 악성·취약점·검토 필요 표시가 있는 패키지가 없습니다.</p>'
    sec2 += '<p class="note-sm">취약점 미기록 ≠ 안전 보증. 건수는 원본 레코드 수이며, 「원본 결과」는 SBOM 을 만들 때 체커가 적어 둔 값입니다.</p>'
    if quiet:
        sec2 += '<div class="folds">' + fold("확인된 취약점 기록 없음", table(risk_head, [risk_row(r) for r in quiet]), count=f"{len(quiet)}개") + "</div>"

    ordered = sorted(rows, key=lambda r: (_STATE_ORDER[r["status"]], -r["severity_rank"], r["index"]))
    full_rows = [
        f'<tr data-status="{esc(r["status"])}"><td class="num">{r["index"]}</td><td><b>{esc(r["name"])}</b></td><td class="nowrap">{_miss(r["version"])}</td>'
        f'<td>{_miss(r["area"])}</td><td>{esc(r["ecosystem"])}</td><td class="wrap"><code>{_miss(r["purl"])}</code></td>'
        f'<td>{esc(r["declared_kind"] or r["kind_text"])}</td><td>{_miss(r["parents"])}</td><td>{_ident_cell(r)}</td></tr>' for r in ordered]
    full_tbl = table(["No.", "패키지명", "버전", "구성 영역", "출처(생태계)", "PURL", "의존성 분류", "상위 패키지", "식별 상태"], full_rows, "table--wide",
                     widths=(5, 14, 8, 9, 10, 22, 9, 12, 11))
    sec2 += '<div class="folds">' + fold("전체 패키지 리스트", full_tbl, count=ver["total_text"]) + "</div>"
    sec2 += ('<p class="note-sm">취약·확인 필요 패키지를 먼저 놓았습니다(No. 는 원본 순서). 의존성 분류는 락파일에서 읽은 직접·간접 기록이 있으면 그것을, '
             "없으면 원본 dependencies 의 루트 관계를 따릅니다. 생태계는 PURL 로 구분합니다. 식별 상태는 레지스트리 실재를 확인한 기록이 있을 때만 「식별됨」이고, "
             "PURL 은 모든 구성요소에 만들어지므로 근거가 되지 않습니다.</p>")

    def hashes(r: dict) -> str:
        return "<br>".join(esc(h.get("alg", "해시")) + ": " + esc(h.get("content", "")) for h in r["hashes"] if isinstance(h, dict)) \
            or '<span class="missing">구성요소 해시 미기재</span>'

    def origins(r: dict) -> str:
        bits = []
        if r["registry"]:
            bits.append(f'{esc(_ECOSYSTEM.get(r["registry"], r["registry"]))} 레지스트리')
        if (links := _links(r["origin_refs"])):
            bits.append(links)
        return "<br>".join(bits) or f'<span class="missing">{MISSING}</span>'

    det_rows = [
        f'<tr><td class="num">{r["index"]}</td><td><b>{esc(r["name"])}</b> <span class="nowrap">{_miss(r["version"])}</span></td><td>{_miss(r["type"])}</td>'
        f'<td>{_miss(r["licenses"])}</td><td>{_miss(r["supplier"])}</td><td>{origins(r)}</td>'
        f'<td>{esc(r["declared_kind"]) if r["declared_kind"] else f"<span class=missing>{MISSING}</span>"}</td>'
        f'<td class="wrap"><code>{esc(r["ref"])}</code></td><td class="wrap">{hashes(r)}</td></tr>' for r in rows]
    missing_fields = [
        ("버전", sum(r["version"] == MISSING for r in rows)), ("구성영역", sum(r["area"] == MISSING for r in rows)),
        ("라이선스", sum(r["licenses"] == MISSING for r in rows)), ("공급자", sum(r["supplier"] == MISSING for r in rows)),
        ("배포 출처", sum(not r["origin_refs"] and not r["registry"] for r in rows)), ("구성요소 해시", sum(not r["hashes"] for r in rows)),
    ]
    miss_s = " · ".join(f"{k} {c}/{n}" for k, c in missing_fields if k in ("라이선스", "공급자", "배포 출처", "구성요소 해시"))
    sec2 += '<div class="folds">' + fold("라이선스 · 공급자 · 무결성 상세",
                                        table(["No.", "패키지 · 버전", "유형", "라이선스", "공급자", "배포·저장소 출처", "원본의 의존 분류", "bom-ref", "구성요소 해시"],
                                              det_rows, "table--wide", widths=(5, 13, 9, 10, 9, 13, 9, 17, 15)), count=f"미기재 — {miss_s}") + "</div>"
    # 접어 두어도 위험은 제목 줄에서 보인다 — 종합 상자와 같은 배지·같은 수.
    sec2 = _section("s2", "2. 패키지 리스트", sec2, f"{chips} 전체 {ver['total_text']}")

    # ---- 3. 구성요소 의존관계
    children = v["graph"]
    by_row = {r["ref"]: r for r in rows}
    budget = [_TREE_NODE_LIMIT]

    def node(ref: str, depth: int, path: frozenset) -> str:
        budget[0] -= 1
        r = by_row.get(ref)
        if r:
            vul = (f'<span class="{_SEV_CLS.get(r["severity"], "badge")}">취약점 {r["vulnerability_count"]}건 · {esc(_SEVERITY_KO.get(r["severity"], r["severity"]))}</span>'
                   if r["vulnerability_count"] else '<span class="muted">취약점 0건</span>')
            text = f'<span class="node"><b>{esc(r["name"])}</b> <span class="nowrap">{_miss(r["version"])}</span> <span class="badge">{esc(r["kind_text"])}</span> {vul}</span>'
        else:
            text = f'<span class="node"><b>{esc(label(ref))}</b> <span class="badge badge--warning">참조 미확인</span></span>'
        kids = [k for k in children.get(ref, []) if k not in path]
        sub = ""
        if kids and depth < _TREE_DEPTH_LIMIT and budget[0] > 0:
            inner = ""
            for k in kids:
                if budget[0] <= 0:
                    inner += '<li><span class="muted">… 그림 상한 — 나머지는 옆 표</span></li>'
                    break
                inner += node(k, depth + 1, path | {ref})
            sub = f"<ul>{inner}</ul>"
        return f"<li>{text}{sub}</li>"

    top = children.get(root_ref, []) if root_ref else []
    tree_items = ""
    for b in top:
        if budget[0] <= 0:
            tree_items += '<li><span class="muted">… 그림 상한 — 나머지는 옆 표</span></li>'
            break
        tree_items += node(b, 1, frozenset({root_ref}))
    tree = (f'<div class="card tree"><p class="tree-h">프로그램 → 의존 패키지 (원본에 기록된 관계)</p><ul class="tree-root"><li><span class="node root"><b>{esc(root_name)}</b> '
            f'<span class="badge badge--accent">대상 프로그램</span></span>' + (f"<ul>{tree_items}</ul>" if tree_items else "") + "</li></ul>")
    orphans = [r for r in rows if r["kind"] == "unknown"]
    if orphans:
        names = ", ".join(esc(f'{r["name"]} {r["version"]}') for r in orphans[:30]) + (f" 외 {len(orphans) - 30}개" if len(orphans) > 30 else "")
        tree += f'<p class="note-sm">루트와의 관계가 기록되지 않은 구성요소: {names}</p>'
    tree += f'<p class="note-sm">선은 원본에 기록된 관계입니다. 그림은 {_TREE_DEPTH_LIMIT}단계·{_TREE_NODE_LIMIT}개까지 그리고, 전체 관계는 표에 있습니다.</p></div>'
    known = set(v["by_ref"]) | ({root_ref} if root_ref else set())
    ref_ok, ref_bad = '<span class="badge">참조 확인</span>', '<span class="badge badge--warning">참조 미확인</span>'
    dep_rows = [
        f'<tr><td class="num">{i}</td><td>{esc(label(a))}</td><td><b>{esc(label(b))}</b></td>'
        f'<td>{"프로그램의 직접 사용" if a == root_ref else "원본에 기재된 패키지 의존"}</td>'
        f'<td>{ref_ok if a in known and b in known else ref_bad}</td></tr>'
        for i, (a, b) in enumerate(edges, 1)]
    dep_table = (table(["No.", "상위 구성요소", "하위 구성요소", "관계 설명", "검증 상태"], dep_rows, caption="상위·하위 패키지 관계")
                 if dep_rows else '<p class="note">원본에 기록된 의존관계가 없습니다(미기재 ≠ 의존성 없음).</p>')
    sec3 = ('<p class="sec-lead">원본에 기록된 연결만 그렸습니다. 패키지의 하위 관계가 미기재된 경우, 하위 의존성이 없다는 뜻은 아닙니다.</p>'
            f'<div class="dep-grid">{tree}<div>{dep_table}'
            '<p class="note-sm">검증 상태는 원본의 관계 데이터에 대한 참조 확인입니다(관계의 양 끝이 원본 구성요소에 있는가). 코드 실행·설치·실제 동작 검증을 뜻하지 않습니다.</p>'
            f'<p class="note-sm">관계 해석 근거 — {esc(meta_props.get("gvskb:dependency_graph_basis") or MISSING)}</p></div></div>')
    dangling_chip = f'<span class="badge badge--warning">참조 미확인 {len(v["dangling"])}건</span> ' if v["dangling"] else ""
    sec3 = _section("s3", "3. 구성요소 의존관계", sec3, f"{dangling_chip}기록된 관계 {len(edges)}건")

    # ---- 4. 취약점 기록
    def vrow(item: dict) -> str:
        sev = _severity(item)
        refs = [a.get("ref") for a in item.get("affects") or [] if isinstance(a, dict)]
        names = " / ".join(label(x) for x in refs)
        src = item.get("source") or {}
        url = _safe_url(src.get("url"))
        ident = item.get("id", MISSING)
        cves = sorted(set(_CVE_RE.findall(json.dumps(item.get("advisories") or []))))
        vid = f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(ident)}</a>' if url else esc(ident)
        score = " / ".join(str(x["score"]) for x in item.get("ratings") or [] if isinstance(x, dict) and x.get("score") is not None) or "점수 미기재"
        return (f'<tr><td class="nowrap"><code>{vid}</code><small>{esc(" / ".join(cves))}</small></td><td>{esc(names)}</td>'
                f'<td>{_sev_badge(sev)}<small>{esc(score)}</small></td><td>{esc(item.get("description", MISSING))}</td>'
                f'<td>{esc(item.get("recommendation", MISSING))}</td><td>{esc(src.get("name", MISSING))}</td></tr>')

    def affected_label(item: dict) -> str:
        return " / ".join(label(a.get("ref")) for a in item.get("affects") or [] if isinstance(a, dict))

    vs = sorted(vulns, key=lambda x: (-_RANK.get(_severity(x), -1), affected_label(x)))
    hi = [x for x in vs if _RANK.get(_severity(x), -1) >= 4]
    lo = [x for x in vs if _RANK.get(_severity(x), -1) < 4]
    vhead = ["취약점 ID / CVE", "영향 구성요소", "최고 심각도", "원본 설명", "원본 권고", "근거 정보원"]
    sec4 = ('<p class="sec-lead">동일 CVE의 별도 자문 기록이 있을 수 있습니다. 건수는 원본 레코드 수이며 중복된 피해·사건 수를 뜻하지 않습니다. '
            "취약점의 분석과 조치는 붙임 2(AI체커 점검 결과)에서 다룹니다.</p>")
    if not vulns:
        sec4 += '<p class="note">원본에 취약점 기록이 없습니다(취약점 미기록 ≠ 안전 보증).</p>'
    else:
        if hi:
            sec4 += f'<h3 class="sub-h">치명 · 높음 — {len(hi)}건</h3>' + table(vhead, [vrow(x) for x in hi], "table--wide")
        if lo:
            sec4 += '<div class="folds">' + fold("보통 이하 · 심각도 미기재", table(vhead, [vrow(x) for x in lo], "table--wide"),
                                                count=f"{len(lo)}건") + "</div>"
    by_sev = collections.Counter(_severity(x) for x in vs)
    sev_chips = " ".join(f'<span class="{_SEV_CLS.get(s, "badge")}">{esc(_SEVERITY_KO.get(s, s))} {c}건</span>'
                         for s, c in sorted(by_sev.items(), key=lambda kv: -_RANK.get(kv[0], -1)))
    sec4 = _section("s4", "4. 패키지 취약점 기록", sec4, f"{sev_chips} 전체 {len(vs)}건" if vs else "기록 없음(안전 보증 아님)")

    # ---- 5. 원본과 확인 범위
    metadata_rows = [
        ("대상 프로그램", root_name), ("대상 버전", v["root_version"] or MISSING), ("선언한 검사 범위", v["declared_scope"] or MISSING),
        ("형식", spec), ("문서 식별자", doc.get("serialNumber") or MISSING), ("생성 시각 (원본)", timestamp),
        ("생성 도구", v["tool_text"]), ("룰셋 버전", meta_props.get("gvskb:ruleset_version") or MISSING),
        ("룰셋 지문", meta_props.get("gvskb:ruleset_digest") or MISSING), ("원본 파일 SHA-256", sha),
        ("관계 해석 근거", meta_props.get("gvskb:dependency_graph_basis") or MISSING),
    ]
    code_keys = ("문서 식별자", "룰셋 지문", "원본 파일 SHA-256")
    mrows = [f'<tr><th scope="row">{esc(k)}</th><td class="wrap">{("<code>" + esc(val) + "</code>") if k in code_keys and val != MISSING else _miss(val)}</td></tr>'
             for k, val in metadata_rows]
    frows = [f'<tr><th scope="row">{esc(k)}</th><td class="nowrap">{c} / {n}</td></tr>' for k, c in missing_fields]
    srows = [f'<tr><td><code>{esc(s["manifest"])}</code></td><td>{esc(s["ecosystem"])}</td>'
             f'<td>{"락파일(간접 포함)" if s["source_kind"] == "lockfile" else "매니페스트(직접만)"}</td><td class="num">{s["truncated_count"]}</td></tr>'
             for s in v["sources"]]
    src_tbl = (table(["의존성 목록 파일", "생태계", "읽은 형식", "상한에 잘린 수"], srows, "table--fit")
               if srows else '<p class="note">원본에 의존관계 출처 기록(gvskb:dependency_source)이 없습니다.</p>')
    sec5 = ('<p class="sec-lead">변환 과정에서 자료를 보강하거나 보안 적합 여부를 새로 판정하지 않았습니다.</p>'
            '<div class="prov-grid"><div><h3 class="sub-h">식별·생성 근거</h3>' + table(["항목", "값"], mrows, "table--fit")
            + '<h3 class="sub-h">의존관계를 읽은 곳</h3>' + src_tbl
            + '</div><div><h3 class="sub-h">원본 필드 기재 상태</h3>' + table(["필드", "미기재 구성요소"], frows, "table--fit")
            + '<h3 class="sub-h">이번 변환에서 확인한 것</h3><ul class="dot-list"><li>JSON 읽기와 CycloneDX 형식 표기</li>'
            f"<li>구성요소 참조 중복: {v['duplicate_refs']}건</li><li>기록된 관계의 미식별 참조: {len(v['dangling'])}건</li><li>직접·간접 분류와 취약점의 대상 연결</li></ul>"
            '<p class="note">CycloneDX 전체 스키마 적합성, 라이선스 정책 적합성, 배포 출처·해시 진위, 실제 설치 구성은 이 변환에서 검증하지 않았습니다.</p></div></div>')
    sec5 = _section("s5", "5. 원본과 확인 범위", sec5, "생성 근거 · 원본 해시 · 미기재 현황")

    foot = (f'<footer class="doc-foot">원본: {esc(source_name)} · 구성요소 해시와 원본 JSON 파일 해시는 별개입니다.<br>'
            "이 보고서는 SBOM 열람용이며 기관의 사용 승인·보안성검토 결과를 발급하지 않습니다.</footer>")
    nav = " · ".join(f'<a href="#{k}">{lab}</a>' for k, lab in (("summary", "명세검증 요약"), ("s1-body", "1 결과보고서"), ("s2-body", "2 패키지 리스트"),
                                                               ("s3-body", "3 구성요소 의존관계"), ("s4-body", "4 취약점 기록"), ("s5-body", "5 원본과 확인 범위")))
    toc = f'<nav class="toc" aria-label="구역 바로가기"><span class="muted">바로가기</span> {nav} <span class="muted">— 1~5는 접혀 있으며 누르면 펼쳐집니다</span></nav>'
    body = head + f'<div class="hero">{summary}</div>' + stats + scope_note + toc + sec0 + sec1 + sec2 + sec3 + sec4 + sec5 + foot
    return document(f"{TITLE} — {ATTACHMENT_LABEL.split(' · ')[0]} | {root_name}", BASE_CSS + SBOM_REPORT_CSS + GYEOL_CSS + TABLE_ALIGN_CSS, wrap_long_cells(body))


def render_sbom_html_file(sbom_path, output_path=None) -> str:
    """파일 → 파일. 반환값은 출력 경로. 출력 이름 기본값은 ``<stem>.sbom.html``(``.sbom.cdx.json`` 을 바꾼다)."""
    from pathlib import Path

    source = Path(sbom_path)
    raw = source.read_bytes()
    doc = json.loads(raw.decode("utf-8-sig"))
    if output_path is None:
        name = source.name
        stem = name[: -len(".sbom.cdx.json")] if name.endswith(".sbom.cdx.json") else source.stem
        output_path = source.with_name(f"{stem}.sbom.html")
    out = Path(output_path)
    if out.resolve() == source.resolve():
        raise ValueError("출력 경로가 원본 SBOM 과 같습니다 — 원본을 덮어쓸 수 없습니다.")
    try:
        rendered = render_sbom_html(doc, source_name=source.name, source_sha256=hashlib.sha256(raw).hexdigest())
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"CycloneDX 구조가 예상과 다릅니다: {exc}") from exc
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(embed_fonts(rendered), encoding="utf-8")
    return str(out)

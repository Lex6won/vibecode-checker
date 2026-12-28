"""재현성 골든(0.8-3, 2026-12-05) — 같은 입력에 같은 판정이 나오는가를 **기계가** 확인한다.

왜. 1.0 의 전제는 "이 판정은 다른 PC·다른 날에도 똑같이 난다"다. 지금까지는 벤치마크(탐지율)와 홀드아웃(미탐·오탐)이 숫자로
지켰지만, **발견 목록 자체**가 조용히 흔들려도(줄 번호·룰·결정이 바뀌어도 집계가 같으면) 아무도 몰랐다. 이 모듈은 저장소 안
평가 말뭉치(`eval_corpus/projects/*`)를 돌려 환경에 흔들리지 않는 지문을 만들고, 커밋된 골든(`tests/fixtures/golden_repro_v1.json`)과
대조한다. CI 가 매 PR 에 돈다. 바뀌면 의도한 변경인지 사람이 보고 `gvskb repro update` 로 갱신한다(CHANGELOG 함께).

지문에 **넣지 않는 것**(환경·시각에 따라 달라지는 것): 절대 경로·생성 시각·소요 시간·엔진 버전·룰셋 지문(메타로만 적는다)·
위협정보 캐시 상태(intel_*·unchecked — 그 PC 의 캐시에 달린 사유)·선택 엔진(semgrep) 발견. 의존성 감사는 `scan_path` 가 하지
않으므로 애초에 없다. 필수 엔진이 없는 환경(tree-sitter 미설치)에서는 그 엔진이 필요한 프로젝트를 **건너뛴다**(대조하지 않는다 —
'통과'가 아니다).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .schema import ScanReport

GOLDEN_VERSION = 1
GOLDEN_PATH = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "golden_repro_v1.json"
CORPUS_DIR = Path(__file__).resolve().parents[2] / "eval_corpus" / "projects"

#: 그 PC 의 위협정보 캐시 상태에 따라 붙는 조건부 사유 — 소스 판정 재현성과 무관하므로 지문에서 뺀다.
_INTEL_DEPENDENT_CRITERIA = frozenset({"intel_stale", "intel_old_format", "intel_unsigned", "unchecked"})
#: 선택 엔진 — 깔린 PC 에서만 돈다. 그 발견은 지문 밖(있고 없고가 환경 차이라서).
_OPTIONAL_ENGINES = frozenset({"semgrep"})


def _rel(path: str, target: str) -> str:
    p = str(path).replace("\\", "/")
    t = str(target).replace("\\", "/").rstrip("/") + "/"
    if p.startswith(t):
        p = p[len(t):]
    return p


def fingerprint(report: ScanReport) -> dict:
    """ScanReport → 환경에 흔들리지 않는 지문(dict, JSON 직렬화 가능). 같은 소스·같은 코드면 같아야 한다."""
    from .gate import gate_status

    target = report.target
    rows = []
    for f in report.findings:
        if (f.engine or "") in _OPTIONAL_ENGINES:
            continue
        rows.append([
            _rel(f.location.file, target), int(f.location.line or 0), f.rule_id,
            str(getattr(f.decision, "value", f.decision)), str(getattr(f.severity, "value", f.severity)),
            f.engine or "", bool(f.suppressed),
        ])
    rows.sort()
    g = gate_status(report)
    criteria = sorted(c for c in g["conditional_criteria"] if c not in _INTEL_DEPENDENT_CRITERIA)
    block = sorted(
        [sorted(r.get("criteria") or []), str(r.get("package") or "")] for r in g["block_reasons"]
    )
    cov = report.coverage
    return {
        "scanned_files": sorted(_rel(p, target) for p in report.scanned_files),
        "skipped_count": len(report.skipped_files),
        "findings": rows,
        "finding_count": len(rows),
        "by_decision": _count(r[3] for r in rows),
        "gate": {
            "blocked_source": bool(g["blocked_source"]),
            "source_block_count": int(g["source_block_count"]),
            "block_reasons": block,
            "conditional_criteria": criteria,
            "coverage_gap": str(g["coverage_gap"] or ""),
            "exposure": {k: int(v) for k, v in sorted(g["exposure"].items())},
        },
        "coverage": {
            "complete": bool(getattr(cov, "complete", True)) if cov is not None else True,
            "truncated": bool(getattr(cov, "truncated", False)) if cov is not None else False,
            "oversized_source_count": int(getattr(cov, "oversized_source_count", 0) or 0) if cov is not None else 0,
        },
        "required_engines": sorted(report.engines.required or []),
        "pii_data_files": _pii_data_summary(report.pii_data_files),
    }


def _num(value) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple, set, dict)):
        return len(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _pii_data_summary(value) -> dict | None:
    """0.7.0 데이터 파일 검사 기록 — 검사 수·집계 수만(파일 이름은 환경 무관하지만 길어서 수로 줄인다)."""
    if not isinstance(value, dict):
        return None
    return {"scanned": _num(value.get("scanned")), "aggregated": _num(value.get("aggregated"))}


def _count(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


def available_engines() -> set[str]:
    """이 PC 에서 도는 엔진 이름 집합(필수 엔진 건너뛰기 판단용)."""
    from .scanner import engine_status

    st = engine_status(languages=["python", "javascript", "typescript"])
    return set(st.used or [])


def corpus_projects(corpus_dir: Path = CORPUS_DIR) -> list[Path]:
    return sorted(p for p in corpus_dir.iterdir() if p.is_dir() and not p.name.startswith((".", "_")))


def scan_project(project: Path) -> ScanReport:
    """말뭉치 1개 프로젝트를 재현 조건으로 돈다 — 망분리 모드(온라인 조회 없음), 기본 프로파일."""
    from .scanner import scan_path

    saved = {k: os.environ.get(k) for k in ("GVSKB_MODE", "GVSKB_AUDIT_DIR")}
    os.environ["GVSKB_MODE"] = "offline"
    os.environ["GVSKB_AUDIT_DIR"] = "off"   # 자체 말뭉치 점검은 기관 감사 기록이 아니다
    try:
        return scan_path(project)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def build(corpus_dir: Path = CORPUS_DIR) -> dict:
    """골든 전체 — 프로젝트별 지문 + 메타(비교에는 안 쓰고 사람이 읽는 것)."""
    from . import __version__
    from .contract import CONTRACT_VERSION
    from .scanner import _ruleset_identity

    projects = {}
    for p in corpus_projects(corpus_dir):
        projects[p.name] = fingerprint(scan_project(p))
    ident = _ruleset_identity()
    return {
        "golden_version": GOLDEN_VERSION,
        "meta": {
            "engine_version": __version__,
            "contract_version": CONTRACT_VERSION,
            "ruleset_version": ident.get("ruleset_version"),
            "ruleset_digest": ident.get("ruleset_digest"),
            "note": "비교는 projects 만 한다. meta 는 어느 코드로 만든 골든인지 사람이 읽는 기록이다.",
        },
        "projects": projects,
    }


def compare(golden: dict, current: dict, available: set[str] | None = None) -> dict:
    """골든 vs 현재. 반환 {same:[…], changed:{name: diff}, skipped:{name: reason}, missing:[…], extra:[…]}."""
    available = available_engines() if available is None else available
    gp, cp = golden.get("projects", {}), current.get("projects", {})
    out = {"same": [], "changed": {}, "skipped": {}, "missing": sorted(set(gp) - set(cp)), "extra": sorted(set(cp) - set(gp))}
    for name in sorted(set(gp) & set(cp)):
        need = set(gp[name].get("required_engines") or [])
        lacking = sorted(need - available)
        if lacking:
            out["skipped"][name] = f"필수 엔진 없음: {', '.join(lacking)}"
            continue
        if gp[name] == cp[name]:
            out["same"].append(name)
        else:
            out["changed"][name] = _diff(gp[name], cp[name])
    return out


def _diff(a: dict, b: dict) -> dict:
    d: dict = {}
    fa = {tuple(r) for r in a.get("findings", [])}
    fb = {tuple(r) for r in b.get("findings", [])}
    if fa != fb:
        d["findings_removed"] = sorted(list(r) for r in fa - fb)
        d["findings_added"] = sorted(list(r) for r in fb - fa)
    for key in ("gate", "coverage", "scanned_files", "skipped_count", "pii_data_files", "required_engines"):
        if a.get(key) != b.get(key):
            d[key] = {"golden": a.get(key), "current": b.get(key)}
    return d


def load_golden(path: Path = GOLDEN_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_golden(data: dict, path: Path = GOLDEN_PATH) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Separately maintained language-boundary samples are not physical project files.
    if path.is_file() and "line_samples" not in data:
        prior = load_golden(path)
        if "line_samples" in prior:
            data = {**data, "line_samples": prior["line_samples"]}
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return path


def format_result(result: dict) -> str:
    lines = [f"재현성 골든 — 같음 {len(result['same'])} · 다름 {len(result['changed'])} · 건너뜀 {len(result['skipped'])}"
             f" · 골든에만 {len(result['missing'])} · 현재에만 {len(result['extra'])}"]
    for name, why in result["skipped"].items():
        lines.append(f"  SKIP  {name} — {why}")
    for name in result["missing"]:
        lines.append(f"  MISSING  {name} — 골든에는 있는데 말뭉치에 없다")
    for name in result["extra"]:
        lines.append(f"  EXTRA  {name} — 말뭉치에 새 프로젝트, 골든에 없다(update 필요)")
    for name, d in result["changed"].items():
        lines.append(f"  DIFF  {name}")
        for r in d.get("findings_removed", []):
            lines.append(f"    - {r[0]}:{r[1]} {r[2]} {r[3]}/{r[4]} [{r[5]}]")
        for r in d.get("findings_added", []):
            lines.append(f"    + {r[0]}:{r[1]} {r[2]} {r[3]}/{r[4]} [{r[5]}]")
        for key in ("gate", "coverage", "scanned_files", "skipped_count", "pii_data_files", "required_engines"):
            if key in d:
                lines.append(f"    ~ {key}: {json.dumps(d[key]['golden'], ensure_ascii=False)} → {json.dumps(d[key]['current'], ensure_ascii=False)}")
    return "\n".join(lines)


def is_clean(result: dict) -> bool:
    return not result["changed"] and not result["missing"] and not result["extra"]

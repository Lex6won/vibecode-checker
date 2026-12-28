"""Local review opinions. Counts are advisory and never change checker decisions."""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from uuid import uuid4
from .schema import Finding

ENV_PATH = "GVSKB_FIELD_LABELS"
DEFAULT_PATH = Path.home() / ".gvskb" / "field-labels.jsonl"
VERDICTS = ("tp", "fp", "fn")
MIN_LABELS = 10          # 이보다 적으면 통계로 보지 않는다(우연)
PROBATION_RATE = 0.10    # Tricorder: 10% 이상 보호관찰
DISABLE_RATE = 0.25      # 25% 이상이면 참고로

_lock = threading.RLock()
_cache: dict | None = None
_cache_key: tuple | None = None


def labels_path() -> Path | None:
    """라벨 파일 경로. 꺼져 있으면(`off`) None."""
    raw = os.environ.get(ENV_PATH, "").strip()
    if raw.lower() == "off":
        return None
    return Path(raw) if raw else DEFAULT_PATH


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def _match(f: dict, selector: str, index: int) -> bool:
    if selector.isdigit():
        return index == int(selector)
    if selector.startswith("fp:") or selector.startswith("v1:"):     # 발견 지문(match_fingerprint) — 줄이 밀려도 같은 발견
        return str(f.get("match_fingerprint") or "") == selector.removeprefix("fp:")
    if "@" in selector:
        rule, _, where = selector.partition("@")
        file, _, line = where.rpartition(":")
        loc = f.get("location") or {}
        return (f.get("rule_id") == rule and str(loc.get("file", "")).replace("\\", "/").endswith(file.replace("\\", "/"))
                and (not line or str(loc.get("line")) == line))
    return str(f.get("id", "")).startswith(selector)


def add_label(report_path: str | Path, selector: str, verdict: str, note: str = "", *, path: Path | None = None,
              gate_labels: Path | None = None) -> dict:
    """보고서 JSON 의 발견 하나를 판정해 기록한다. ``verdict='fn'`` 은 `룰@파일:줄` 선택자로 **없는 발견**을 적는다.

    ``gate_labels`` 를 주면 같은 판정을 **정밀도 게이트 라벨 형식**(`scripts/precision_gate.py --labels`)으로도 그 JSON 목록
    파일에 덧붙인다 — 익명화되지 않은 트리·파일·줄이 들어가므로 저장소 **밖**의 파일을 쓴다(0.7.1). 현장 판정이 곧 회귀 게이트가 된다.
    """
    if verdict not in VERDICTS:
        raise ValueError(f"판정은 {VERDICTS} 중 하나여야 합니다: {verdict!r}")
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    findings = data.get("findings") or []
    hit = None
    if verdict == "fn":
        if "@" not in selector:
            raise ValueError("미탐(fn)은 `룰@파일:줄` 로 적습니다")
        rule, _, where = selector.partition("@")
        file, _, line = where.rpartition(":")
        if not rule.strip() or not file.strip() or not line.isdecimal() or int(line) < 1:
            raise ValueError("미탐은 룰@파일:양의 행 번호가 필요합니다.")
        if any(_match(r, selector, i) for i, r in enumerate(findings, 1)):
            raise ValueError("이미 발견된 항목입니다. 항목 번호와 정탐·오탐 판정을 사용하세요.")
        hit = {"rule_id": rule, "location": {"file": file, "line": int(line) if line.isdigit() else 0},
               "engine": None, "confidence": None, "decision": None, "severity": None, "evidence": "",
               "match_fingerprint": None}
    else:
        if not selector.strip():
            raise ValueError("발견을 지정하세요.")
        for i, f in enumerate(findings, 1):
            if _match(f, selector, i):
                if hit is not None:
                    raise LookupError("여러 발견과 일치합니다. 발견 번호로 선택하세요.")
                hit = f
        if hit is None:
            raise LookupError(f"보고서에서 발견을 찾지 못했습니다: {selector!r} (발견 {len(findings)}건)")
    from .scanners.regex_scanner import redact_evidence
    loc = hit.get("location") or {}
    file = str(loc.get("file", "")).replace("\\", "/")
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "checker": data.get("engine_version"),
        "project": _h(str(data.get("target", ""))),
        "rule": hit.get("rule_id"),
        "engine": hit.get("engine"),
        "confidence": hit.get("confidence"),
        "decision": hit.get("decision"),
        "severity": hit.get("severity"),
        "file": _h(file),
        "inspection_id": data.get("inspection_id"),
        "source": (data.get("source_snapshot") or {}).get("content_tree_hash"),
        "profile": data.get("profile_digest"),
        "rules": data.get("ruleset_digest"),
        "scope": (data.get("coverage") or {}).get("input_scope"),
        "language": Path(file).suffix.lower()[:12],
        "line": loc.get("line"),
        "fingerprint": hit.get("match_fingerprint"),       # 0.10 — 줄이 밀려도 같은 발견을 잇는 키(코드가 아니라 해시)
        "verdict": verdict,
        "note": redact_evidence(note or "")[:200],
        "evidence_hash": _h(str(hit.get("evidence") or "")),
    }
    target = path or labels_path()
    if target is None:
        raise RuntimeError(f"{ENV_PATH}=off — 라벨 기록이 꺼져 있습니다")
    target.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        if gate_labels is not None:
            if gate_labels.resolve() == target.resolve():
                raise ValueError("이력과 검증 파일은 구분하세요.")
            gate_row = append_gate_label(gate_labels, data, hit, verdict, record["note"])
        record["case_id"] = hashlib.sha256(json.dumps([
            record["project"],record["file"],record["rule"], record["fingerprint"] or
            [record["line"],record["evidence_hash"]]]).encode()).hexdigest()
        record["event_id"] = uuid4().hex
        prior = next((x for x in reversed(load_labels(target)) if x.get("case_id") == record["case_id"]), {})
        record["previous"] = prior.get("event_id")
        if prior and all(record.get(k) == prior.get(k) for k in ("inspection_id", "verdict", "note", "checker", "profile", "rules", "source")):
            return {**prior, "file_name": file.rsplit("/", 1)[-1][-60:],
                    **({"gate_label":gate_row} if gate_labels else {})}
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    reset_cache()
    if gate_labels is not None:
        record["gate_label"] = gate_row
    record["file_name"] = file.rsplit("/", 1)[-1][-60:]
    return record


def append_gate_label(gate_labels: Path, report: dict, hit: dict, verdict: str, note: str = "") -> dict:
    """정밀도 게이트 라벨 한 줄을 JSON 목록 파일에 덧붙인다(같은 트리·파일·줄·룰이 있으면 판정을 **바꿔 넣는다**).

    게이트 어휘: tp = 반드시 발견돼야 함 · fp = 발견되면 안 됨 · fp-block = 발견은 남아도 차단은 안 됨. 현장 fn(미탐)은 "있어야 하는
    발견"이므로 tp 로 적고 note 에 미탐 표지를 남긴다. tree 는 스냅샷 루트의 마지막 폴더 이름이다.
    """
    loc = hit.get("location") or {}
    tree = str(report.get("target", "")).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    row = {
        "tree": tree,
        "file": str(loc.get("file", "")).replace("\\", "/"),
        "line": int(loc.get("line") or 0),
        "rule": hit.get("rule_id"),
        "verdict": "tp" if verdict in ("tp", "fn") else "fp",
        "note": (("[미탐] " if verdict == "fn" else "") + (note or ""))[:200],
    }
    if hit.get("match_fingerprint"):
        row["fingerprint"] = hit["match_fingerprint"]        # 게이트가 지문으로 먼저 대조한다(줄이 밀려도 라벨이 산다)
    existing: list[dict] = []
    if gate_labels.exists():
        try:
            loaded = json.loads(gate_labels.read_text(encoding="utf-8"))
            if not isinstance(loaded, list) or any(not isinstance(x, dict) or not {"tree","file","line","rule","verdict"} <= x.keys() for x in loaded):
                raise ValueError("검증 자료 형식이 잘못되었습니다. 원본을 보존합니다.")
            existing = loaded
        except (json.JSONDecodeError, OSError) as exc:
            raise ValueError("기존 검증 자료를 읽지 못해 중단했습니다.") from exc
    key = (row["tree"], row["file"], row["line"], row["rule"])
    fp_key = (row["tree"], row["rule"], row.get("fingerprint")) if row.get("fingerprint") else None
    existing = [x for x in existing
                if (x.get("tree"), x.get("file"), x.get("line"), x.get("rule")) != key
                and (fp_key is None or (x.get("tree"), x.get("rule"), x.get("fingerprint")) != fp_key)]
    existing.append(row)
    gate_labels.parent.mkdir(parents=True, exist_ok=True)
    temp = gate_labels.with_name(gate_labels.name + "." + uuid4().hex)
    try:
        temp.write_text(json.dumps(existing, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        temp.replace(gate_labels)
    finally:
        temp.unlink(missing_ok=True)
    return row


def load_labels(path: Path | None = None) -> list[dict]:
    target = path or labels_path()
    if target is None or not target.exists():
        return []
    out = []
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and isinstance(rec.get("rule"), str) and rec.get("verdict") in VERDICTS:
            out.append(rec)
    return out


def stats(path: Path | None = None) -> dict[str, dict]:
    """룰별 {tp, fp, fn, labels, fp_rate, level}. level: ok · probation(≥10%) · disable(≥25%) · insufficient(<10건)."""
    out: dict[str, dict] = {}
    effective = {}
    for rec in load_labels(path):
        key = tuple(rec.get(k) for k in ("project","file","line","rule","fingerprint"))
        effective[rec.get("case_id") or key] = rec
    for rec in effective.values():
        s = out.setdefault(rec["rule"], {"tp": 0, "fp": 0, "fn": 0, "labels": 0, "fp_rate": None, "level": "insufficient"})
        s[rec["verdict"]] += 1
        s["labels"] += 1
    for rule, s in out.items():
        judged = s["tp"] + s["fp"]                     # 미탐은 오탐률 분모가 아니다
        if judged:
            s["fp_rate"] = round(s["fp"] / judged, 3)
        if judged >= MIN_LABELS and s["fp_rate"] is not None:
            s["level"] = "disable" if s["fp_rate"] >= DISABLE_RATE else "probation" if s["fp_rate"] >= PROBATION_RATE else "ok"
    return out


def reset_cache() -> None:
    """Compatibility with older callers. Local reviews are read on demand."""


def attenuate_by_field_labels(findings: list[Finding]) -> list[Finding]:
    """Personal opinions have no authority to downgrade a finding."""
    return findings

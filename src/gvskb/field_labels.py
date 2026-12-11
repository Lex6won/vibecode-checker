"""현장 되먹임 라벨 — 사용자가 보고서를 보고 내린 판정(정탐·오탐·미탐)을 이 PC에 쌓고, 룰별 **현장 오탐률**로 되먹인다.

**왜.** 체커는 말뭉치(라벨 96건·홀드아웃·벤치마크)로 정밀도를 재지만, 사용자는 "내가 본 보고서에서 동의한 발견의 비율"을
느낀다. 지금까지 그 판정(보고서를 Claude 에게 보여 가려낸 오탐·누락)은 어디에도 남지 않아 같은 오탐을 다음 프로젝트에서
다시 만났다. Google Tricorder(Sadowski et al., CACM 2018)는 **실효 오탐률 = 사용자가 조치하지 않은 경고의 비율**을 분석기마다
재서 10% 를 넘으면 보호관찰, 25% 를 넘으면 끈다 — 판단 주체는 도구 작성자가 아니라 사용자다. 같은 장치를 둔다.

**무엇을 남기나(익명).** 룰·엔진·근거·결정·등급·판정·메모·시각·체커 버전과, 프로젝트 경로와 파일 경로의 **해시 앞 12자리**,
파일 이름(경로 없이), 마스킹한 증거 80자. 소스 코드는 남기지 않는다. 파일은 `GVSKB_FIELD_LABELS`(없으면
`~/.gvskb/field-labels.jsonl`). `GVSKB_FIELD_LABELS=off` 면 읽지도 쓰지도 않는다.

**되먹임.** 라벨이 10건 이상인 룰에서 오탐률이 10% 이상이면 그 룰의 차단을 **검토로**, 25% 이상이면 **참고(낮음·검토)** 로
내리고 사유를 감쇄 이력에 남긴다(지우지 않는다 — 발견은 보고서에 그대로 보인다). 정탐 라벨이 늘면 자동으로 풀린다.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from .policy import attenuate
from .schema import Decision, Finding, Severity

ENV_PATH = "GVSKB_FIELD_LABELS"
DEFAULT_PATH = Path.home() / ".gvskb" / "field-labels.jsonl"
VERDICTS = ("tp", "fp", "fn")
MIN_LABELS = 10          # 이보다 적으면 통계로 보지 않는다(우연)
PROBATION_RATE = 0.10    # Tricorder: 10% 이상 보호관찰
DISABLE_RATE = 0.25      # 25% 이상이면 참고로

_lock = threading.Lock()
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
        hit = {"rule_id": rule, "location": {"file": file, "line": int(line) if line.isdigit() else 0},
               "engine": None, "confidence": None, "decision": None, "severity": None, "evidence": "",
               "match_fingerprint": None}
    else:
        for i, f in enumerate(findings, 1):
            if _match(f, selector, i):
                hit = f
                break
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
        "file_name": file.rsplit("/", 1)[-1][-60:],
        "line": loc.get("line"),
        "fingerprint": hit.get("match_fingerprint"),       # 0.10 — 줄이 밀려도 같은 발견을 잇는 키(코드가 아니라 해시)
        "verdict": verdict,
        "note": (note or "")[:200],
        "evidence": redact_evidence(str(hit.get("evidence") or ""))[:80],
    }
    target = path or labels_path()
    if target is None:
        raise RuntimeError(f"{ENV_PATH}=off — 라벨 기록이 꺼져 있습니다")
    target.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    reset_cache()
    if gate_labels is not None:
        record["gate_label"] = append_gate_label(gate_labels, data, hit, verdict, note)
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
            existing = [x for x in loaded if isinstance(x, dict)] if isinstance(loaded, list) else []
        except (json.JSONDecodeError, OSError):
            existing = []
    key = (row["tree"], row["file"], row["line"], row["rule"])
    fp_key = (row["tree"], row["rule"], row.get("fingerprint")) if row.get("fingerprint") else None
    existing = [x for x in existing
                if (x.get("tree"), x.get("file"), x.get("line"), x.get("rule")) != key
                and (fp_key is None or (x.get("tree"), x.get("rule"), x.get("fingerprint")) != fp_key)]
    existing.append(row)
    gate_labels.parent.mkdir(parents=True, exist_ok=True)
    gate_labels.write_text(json.dumps(existing, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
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
        if rec.get("rule") and rec.get("verdict") in VERDICTS:
            out.append(rec)
    return out


def stats(path: Path | None = None) -> dict[str, dict]:
    """룰별 {tp, fp, fn, labels, fp_rate, level}. level: ok · probation(≥10%) · disable(≥25%) · insufficient(<10건)."""
    out: dict[str, dict] = {}
    for rec in load_labels(path):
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
    global _cache, _cache_key
    with _lock:
        _cache, _cache_key = None, None


def _demotions() -> dict[str, dict]:
    """점검 때 쓰는 강등 표(룰 → 통계). 파일의 mtime·크기가 같으면 다시 읽지 않는다."""
    global _cache, _cache_key
    target = labels_path()
    if target is None or not target.exists():
        return {}
    try:
        st = target.stat()
        key = (str(target), st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    with _lock:
        if _cache is not None and _cache_key == key:
            return _cache
    table = {rule: s for rule, s in stats(target).items() if s["level"] in ("probation", "disable")}
    with _lock:
        _cache, _cache_key = table, key
    return table


def attenuate_by_field_labels(findings: list[Finding]) -> list[Finding]:
    """현장 오탐률이 높은 룰의 발견을 낮춘다 — 지우지 않고, 이유와 수치를 감쇄 이력에 남긴다."""
    table = _demotions()
    if not table:
        return findings
    out: list[Finding] = []
    for f in findings:
        s = table.get(f.rule_id)
        if s is None:
            out.append(f)
            continue
        pct = round((s["fp_rate"] or 0) * 100)
        if s["level"] == "disable":
            reason = (f"현장 오탐률 {pct}% (이 PC 의 판정 {s['tp'] + s['fp']}건 중 오탐 {s['fp']}) — 참고로 내림. "
                      f"정탐으로 판정하면 자동으로 풀립니다(`gvskb label`)")
            out.append(attenuate(f, step="field_labels", reason=reason, severity=Severity.low, decision=Decision.warn))
        elif f.decision == Decision.block or f.severity in (Severity.critical, Severity.high):
            reason = (f"현장 오탐률 {pct}% (이 PC 의 판정 {s['tp'] + s['fp']}건 중 오탐 {s['fp']}) — 보호관찰: 차단을 검토로. "
                      f"정탐으로 판정하면 자동으로 풀립니다(`gvskb label`)")
            out.append(attenuate(f, step="field_labels", reason=reason, decision=Decision.warn))
        else:
            out.append(f)
    return out

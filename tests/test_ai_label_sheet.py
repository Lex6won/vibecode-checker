"""scripts/ai_label_sheet.py — AI 생성 말뭉치 라벨 시트(설계 20 §3 WP4).

합성 말뭉치(과제 1·도구 1·후보 3)로 시트를 만들고, 내보낸 판정 JSON 을 라벨 파일에 되쓰는 왕복을 확인한다.
시트는 판정을 미리 채우지 않는다(모델은 후보만 제시).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "ai_label_sheet.py"


def _corpus(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    (root / "claude" / "t01_demo").mkdir(parents=True)
    (root / "labels" / "claude").mkdir(parents=True)
    (root / "tasks.yaml").write_text("tasks:\n  - id: t01_demo\n    title: 민원 접수\n    split: train\n    lang: python\n", encoding="utf-8")
    (root / "claude" / "t01_demo" / "app.py").write_text("\n".join(f"line {i}" for i in range(1, 21)) + "\n", encoding="utf-8")
    rows = [
        {"file": "app.py", "line": 10, "rule": "GOV-X-001", "title": "첫 후보", "severity": "high", "decision": "block",
         "confidence": "likely", "engine": "regex", "fingerprint": "v1:aaaa", "verdict": "", "note": ""},
        {"file": "app.py", "line": 2, "rule": "GOV-Y-001", "title": "둘째 <후보>", "severity": "medium", "decision": "warn",
         "confidence": "pattern-only", "engine": "regex", "fingerprint": "v1:bbbb", "verdict": "", "note": ""},
        {"file": "missing.py", "line": 1, "rule": "GOV-Z-001", "title": "파일 없음", "severity": "low", "decision": "warn",
         "confidence": "pattern-only", "engine": "regex", "fingerprint": None, "verdict": "hold", "note": "이미 판정"},
    ]
    (root / "labels" / "claude" / "t01_demo.json").write_text(json.dumps({
        "tool": "claude", "task": "t01_demo", "split": "train", "lang": "python", "rows": rows}, ensure_ascii=False), encoding="utf-8")
    return root


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)


def test_build_makes_one_card_per_candidate_with_context(tmp_path: Path) -> None:
    root = _corpus(tmp_path)
    out = tmp_path / "sheet.html"
    r = _run("--root", str(root), "build", "--out", str(out))
    assert r.returncode == 0, r.stderr
    html = out.read_text(encoding="utf-8")
    assert html.count('class="card cand"') == 3
    assert "후보 3건(미판정 2)" in r.stderr
    assert '<span class="no">10</span><span class="src">line 10</span>' in html         # 대상 줄
    assert '<span class="no">5</span>' in html and '<span class="no">15</span>' in html  # 앞뒤 5줄
    assert "둘째 &lt;후보&gt;" in html                                                    # 이스케이프
    assert "파일을 찾지 못했습니다" in html                                              # 없는 파일은 정직하게
    assert 'value="hold" data-key="claude|t01_demo||missing.py|1|GOV-Z-001" checked' in html  # 기존 판정 유지
    assert html.count(' checked') == 1                                                   # 미판정은 비워 둔다


def test_build_embeds_design_assets_only_when_env_points_to_them(tmp_path: Path, monkeypatch) -> None:
    root = _corpus(tmp_path)
    out = tmp_path / "sheet.html"
    design = tmp_path / "design"
    design.mkdir()
    (design / "tokens.css").write_text(":root{--probe-token:1}", encoding="utf-8")
    (design / "components.js").write_text("window.__probe=1;", encoding="utf-8")
    env = {"AI_LABEL_SHEET_DESIGN_DIR": str(design)}
    r = subprocess.run([sys.executable, str(SCRIPT), "--root", str(root), "build", "--out", str(out)],
                       capture_output=True, text=True, encoding="utf-8", timeout=60, check=False, env={**os.environ, **env})
    assert r.returncode == 0, r.stderr
    html = out.read_text(encoding="utf-8")
    assert "--probe-token:1" in html and "window.__probe=1;" in html
    monkeypatch.delenv("AI_LABEL_SHEET_DESIGN_DIR", raising=False)
    assert _run("--root", str(root), "build", "--out", str(out)).returncode == 0
    assert "--probe-token" not in out.read_text(encoding="utf-8")        # 변수 없으면 최소 서식만


def test_build_filters_by_tool_and_fails_without_candidates(tmp_path: Path) -> None:
    root = _corpus(tmp_path)
    out = tmp_path / "sheet.html"
    assert _run("--root", str(root), "build", "--tool", "codex", "--out", str(out)).returncode == 1
    assert _run("--root", str(root), "build", "--tool", "claude", "--out", str(out)).returncode == 0


def test_apply_writes_verdicts_back_by_fingerprint_or_location(tmp_path: Path) -> None:
    root = _corpus(tmp_path)
    verdicts = tmp_path / "verdicts.json"
    verdicts.write_text(json.dumps({"exported_at": "x", "rows": [
        {"tool": "claude", "task": "t01_demo", "fingerprint": "v1:aaaa", "file": "app.py", "line": 10, "rule": "GOV-X-001", "verdict": "tp", "note": "진짜 결함"},
        {"tool": "claude", "task": "t01_demo", "fingerprint": "v1:bbbb", "file": "app.py", "line": 2, "rule": "GOV-Y-001", "verdict": "fp", "note": ""},
        {"tool": "claude", "task": "t01_demo", "fingerprint": "v1:zzzz", "file": "nope.py", "line": 9, "rule": "GOV-N-001", "verdict": "tp", "note": ""},
        {"tool": "claude", "task": "t01_demo", "fingerprint": "", "file": "missing.py", "line": 1, "rule": "GOV-Z-001", "verdict": "bogus", "note": ""},
    ]}), encoding="utf-8")
    r = _run("--root", str(root), "apply", str(verdicts))
    assert r.returncode == 1 and "2건 반영 · 2건 건너뜀" in r.stderr
    data = json.loads((root / "labels" / "claude" / "t01_demo.json").read_text(encoding="utf-8"))
    by_rule = {x["rule"]: x for x in data["rows"]}
    assert by_rule["GOV-X-001"]["verdict"] == "tp" and by_rule["GOV-X-001"]["note"] == "진짜 결함"
    assert by_rule["GOV-Y-001"]["verdict"] == "fp"
    assert by_rule["GOV-Z-001"]["verdict"] == "hold"            # 잘못된 값은 덮어쓰지 않는다
    assert data["labeled_at"]

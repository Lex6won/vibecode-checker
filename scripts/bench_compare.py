"""비교 벤치 — Semgrep·Bandit·ESLint(plugin-security)·CodeQL·gitleaks 와 체커를 **같은 말뭉치, 결함 위치 기준**으로 잰다(설계 20 §1·5단계).

왜 위치 기준인가: 도구마다 룰 이름이 달라 "룰이 맞았나"로는 비교가 안 된다. 정답표의 (파일, 줄)에서 ±2줄 안에 **어떤 발견이든**
있으면 그 도구가 그 결함을 잡은 것으로 센다. 오탐은 정상 대조군(안전한 쌍둥이 파일·루트)에 난 발견 전부다 — 룰 접두사로 거르지 않는다
(비교 도구는 거를 수 없으니 체커도 같은 조건). 체커의 홀드아웃 드라이버(run_holdout.py)와 숫자가 다른 이유가 여기 있다.

사용(저장소 루트에서, 운영 venv 파이썬):
  python scripts/bench_compare.py run   [--tools semgrep,bandit,eslint,codeql,gitleaks,gvskb]  # 도구 실행 → eval_corpus/results/tools/
  python scripts/bench_compare.py score [--tools ...] [--corpus l_remote_unauth_2026 ...] # 채점 → eval_corpus/results/compare_tools.{json,md}
  python scripts/bench_compare.py all

비교 도구는 체커 저장소 밖 별도 환경에 있다(설계 20 §6 결정 2): WSL `~/bench-tools/venv`(semgrep·bandit), `~/bench-tools`(eslint + typescript-eslint),
Windows `C:\\coding\\bench-tools\\codeql`(CodeQL CLI, 쿼리 팩은 ~/.codeql/packages), WSL `~/bench-tools/gitleaks/gitleaks`(비밀값 전용 — 기본 룰 설정).
없는 도구는 건너뛰고 결과에 '미실행'으로 남긴다.
도구는 `eval_corpus/projects` 전체에 한 번 돌리고, 말뭉치마다 경로로 걸러 채점한다(CodeQL DB 를 말뭉치마다 만들지 않기 위해).
이 스크립트는 어떤 패키지도 설치하지 않는다 — 이미 설치된 도구를 부르기만 한다.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
PROJECTS = REPO / "eval_corpus" / "projects"
RESULTS = REPO / "eval_corpus" / "results"
TOOLS_DIR = RESULTS / "tools"
LINE_TOL = 2
HOLDOUTS = ("l_remote_unauth_2026", "j_agentic_2026", "k_ts_2026", "m_secrets_2026")
BENCH_DIRS = ("a_minwon_flask", "b_express_api", "c_static_page", "d_llm_chatbot", "e_data_pipeline",
              "f_dependencies", "g_clean_twins", "h_hard_variants", "i_guide_types")
ALL_TOOLS = ("gvskb", "semgrep", "bandit", "eslint", "codeql", "gitleaks")

# 비교 도구 위치 — 환경 변수로 바꿀 수 있다(다른 PC).
WSL_BENCH = os.environ.get("BENCH_WSL_HOME", "/home/easyai/bench-tools")
WSL_NODE_BIN = os.environ.get("BENCH_WSL_NODE_BIN", "/home/easyai/.nvm/versions/node/v22.22.3/bin")
CODEQL = Path(os.environ.get("BENCH_CODEQL", r"C:\coding\bench-tools\codeql\codeql.cmd"))
GITLEAKS = os.environ.get("BENCH_WSL_GITLEAKS", f"{WSL_BENCH}/gitleaks/gitleaks")
SEMGREP_CONFIGS = ("p/security-audit", "p/owasp-top-ten")
CODEQL_SUITES = {
    "python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "javascript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
}
# ESLint 평면 설정은 "설정 파일이 있는 폴더 아래" 파일에만 적용된다 — 대상 루트에 잠시 써 넣고 끝나면 지운다.
# 플러그인은 bench-tools 의 node_modules 를 절대 경로로 import 한다(대상 폴더에는 아무것도 설치하지 않는다).
ESLINT_CONFIG_NAME = "eslint.config.bench.mjs"
ESLINT_CONFIG_TEMPLATE = """// bench_compare.py 가 잠시 써 넣는 비교 측정용 ESLint 설정 — 측정이 끝나면 지워진다.
import security from "{bench}/node_modules/eslint-plugin-security/index.js";
import tseslint from "{bench}/node_modules/typescript-eslint/dist/index.js";
export default [
  {{ ignores: ["**/node_modules/**"] }},
  {{ files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx"],
    languageOptions: {{ ecmaVersion: "latest", sourceType: "module", parserOptions: {{ ecmaFeatures: {{ jsx: true }} }} }},
    plugins: {{ security }}, rules: {{ ...security.configs.recommended.rules }} }},
  {{ files: ["**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
    languageOptions: {{ parser: tseslint.parser, ecmaVersion: "latest", sourceType: "module" }},
    plugins: {{ security }}, rules: {{ ...security.configs.recommended.rules }} }},
];
"""


def _norm(p: str) -> str:
    return p.replace("\\", "/")


def _wsl_path(p: Path) -> str:
    """C:\\coding\\x → /mnt/c/coding/x"""
    s = str(p.resolve())
    drive, rest = s[0].lower(), s[2:]
    return f"/mnt/{drive}{_norm(rest)}"


def _wsl(cmd: str, *, timeout: int = 3600) -> subprocess.CompletedProcess:
    env_prefix = f"export PATH={WSL_NODE_BIN}:$PATH; "
    return subprocess.run(["wsl.exe", "-e", "bash", "-lc", env_prefix + cmd], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def _log(msg: str) -> None:
    print(f"[bench] {msg}", flush=True)


# ── 실행 ───────────────────────────────────────────────────────────────────────────────────────────────────────

def run_semgrep(out: Path) -> dict:
    cfg = " ".join(f"--config {c}" for c in SEMGREP_CONFIGS)
    cmd = (f"{WSL_BENCH}/venv/bin/semgrep scan --metrics=off {cfg} --json --output {_wsl_path(out)} "
           f"--timeout 120 --max-target-bytes 5000000 --no-git-ignore {_wsl_path(PROJECTS)}")
    t = time.time()
    r = _wsl(cmd)
    return {"tool": "semgrep", "seconds": round(time.time() - t, 1), "exit": r.returncode, "configs": list(SEMGREP_CONFIGS),
            "stderr_tail": r.stderr[-800:], "ok": out.exists()}


def run_bandit(out: Path) -> dict:
    cmd = f"{WSL_BENCH}/venv/bin/bandit -r {_wsl_path(PROJECTS)} -f json -o {_wsl_path(out)} -q"
    t = time.time()
    r = _wsl(cmd)
    return {"tool": "bandit", "seconds": round(time.time() - t, 1), "exit": r.returncode, "stderr_tail": r.stderr[-800:],
            "ok": out.exists()}


def run_eslint(out: Path) -> dict:
    cfg = PROJECTS / ESLINT_CONFIG_NAME
    cfg.write_text(ESLINT_CONFIG_TEMPLATE.format(bench=WSL_BENCH), encoding="utf-8")
    t = time.time()
    try:
        cmd = (f"cd {_wsl_path(PROJECTS)} && {WSL_BENCH}/node_modules/.bin/eslint --config ./{ESLINT_CONFIG_NAME} --format json "
               f"--output-file {_wsl_path(out)} --no-error-on-unmatched-pattern --no-warn-ignored .")
        r = _wsl(cmd)
    finally:
        cfg.unlink(missing_ok=True)
    return {"tool": "eslint", "seconds": round(time.time() - t, 1), "exit": r.returncode, "stderr_tail": r.stderr[-800:],
            "ok": out.exists()}


def run_gitleaks(out: Path) -> dict:
    """gitleaks(비밀값 전용) — 기본 룰 설정으로 projects 전체를 디렉터리 모드로 훑는다(git 이력 아님). 발견이 있어도 종료 0."""
    cmd = f"{GITLEAKS} dir {_wsl_path(PROJECTS)} --no-banner -f json -r {_wsl_path(out)} --exit-code 0"
    t = time.time()
    r = _wsl(cmd)
    ok = r.returncode == 0 and out.exists()
    return {"tool": "gitleaks", "seconds": round(time.time() - t, 1), "exit": r.returncode, "stderr_tail": r.stderr[-800:], "ok": ok}


def run_codeql(out_dir: Path) -> dict:
    if not CODEQL.exists():
        return {"tool": "codeql", "ok": False, "reason": f"CodeQL 없음: {CODEQL}"}
    env = dict(os.environ)
    venv_scripts = str(Path(sys.executable).parent)
    env["PATH"] = venv_scripts + os.pathsep + env.get("PATH", "")
    report: dict = {"tool": "codeql", "languages": {}, "ok": True}
    for lang, suite in CODEQL_SUITES.items():
        db = out_dir / f"db-{lang}"
        sarif = out_dir / f"codeql-{lang}.sarif"
        t = time.time()
        if db.exists():
            shutil.rmtree(db, ignore_errors=True)
        c1 = subprocess.run([str(CODEQL), "database", "create", str(db), f"--language={lang}", "--source-root", str(PROJECTS),
                             "--overwrite", "--threads=0"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                            env=env, timeout=3600)
        if c1.returncode != 0:
            report["languages"][lang] = {"ok": False, "stage": "create", "stderr_tail": c1.stderr[-1200:]}
            report["ok"] = False
            continue
        c2 = subprocess.run([str(CODEQL), "database", "analyze", str(db), suite, "--format=sarif-latest", f"--output={sarif}",
                             "--threads=0", "--sarif-add-baseline-file-info"], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", env=env, timeout=7200)
        report["languages"][lang] = {"ok": c2.returncode == 0 and sarif.exists(), "suite": suite,
                                     "seconds": round(time.time() - t, 1), "stderr_tail": c2.stderr[-1200:]}
        if c2.returncode != 0:
            report["ok"] = False
    return report


def run_gvskb(out: Path) -> dict:
    """체커 — 홀드아웃은 루트마다, 벤치 디렉터리는 디렉터리마다 scan_path(드라이버들과 같은 단위)."""
    sys.path.insert(0, str(REPO / "src"))
    os.environ["GVSKB_MODE"] = "offline"
    os.environ.setdefault("GVSKB_TODAY", "2026-10-25")
    os.environ["GVSKB_AUDIT_DIR"] = "off"
    from gvskb.scanner import engine_status, scan_path  # noqa: E402

    t = time.time()
    rows: list[dict] = []
    targets: list[Path] = []
    for name in HOLDOUTS:
        corpus = PROJECTS / name
        manifest = yaml.safe_load((corpus / "manifest.yaml").read_text(encoding="utf-8"))
        roots = sorted({c["root"] for c in manifest["cases"]} | set(manifest.get("negative_roots", [])))
        targets += [corpus / r for r in roots]
    targets += [PROJECTS / d for d in BENCH_DIRS if (PROJECTS / d).is_dir()]
    for tgt in targets:
        rep = scan_path(tgt)
        prefix = _norm(str(tgt.relative_to(PROJECTS)))
        for f in rep.findings:
            rows.append({"path": f"{prefix}/{_norm(f.location.file)}", "line": f.location.line, "rule": f.rule_id,
                         "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                         "decision": f.decision.value, "confidence": f.confidence, "engine": f.engine})
    used = engine_status().used
    out.write_text(json.dumps({"engines": used, "findings": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"tool": "gvskb", "seconds": round(time.time() - t, 1), "ok": True, "engines": used, "count": len(rows)}


def cmd_run(tools: list[str]) -> dict:
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    meta_p = TOOLS_DIR / "run_meta.json"
    meta: dict = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.exists() else {}
    for tool in tools:
        _log(f"{tool} 실행 …")
        try:
            if tool == "semgrep":
                meta[tool] = run_semgrep(TOOLS_DIR / "semgrep.json")
            elif tool == "bandit":
                meta[tool] = run_bandit(TOOLS_DIR / "bandit.json")
            elif tool == "eslint":
                meta[tool] = run_eslint(TOOLS_DIR / "eslint.json")
            elif tool == "codeql":
                meta[tool] = run_codeql(TOOLS_DIR)
            elif tool == "gitleaks":
                meta[tool] = run_gitleaks(TOOLS_DIR / "gitleaks.json")
            elif tool == "gvskb":
                meta[tool] = run_gvskb(TOOLS_DIR / "gvskb.json")
        except Exception as exc:  # noqa: BLE001 — 한 도구의 실패가 다른 도구의 측정을 막으면 안 된다
            meta[tool] = {"tool": tool, "ok": False, "reason": f"{type(exc).__name__}: {exc}"}
        _log(f"{tool}: {'완료' if meta[tool].get('ok') else '실패/미실행'} {meta[tool].get('seconds', '')}s")
        meta_p.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return meta


# ── 파서 — 도구별 출력 → [{path(projects 기준), line, rule}] ─────────────────────────────────────────────────────

def _rel(path: str) -> str | None:
    p = _norm(path)
    low = p.lower()
    for base in (_norm(str(PROJECTS)).lower(), _wsl_path(PROJECTS).lower()):
        if low.startswith(base):
            return p[len(base):].lstrip("/")
    if not p.startswith(("/", "C:", "c:")) and p:
        return p.lstrip("./")      # 이미 상대 경로(ESLint 를 대상 루트에서 돌린 경우 등)
    return None


def parse_semgrep(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for r in data.get("results", []):
        rel = _rel(r.get("path", ""))
        if rel:
            out.append({"path": rel, "line": int(r["start"]["line"]), "rule": r.get("check_id", "")})
    return out


def parse_bandit(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for r in data.get("results", []):
        rel = _rel(r.get("filename", ""))
        if rel:
            out.append({"path": rel, "line": int(r.get("line_number", 0)), "rule": r.get("test_id", "")})
    return out


def parse_eslint(path: Path) -> tuple[list[dict], int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out, fatal = [], 0
    for f in data:
        rel = _rel(f.get("filePath", ""))
        if not rel:
            continue
        for m in f.get("messages", []):
            if m.get("fatal") or not m.get("ruleId"):
                fatal += 1
                continue
            out.append({"path": rel, "line": int(m.get("line") or 0), "rule": m["ruleId"]})
    return out, fatal


def parse_gitleaks(path: Path) -> list[dict]:
    """gitleaks JSON 보고서는 발견 배열이다(없으면 빈 배열). File 은 dir 모드 인자 기준 경로."""
    raw = path.read_text(encoding="utf-8").strip()
    data = json.loads(raw) if raw else []
    out = []
    for r in data or []:
        rel = _rel(r.get("File", ""))
        if rel is not None:
            out.append({"path": rel, "line": int(r.get("StartLine") or 0), "rule": r.get("RuleID", "")})
    return out


def parse_sarif(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    out = []
    for run in data.get("runs", []):
        for r in run.get("results", []):
            for loc in r.get("locations", [])[:1]:
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                line = phys.get("region", {}).get("startLine", 0)
                out.append({"path": _norm(uri).lstrip("/"), "line": int(line or 0), "rule": r.get("ruleId", "")})
    return out


def load_tool_findings(tool: str) -> tuple[list[dict] | None, dict]:
    note: dict = {}
    try:
        if tool == "gvskb":
            p = TOOLS_DIR / "gvskb.json"
            if not p.exists():
                return None, note
            d = json.loads(p.read_text(encoding="utf-8"))
            note["engines"] = d.get("engines")
            return d["findings"], note
        if tool == "semgrep":
            p = TOOLS_DIR / "semgrep.json"
            return (parse_semgrep(p) if p.exists() else None), note
        if tool == "bandit":
            p = TOOLS_DIR / "bandit.json"
            return (parse_bandit(p) if p.exists() else None), note
        if tool == "eslint":
            p = TOOLS_DIR / "eslint.json"
            if not p.exists():
                return None, note
            rows, fatal = parse_eslint(p)
            note["parse_failures"] = fatal
            return rows, note
        if tool == "gitleaks":
            p = TOOLS_DIR / "gitleaks.json"
            return (parse_gitleaks(p) if p.exists() else None), note
        if tool == "codeql":
            rows: list[dict] = []
            found = False
            for lang in CODEQL_SUITES:
                p = TOOLS_DIR / f"codeql-{lang}.sarif"
                if p.exists():
                    found = True
                    rows += parse_sarif(p)
            return (rows if found else None), note
    except Exception as exc:  # noqa: BLE001
        note["parse_error"] = f"{type(exc).__name__}: {exc}"
        return None, note
    return None, note


# ── 정답표 → 위치 목록 ──────────────────────────────────────────────────────────────────────────────────────────

def _lang_of(path: str) -> str:
    ext = Path(path).suffix.lower()
    return {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
            ".ts": "typescript", ".tsx": "typescript", ".html": "html"}.get(ext, "other")


def corpus_truth(name: str) -> dict:
    """{positives: [{id, path, line, lang, note}], negative_files, negative_prefixes}"""
    if name == "benchmark":
        m = yaml.safe_load((REPO / "eval_corpus" / "manifest.yaml").read_text(encoding="utf-8"))
        pos = [{"id": c["id"], "path": _norm(c["file"]), "line": int(c["line"]), "lang": _lang_of(c["file"]),
                "note": c.get("category", "")}
               for c in m["cases"] if c.get("kind") == "vulnerability" and c.get("expect_detected", True) and "line" in c]
        neg_paths = [_norm(p) for p in m.get("negative_control_files", [])]
        return {"positives": pos, "negative_files": neg_paths, "negative_prefixes": [], "skipped_no_line": []}
    corpus = PROJECTS / name
    m = yaml.safe_load((corpus / "manifest.yaml").read_text(encoding="utf-8"))
    # line 이 없는 정답(j 홀드아웃: .vscode/tasks.json 같은 설정 파일)은 파일 단위로 맞춘다 — 그 파일에 어떤 발견이든 있으면 적중.
    pos = [{"id": c["id"], "path": f"{name}/{c['root']}/{_norm(c['file'])}", "line": int(c["line"]) if "line" in c else None,
            "lang": _lang_of(c["file"]), "note": c.get("note", ""), "known_gap": c.get("kind") == "known_gap"}
           for c in m["cases"]]
    file_level = [c["id"] for c in m["cases"] if "line" not in c]
    return {"positives": pos, "negative_files": [], "negative_prefixes": [f"{name}/{r}/" for r in m.get("negative_roots", [])],
            "skipped_no_line": [], "file_level": file_level}


def score_tool(findings: list[dict], truth: dict) -> dict:
    hits = []
    for c in truth["positives"]:
        hit = [f for f in findings if f["path"] == c["path"]
               and (c["line"] is None or abs(f["line"] - c["line"]) <= LINE_TOL)]
        hits.append({**c, "hit": bool(hit), "rules": sorted({f["rule"] for f in hit})[:4]})
    neg_files = set(truth["negative_files"])
    neg_prefixes = tuple(truth["negative_prefixes"])
    neg = [f for f in findings if f["path"] in neg_files or (neg_prefixes and f["path"].startswith(neg_prefixes))]
    by_lang: dict[str, dict] = {}
    for h in hits:
        d = by_lang.setdefault(h["lang"], {"n": 0, "hit": 0})
        d["n"] += 1
        d["hit"] += int(h["hit"])
    n_hit = sum(h["hit"] for h in hits)
    return {"recall": f"{n_hit}/{len(hits)}", "recall_pct": round(100 * n_hit / max(1, len(hits)), 1),
            "by_lang": by_lang, "fp_findings": len(neg), "fp_files": len({f["path"] for f in neg}),
            "fp_rules": sorted({f["rule"] for f in neg})[:12], "cases": hits}


def cmd_score(tools: list[str], corpora: list[str]) -> dict:
    out: dict = {"line_tolerance": LINE_TOL, "generated_at": time.strftime("%Y-%m-%d %H:%M"), "corpora": {}, "tools": {}}
    meta_p = TOOLS_DIR / "run_meta.json"
    out["run_meta"] = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.exists() else {}
    loaded: dict[str, tuple[list[dict] | None, dict]] = {t: load_tool_findings(t) for t in tools}
    for t, (rows, note) in loaded.items():
        out["tools"][t] = {"available": rows is not None, "total_findings": len(rows or []), **note}
    for name in corpora:
        truth = corpus_truth(name)
        entry: dict = {"positives": len(truth["positives"]), "negative_files": truth["negative_files"],
                       "negative_prefixes": truth["negative_prefixes"], "skipped_no_line": truth.get("skipped_no_line", []),
                       "file_level": truth.get("file_level", []), "tools": {}}
        for t, (rows, _) in loaded.items():
            entry["tools"][t] = score_tool(rows, truth) if rows is not None else None
        out["corpora"][name] = entry
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "compare_tools.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    (RESULTS / "compare_tools.md").write_text(render_md(out), encoding="utf-8")
    return out


def render_md(out: dict) -> str:
    L: list[str] = []
    L.append("# 비교 벤치 — 체커 vs Semgrep·Bandit·ESLint·CodeQL·gitleaks (결함 위치 기준)")
    L.append("")
    L.append(f"생성 {out['generated_at']} · 줄 허용 ±{out['line_tolerance']} · 도구 설치 위치는 scripts/bench_compare.py 머리말. "
             "재현율 = 정답표 결함 위치에 어떤 발견이든 있는 비율(룰 이름 무관). 오탐 = 정상 대조군 파일·루트의 발견 전부(룰 접두사로 거르지 않음).")
    L.append("")
    L.append("| 도구 | 실행 | 전체 발견 | 비고 |")
    L.append("|---|---|---|---|")
    for t, info in out["tools"].items():
        meta = out.get("run_meta", {}).get(t, {})
        note = []
        if info.get("engines"):
            note.append("엔진 " + ", ".join(info["engines"]))
        if info.get("parse_failures"):
            note.append(f"파서 실패 {info['parse_failures']}건(발견 아님)")
        if meta.get("configs"):
            note.append("룰셋 " + ", ".join(meta["configs"]))
        if t == "codeql" and meta.get("languages"):
            note.append("스위트 " + "; ".join(f"{k}: {v.get('suite', '?').split(':')[-1]}" for k, v in meta["languages"].items()))
        if meta.get("seconds"):
            note.append(f"{meta['seconds']}s")
        if not info["available"]:
            note.append(meta.get("reason") or meta.get("stderr_tail", "")[-200:] or "출력 없음")
        L.append(f"| {t} | {'예' if info['available'] else '미실행'} | {info['total_findings']} | {' · '.join(note)} |")
    L.append("")
    for name, entry in out["corpora"].items():
        L.append(f"## {name} — 결함 {entry['positives']}곳")
        L.append("")
        if entry.get("skipped_no_line"):
            L.append(f"줄 번호 없는 사례(채점 제외): {', '.join(entry['skipped_no_line'])}")
            L.append("")
        if entry.get("file_level"):
            L.append(f"정답표에 줄 번호가 없는 {len(entry['file_level'])}곳(설정 파일 등)은 **파일 단위**로 맞췄다 — 그 파일에 어떤 발견이든 있으면 적중.")
            L.append("")
        L.append("| 도구 | 재현율 | python | javascript | typescript | 기타 | 오탐 발견 | 오탐 파일 |")
        L.append("|---|---|---|---|---|---|---|---|")
        for t, sc in entry["tools"].items():
            if sc is None:
                L.append(f"| {t} | 미실행 | | | | | | |")
                continue

            def cell(lang: str) -> str:
                d = sc["by_lang"].get(lang)
                return f"{d['hit']}/{d['n']}" if d else "—"

            other = cell("html") if sc["by_lang"].get("html") else cell("other")
            L.append(f"| {t} | **{sc['recall']}** ({sc['recall_pct']}%) | {cell('python')} | {cell('javascript')} | {cell('typescript')} | "
                     f"{other} | {sc['fp_findings']} | {sc['fp_files']} |")
        L.append("")
        tools_avail = [t for t, sc in entry["tools"].items() if sc]
        if tools_avail:
            L.append("<details><summary>사례별 탐지 표</summary>")
            L.append("")
            L.append("| 사례 | 파일:줄 | " + " | ".join(tools_avail) + " |")
            L.append("|---|---|" + "---|" * len(tools_avail))
            first = entry["tools"][tools_avail[0]]["cases"]
            for i, c in enumerate(first):
                marks = ["●" if entry["tools"][t]["cases"][i]["hit"] else "·" for t in tools_avail]
                gap = " (known_gap)" if c.get("known_gap") else ""
                L.append(f"| {c['id']}{gap} | `{c['path'].split('/')[-1]}:{c['line']}` | " + " | ".join(marks) + " |")
            L.append("")
            L.append("</details>")
            L.append("")
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "score", "all"])
    ap.add_argument("--tools", default=",".join(ALL_TOOLS))
    ap.add_argument("--corpus", action="append", help="채점 말뭉치(반복 가능). 기본: 홀드아웃 3종 + benchmark")
    a = ap.parse_args(argv)
    tools = [t.strip() for t in a.tools.split(",") if t.strip()]
    bad = [t for t in tools if t not in ALL_TOOLS]
    if bad:
        ap.error(f"모르는 도구: {bad}")
    corpora = a.corpus or [*HOLDOUTS, "benchmark"]
    if a.cmd in ("run", "all"):
        cmd_run(tools)
    if a.cmd in ("score", "all"):
        out = cmd_score(tools, corpora)
        for name, entry in out["corpora"].items():
            parts = [f"{t}={sc['recall']}/fp{sc['fp_findings']}" if sc else f"{t}=미실행" for t, sc in entry["tools"].items()]
            _log(f"{name}: " + " · ".join(parts))
        _log(f"→ {RESULTS / 'compare_tools.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

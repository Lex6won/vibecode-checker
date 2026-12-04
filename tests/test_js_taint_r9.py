"""9회차 P2 — 실측(2026-12-04, 공개 Electron 파일 관리자 v0.9.5) 오탐 4종의 안전·취약 쌍.

62건 중 ① 기본값 매개변수 헬퍼(`icon(name, className = '')`)가 "출처 추적 불가" 28건 ② 정리 호출 뒤 빈 `.catch(() => {})`
20건 ③ 테스트가 저장소 자신의 파일을 읽어 `vm.runInNewContext` 10건 ④ `scripts/verification/` 검증 스크립트의 포스처·개인정보.
정탐은 늘고 오탐은 줄어야 한다 — 모양마다 **취약 짝**이 그대로 잡히는지 함께 고정한다.
"""
from __future__ import annotations

from gvskb.scanner import is_test_path, scan_code
from gvskb.scanners.ecosystem_surface import judge_electron_source
from gvskb.scanners.js_taint import classify_html_sinks

PATHS = "const paths = {\n  search:'<circle cx=\"1\"/>',\n  folder:'<path d=\"M3\"/>',\n};\n"
ICON = ("function icon(name, className = '') {\n"
        "  return `<svg class=\"${className}\">${Object.hasOwn(paths,name) ? paths[name] : paths.folder}</svg>`;\n}\n")
ESC = "const escapeHtml = (v) => String(v ?? '').replace(/[&<>\"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"


def _states(code: str) -> dict[int, str]:
    return {ln: v.state for ln, v in classify_html_sinks(code).items()}


def _xss(code: str, filename: str = "app.js"):
    r = scan_code(code, filename=filename)
    return [f for f in r.findings if f.rule_id == "KISA-JS-INPUT-04"], r


# ── ① 기본값 매개변수 헬퍼 ──────────────────────────────────────────────────

def test_helper_with_default_param_and_constant_lookup_is_constant() -> None:
    code = PATHS + ICON + (
        "$('#search-icon').innerHTML = icon('search');\n"
        "$('#dlg').innerHTML = icon(kind==='rename'?'rename':'newfolder');\n"
        "button.innerHTML = icon({1:'one',2:'two',4:'four'}[button.dataset.layout]);\n"
        "el.innerHTML = `<div class=\"tab\">${icon('folder')}<span>${escapeHtml(name)}</span></div>`;\n"
    )
    st = _states(code)
    assert st[8] == "const" and st[9] == "const" and st[10] == "const" and st[11] == "sanitized", st
    found, report = _xss(ESC + code)
    assert found == [], [(f.location.line, f.severity_adjusted) for f in found]
    assert any(n["id"] == "HTML-SINK-SANITIZED" for n in report.posture_notes)


def test_default_param_value_from_external_source_is_tainted() -> None:
    """기본값 자체가 외부 출처면 호출자가 인자를 생략했을 때 그 값이 들어간다 — 적대적 짝."""
    code = (
        "function banner(v = location.hash) {\n  return `<b>${v}</b>`;\n}\n"
        "function wrap(v, cls = '') {\n  return `<b class=\"${cls}\">${v}</b>`;\n}\n"
        "el.innerHTML = banner();\n"
        "el.innerHTML = wrap(res.data.title);\n"
        "el.innerHTML = wrap('고정 제목');\n"
    )
    st = _states(code)
    assert st[7] == "tainted" and st[8] == "tainted" and st[9] == "const", st
    found, _ = _xss(code)
    assert sorted(f.location.line for f in found if f.decision.value == "block") == [7, 8]


def test_function_definition_with_call_in_default_is_still_indexed() -> None:
    code = (
        "function row(v, opts = Object.assign({}, DEFAULTS)) {\n  return `<tr><td>${escapeHtml(v)}</td></tr>`;\n}\n"
        "box.innerHTML = row(res.data.name);\n"
    )
    assert _states(ESC + code)[5] == "sanitized"


# ── ① 구조분해 콜백 매개변수 · Object.entries 수신자 ───────────────────────

def test_destructured_entries_of_constant_object_are_constant() -> None:
    code = PATHS + ICON + (
        "const defs = { home: {name:'홈', icon:'folder'}, docs: {name:'문서', icon:'search'} };\n"
        "$('#ws').innerHTML = Object.entries(defs).map(([id,item]) => `<button data-ws=\"${id}\" title=\"${item.name}\">"
        "${icon(item.icon)}<span>${item.name}</span></button>`).join('');\n"
    )
    assert _states(code)[9] == "const"


def test_destructured_entries_of_server_response_are_tainted_including_keys() -> None:
    code = (
        "async function load(){\n"
        "  const data = await (await fetch('/api/ws')).json();\n"
        "  $('#ws').innerHTML = Object.entries(data).map(([id,item]) => `<button data-ws=\"${id}\">x</button>`).join('');\n"
        "  $('#v').innerHTML = Object.values(data).map((item) => `<b>${item.name}</b>`).join('');\n"
        "  $('#k').innerHTML = Object.keys(data).map(k => `<i>${k}</i>`).join('');\n"
        "  $('#safe').innerHTML = Object.entries(data).map(([id,item]) => `<b>${escapeHtml(id)}:${escapeHtml(item.name)}</b>`).join('');\n"
        "}\n"
    )
    st = _states(ESC + code)
    assert st[4] == "tainted" and st[5] == "tainted" and st[6] == "tainted" and st[7] == "sanitized", st


def test_object_pattern_callback_param_inherits_collection_origin() -> None:
    code = (
        "async function load(){\n"
        "  const rows = await (await fetch('/api/rows')).json();\n"
        "  list.innerHTML = rows.map(({name, note}) => `<li>${name}</li>`).join('');\n"
        "  safe.innerHTML = rows.map(({name}) => `<li>${escapeHtml(name)}</li>`).join('');\n"
        "}\n"
        "const groups = [['내 PC', ['a','b']], ['드라이브', ['c']]];\n"
        "menu.innerHTML = groups.map(([label,items]) => `<h4>${label}</h4>` + items.map((i) => `<span>${i}</span>`).join('')).join('');\n"
    )
    st = _states(ESC + code)
    assert st[4] == "tainted" and st[5] == "sanitized" and st[8] == "const", st


# ── ② 정리 호출 뒤 빈 catch ────────────────────────────────────────────────

def _err_lines(code: str, filename: str = "desktop/main.cjs") -> list[int]:
    r = scan_code(code, filename=filename)
    return sorted(f.location.line for f in r.findings if f.rule_id.startswith("KISA-JS-ERR-0"))


def test_cleanup_chains_with_empty_catch_are_not_swallowed_exceptions() -> None:
    code = (
        "async function stop(){\n"
        "  await browser.close().catch(() => {});\n"
        "  pending.finally(() => { if (active === pending) active = undefined; }).catch(() => {});\n"
        "  try { Promise.resolve(reader.cancel()).catch(() => {}); } catch {}\n"
        "  if (!shellShutdown) shellShutdown = Promise.resolve().then(() => shellMenus.close()).catch(() => {});\n"
        "  if (page) await capture('failure.png').catch(() => {});\n"
        "  await page?.screenshot({ path: path.join(root, 'failure.png') }).catch(() => {});\n"
        "}\n"
    )
    assert _err_lines(code) == []


def test_ordinary_work_with_empty_catch_is_still_a_finding() -> None:
    code = (
        "function save(u){\n"
        "  saveUser(u).catch(() => {});\n"
        "  fetchKeys().catch(e => { console.error(e); });\n"
        "  db.close().catch(() => {});\n"
        "  loadSession().catch(() => {});\n"
        "}\n"
    )
    assert _err_lines(code) == [2, 3, 5]


# ── ③ eval 계열에 저장소 자신의 파일 ───────────────────────────────────────

SELF_EVAL = (
    "const fs = require('node:fs');\nconst path = require('node:path');\nconst vm = require('node:vm');\n"
    "const source = fs.readFileSync(path.join(__dirname, 'main.cjs'), 'utf8');\n"
    "vm.runInNewContext(source, { require, console });\n"
    "vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'preload.cjs'), 'utf8') + '\\nx;', {});\n"
    "vm.runInNewContext(await fs.readFile(path.join(__dirname, 'store.cjs'), 'utf8'), {\n"
    "  module: {}, require,\n});\n"
)


def _eval_findings(code: str, filename: str):
    r = scan_code(code, filename=filename)
    return [f for f in r.findings if f.rule_id in ("KISA-JS-INPUT-02", "KISA-JS-API-02")], r


def test_test_file_evaluating_its_own_repo_source_is_a_note_not_a_finding() -> None:
    found, report = _eval_findings(SELF_EVAL, "desktop/main-ipc.test.cjs")
    assert found == [], [(f.location.line, f.rule_id) for f in found]
    notes = [n for n in report.posture_notes if n["id"] == "EVAL-SELF-SOURCE"]
    assert len(notes) == 1 and "3곳" in notes[0]["title"] and notes[0]["level"] == "info"


def test_runtime_file_evaluating_its_own_source_is_lowered_not_removed() -> None:
    found, report = _eval_findings(SELF_EVAL, "desktop/loader.cjs")
    assert len(found) == 3
    for f in found:
        assert f.decision.value == "warn" and "→ low" in (f.severity_adjusted or "")
        assert f.adjustments[-1]["step"] == "eval_self_source"
    assert not [n for n in report.posture_notes if n["id"] == "EVAL-SELF-SOURCE"]


def test_eval_with_external_input_in_test_file_stays_blocked() -> None:
    code = (
        "const fs = require('node:fs');\nconst path = require('node:path');\nconst vm = require('node:vm');\n"
        "vm.runInNewContext(fs.readFileSync(path.join(__dirname, req.query.f), 'utf8'), {});\n"
        "vm.runInNewContext(req.body.code, {});\n"
        "const userPath = process.argv[2];\n"
        "eval(fs.readFileSync(userPath, 'utf8'));\n"
        "const remote = await (await fetch(url)).text();\n"
        "vm.runInNewContext(remote, {});\n"
    )
    found, report = _eval_findings(code, "desktop/x.test.cjs")
    assert sorted(f.location.line for f in found) == [4, 5, 7, 9]
    assert all(f.decision.value == "block" for f in found), [(f.location.line, f.decision) for f in found]
    assert not [n for n in report.posture_notes if n["id"] == "EVAL-SELF-SOURCE"]


# ── ④ 검증 스크립트 경로 ───────────────────────────────────────────────────

def test_verification_scripts_are_test_paths_but_runtime_verify_modules_are_not() -> None:
    assert is_test_path("scripts/verification/verify-display-selection.cjs")
    assert is_test_path("scripts/verification/measure-navigation.cjs")
    assert is_test_path("tools/verify/check-build.js")
    assert is_test_path("verify-launcher.cjs")
    assert is_test_path("measure-startup.mjs")
    # 본인확인·이메일 인증 모듈은 운영 코드다 — 개인정보 발견을 낮추면 안 된다.
    assert not is_test_path("app/verify/views.py")
    assert not is_test_path("src/verification/service.js")
    assert not is_test_path("src/verify.js")


def test_electron_ipc_posture_in_verification_script_is_lowered_but_kept_in_main() -> None:
    code = (
        "const { ipcMain } = require('electron');\nconst fs = require('node:fs/promises');\n"
        "ipcMain.handle('pane:read', async (_event, target) => {\n  return fs.readFile(target, 'utf8');\n});\n"
    )
    main = [f for f in judge_electron_source(code, "desktop/main.cjs") if f.rule_id == "GOV-ELECTRON-IPC-BRIDGE-001"]
    test = [f for f in judge_electron_source(code, "scripts/verification/verify-display.cjs")
            if f.rule_id == "GOV-ELECTRON-IPC-BRIDGE-001"]
    assert len(main) == 1 and not main[0].adjustments
    assert len(test) == 1 and test[0].adjustments[-1]["step"] == "test_path"
    assert "→ low" in (test[0].severity_adjusted or "") and test[0].decision.value == "warn"

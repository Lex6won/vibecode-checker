"""HTML 삽입(DOM XSS) 정책 — 2026-12-04(8회차 구조 개선 WP1).

실측(공공 대시보드 프로젝트 app.js): innerHTML 213곳 중 81곳이 자체 정화 함수 `esc()`(본문 확인)를 거쳤는데도
"정화 추론 경고" 로 전부 나열돼 보고서 201건 중 105건이 이 룰이었다. 정화가 확인된 삽입은 발견이 아니라 관찰이다.
- const·sanitized → 발견 없음 + 관찰 메모(`HTML-SINK-SANITIZED`) 한 줄
- unknown → 경고(정밀 검토) 그대로 · tainted → js-taint 의 차단 그대로
해석 보강: 여러 줄 콜백 본문의 선언 · `Math.*` 산술 · 여러 줄로 이어지는 `esc(` 호출.
"""
from __future__ import annotations

from gvskb.scanner import scan_code

ESC = "function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');}\n"


def _xss(code: str, filename: str = "app.js"):
    r = scan_code(ESC + code, filename=filename)
    return [f for f in r.findings if f.rule_id == "KISA-JS-INPUT-04"], r


def test_sanitized_interpolations_are_not_findings_but_a_note() -> None:
    code = (
        "async function load(){\n"
        "  const d = await (await fetch('/api/x')).json();\n"
        "  let h = '';\n"
        "  d.rows.forEach(function(f){ h += '<tr><td>' + esc(f.name) + '</td><td>' + esc(f.note) + '</td></tr>'; });\n"
        "  document.getElementById('box').innerHTML = '<table>' + h + '</table>';\n"
        "  document.getElementById('msg').innerHTML = '<b>' + esc(d.title) + '</b>';\n"
        "}\n"
    )
    found, report = _xss(code)
    assert found == [], [(f.location.line, f.severity_adjusted) for f in found]
    notes = [n for n in report.posture_notes if n["id"] == "HTML-SINK-SANITIZED"]
    assert len(notes) == 1 and "2곳" in notes[0]["title"] and notes[0]["level"] == "info"
    assert any(":6" in x or ":7" in x for x in notes[0]["files"])


def test_unknown_origin_stays_a_warning_and_url_origin_stays_blocked() -> None:
    code = (
        "function show(el, label){\n"
        "  el.innerHTML = '<span>' + label + '</span>';\n"           # 매개변수 — 출처 미상 → 경고
        "}\n"
        "function reflect(){\n"
        "  const q = new URLSearchParams(location.search).get('q');\n"
        "  document.getElementById('out').innerHTML = '<p>' + q + '</p>';\n"   # URL → 오염
        "}\n"
    )
    r = scan_code(ESC + code, filename="app.js")
    xss = {f.location.line: f for f in r.findings if f.rule_id == "KISA-JS-INPUT-04"}
    assert xss[3].decision.value == "warn" and xss[3].engine == "regex"
    assert xss[7].decision.value == "block" and xss[7].engine == "js-taint"
    assert not [n for n in r.posture_notes if n["id"] == "HTML-SINK-SANITIZED"]


def test_multiline_function_callback_declares_its_own_variables() -> None:
    code = (
        "function render(list){\n"
        "  var box = document.getElementById('b');\n"
        "  box.innerHTML = list.map(function(f){\n"
        "    var chk = SEL.has(f.code) ? 'checked' : '';\n"
        "    return '<label><input type=\"checkbox\" ' + chk + '> ' + esc(f.name) + ' (' + esc(f.code) + ')</label>';\n"
        "  }).join('');\n"
        "}\n"
    )
    found, _ = _xss(code)
    assert found == [], [(f.location.line, f.severity_adjusted) for f in found]


def test_math_arithmetic_is_not_html() -> None:
    code = (
        "function size(avail){\n"
        "  var side = Math.max(430, Math.min(avail / RATIO, 860));\n"
        "  var width = side * RATIO;\n"
        "  document.getElementById('b').innerHTML = '<div style=\"height:' + side + 'px;width:' + width + 'px\"></div>';\n"
        "}\n"
    )
    found, _ = _xss(code)
    assert found == []


def test_multiline_sanitizer_call_is_followed() -> None:
    code = (
        "function info(d, n){\n"
        "  var el = document.getElementById('i');\n"
        "  el.innerHTML = esc('평가 ' + d.total + '개월 중 ' + d.strong + '개월 이상 반복된 사업장 '\n"
        "    + d.rows.length.toLocaleString() + '건 · 의심 ' + n + '건');\n"
        "}\n"
    )
    found, _ = _xss(code)
    assert found == []


def test_fake_sanitizer_name_is_still_reported() -> None:
    """이름만 정화인 지역 함수는 인정하지 않는다 — 적대적 검증(2026-08-08)의 경계 그대로."""
    code = (
        "function sanitizeMaybe(h){ return h.trim(); }\n"
        "function show(){\n"
        "  const q = new URLSearchParams(location.search).get('q');\n"
        "  document.getElementById('o').innerHTML = sanitizeMaybe(q);\n"
        "}\n"
    )
    r = scan_code(code, filename="app.js")
    assert any(f.rule_id == "KISA-JS-INPUT-04" and f.decision.value == "block" for f in r.findings)


def test_folder_scan_carries_the_omission_note(tmp_path) -> None:
    """폴더 점검에서도 관찰 메모가 보고서에 실린다(파일마다 도는 scan_code 가 바깥 수집기에 적는다)."""
    from gvskb.scanner import scan_path

    (tmp_path / "app.js").write_text(
        ESC + "async function load(){\n  const d = await (await fetch('/api/x')).json();\n"
        "  document.getElementById('b').innerHTML = '<b>' + esc(d.title) + '</b>';\n}\n", encoding="utf-8")
    report = scan_path(tmp_path)
    notes = [n for n in report.posture_notes if n["id"] == "HTML-SINK-SANITIZED"]
    assert len(notes) == 1 and "1곳" in notes[0]["title"] and notes[0]["files"] == ["app.js:4"]
    assert not any(f.rule_id == "KISA-JS-INPUT-04" for f in report.findings)

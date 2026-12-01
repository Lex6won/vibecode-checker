"""JS·TS 요청 값 추적(js-flow) — 7회차 독립 적대적 검증(2026-12-01, 0.6.9 후보) 사례 212건의 회귀 시험.

사례는 `tests/corpus/js_flow_adv_r7.json`: A 처음 보는 코드(안전 59·취약 47), B 겨냥 — 반사 XSS·SQL 싱크, Next 출처, 문장 순서
(안전 33·취약 40·탐침 8), C 회귀(안전 10·취약 10), D 미끼 5(안전으로 분류). 구현과 무관한 세션이 썼다. 1~6회차와 같은 방식으로
공개 입구(`scan_code`)와 직접 호출(`scan_js_flows(strict=True)`)을 둘 다 단정한다. 탐지 판정은 검증 세션과 같다: 같은 룰이 표시된
위험한 자리·호출 줄 가운데 하나의 ±2 안에 있으면 탐지.

이 회차가 드러낸 경계 셋은 고쳐서 탐지로 고정한다(A-V09·A-V38·B-V39·B-V04):
- `const errors = validationResult(req)` 의 결과는 요청을 들여다본 값이 아니다 — 체인이 검사한 필드만 침묵한다.
- `next/*` 를 가져오지 않는 앱 라우터 페이지(`app/**/page.tsx`)도 분석한다(fs·DB 만 쓰는 서버 컴포넌트).
- 헬퍼 안에서 매개변수가 닿는 위험한 자리보다 뒤에서만 쓰였으면 호출부가 값을 넘기고 문장 순서 판정이 그 자리를 보고한다.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

CORPUS = json.loads((Path(__file__).parent / "corpus" / "js_flow_adv_r7.json").read_text(encoding="utf-8"))["cases"]

#: 설계상 침묵 — 탐침(취약하지만 주장과 일치하는 침묵). 그 쓰임이 검사인지·언제 실행되는지는 판단하지 않는다.
SILENT_BY_DESIGN: dict[str, str] = {
    "B-V03": "도달 불가 분기 안의 검사 — 분기의 도달 가능성은 판단하지 않는다",
    "B-V05": "다른 처리 함수가 같은 필드를 검사 — 파일 단위 필드 쓰임은 순서와 무관(원칙 4)",
    "B-V06": "싱크 뒤에 실행되는 `res.on('finish')` 콜백 안의 검사 — 안쪽 함수는 언제 실행되는지 모른다(앞선 것으로 친다)",
    "B-V42": "`withAuth(...)` 로 감싼 export — 모르는 래퍼 안의 처리 함수는 보지 않는다",
    "B-V43": "`next/headers` 의 `headers().get()` — 출처로 보지 않는다(다음 단계 과제)",
}
#: 놓치는 취약 사례 — 이 회차에서는 전부 고쳤다.
KNOWN_MISSES: dict[str, str] = {}
#: 보고가 남는 안전 사례. 비어 있어야 한다.
KNOWN_REPORTS: dict[str, str] = {}


def _hit(found: list[tuple[str, int]], case: dict) -> bool:
    lines = case["sink_lines"] + case["call_lines"]
    return any(rule == case["rule"] and any(abs(line - t) <= 2 for t in lines) for rule, line in found)


def _public(case: dict) -> list[tuple[str, int]]:
    from gvskb.scanner import scan_code

    return [(f.rule_id, f.location.line) for f in scan_code(case["code"], filename=case["file"]).findings
            if f.engine == "js-flow"]


def _direct(case: dict) -> list[tuple[str, int]]:
    from gvskb.scanners._ts_parse import parse
    from gvskb.scanners.js_web_flows import scan_js_flows

    root, src = parse(case["code"], case["file"])
    return [(rule, line) for rule, line, *_ in scan_js_flows(root, src, case["file"], strict=True)]


def _expected_report(case: dict) -> bool:
    if case["kind"] == "safe":
        return case["id"] in KNOWN_REPORTS
    return case["id"] not in SILENT_BY_DESIGN and case["id"] not in KNOWN_MISSES


@pytest.mark.parametrize("case", CORPUS, ids=[c["id"] for c in CORPUS])
def test_round7_case(case: dict) -> None:
    expected = _expected_report(case)
    for how, found in (("scan_code", _public(case)), ("direct", _direct(case))):
        reported = bool(found) if case["kind"] == "safe" else _hit(found, case)
        assert reported == expected, (how, case["id"], case["why"], found)


def test_round7_corpus_shape_and_lists() -> None:
    parts = [(c["part"], c["kind"]) for c in CORPUS]
    assert parts.count(("A", "safe")) == 59 and parts.count(("A", "vuln")) == 47
    assert parts.count(("B", "safe")) == 33 and parts.count(("B", "vuln")) == 48      # 취약 40 + 탐침 8
    assert parts.count(("C", "safe")) == 10 and parts.count(("C", "vuln")) == 10
    assert parts.count(("D", "safe")) == 5 and len(CORPUS) == 212
    ids = {c["id"] for c in CORPUS}
    assert set(SILENT_BY_DESIGN) | set(KNOWN_MISSES) | set(KNOWN_REPORTS) <= ids
    assert all(c["probe"] for c in CORPUS if c["id"] in SILENT_BY_DESIGN)


def test_fixed_boundaries_name_only_unchecked_fields() -> None:
    """고친 경계 — 보고가 나되 검사한 필드(`body('title')` 체인)는 지목하지 않는다."""
    from gvskb.scanner import scan_code

    by_id = {c["id"]: c for c in CORPUS}
    for cid, must, must_not in (("A-V09", "body.content", "body.title"), ("B-V04", "query.file", None)):
        c = by_id[cid]
        ev = [f.evidence for f in scan_code(c["code"], filename=c["file"]).findings if f.engine == "js-flow"]
        assert ev and all(must in e for e in ev), (cid, ev)
        if must_not:
            assert all(must_not not in e for e in ev), (cid, ev)


def test_express_validator_result_variable_is_not_a_view() -> None:
    """`const errors = validationResult(req)` 는 요청 전체를 본 값이 아니다 — 체인이 검사하지 않은 필드는 보고한다.
    체인이 검사한 필드만 쓰면 조용하다."""
    from gvskb.scanner import scan_code

    head = ("const express = require('express');\nconst { body, validationResult } = require('express-validator');\n"
            "const app = express();\napp.use(express.json());\n")
    loud = head + ("app.post('/n', body('title').isLength({ max: 80 }), (req, res) => {\n"
                   "  const errors = validationResult(req);\n"
                   "  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });\n"
                   "  res.send('<div>' + req.body.content + '</div>');\n});\n")
    quiet = loud.replace("req.body.content", "req.body.title")
    assert [f.rule_id for f in scan_code(loud, filename="x.js").findings if f.engine == "js-flow"] == ["KISA-JS-INPUT-13"]
    assert not [f for f in scan_code(quiet, filename="x.js").findings if f.engine == "js-flow"]


def test_app_router_page_without_next_import_is_analysed_but_plain_react_is_not() -> None:
    """`app/**/page.tsx` 는 `next/*` import 가 없어도 켠다. 일반 React 의 `components/Page.tsx` 는 켜지 않는다."""
    from gvskb.scanner import scan_code

    code = ("import fs from 'fs';\n"
            "export default async function Page({ params }: { params: Promise<{ slug: string }> }) {\n"
            "  const { slug } = await params;\n"
            "  const md = fs.readFileSync(`./content/${slug}.md`, 'utf8');\n"
            "  return <article>{md}</article>;\n}\n")
    for fn in ("app/docs/[slug]/page.tsx", "src/app/(docs)/[slug]/page.tsx", "app/layout.tsx"):
        assert [f.rule_id for f in scan_code(code, filename=fn).findings if f.engine == "js-flow"] == ["KISA-JS-INPUT-03"], fn
    for fn in ("components/Page.tsx", "src/views/page.tsx", "lib/+page.ts", "pages/docs.tsx"):
        assert not [f for f in scan_code(code, filename=fn).findings if f.engine == "js-flow"], fn


def test_helper_check_after_sink_is_reported_but_before_is_quiet() -> None:
    """헬퍼 안의 검사가 싱크 뒤면 보고(그 자리의 첫 실행은 검사 없이 일어난다), 앞이면 침묵."""
    from gvskb.scanner import scan_code

    tmpl = ("const express = require('express');\nconst fs = require('fs');\nconst path = require('path');\n"
            "const app = express();\nconst DIR = '/srv/attach';\n\n"
            "function load(f) {{\n{body}\n}}\n\n"
            "app.get('/attach', (req, res) => {{\n  const data = load(req.query.file);\n  res.send(data);\n}});\n")
    after = tmpl.format(body="  const d = fs.readFileSync(path.join(DIR, f));\n  if (f.includes('..')) throw new Error('bad');\n  return d;")
    before = tmpl.format(body="  if (f.includes('..')) throw new Error('bad');\n  const d = fs.readFileSync(path.join(DIR, f));\n  return d;")
    found = [(f.rule_id, f.location.line) for f in scan_code(after, filename="x.js").findings if f.engine == "js-flow"]
    assert found == [("KISA-JS-INPUT-03", 8)], found
    assert not [f for f in scan_code(before, filename="x.js").findings if f.engine == "js-flow"]


PROBES = json.loads((Path(__file__).parent / "corpus" / "js_flow_r7_fix_probes.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", PROBES, ids=[c["id"] for c in PROBES])
def test_round7_fix_boundary_probe(case: dict) -> None:
    """고친 경계를 겨냥한 탐침 — 정제 체인·checkSchema·matchedData, 앱 라우터 밖의 `page.tsx`, 헬퍼 안 검사 위치(try·파생 경로·
    다른 헬퍼·else·finally·반복문·다른 매개변수)."""
    from gvskb.scanner import scan_code

    found = [(f.rule_id, f.location.line) for f in scan_code(case["code"], filename=case["file"]).findings if f.engine == "js-flow"]
    assert bool(found) == (case["kind"] == "vuln"), (case["id"], found)

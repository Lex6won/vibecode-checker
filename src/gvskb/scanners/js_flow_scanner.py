"""JS·TS 요청 값 추적 엔진(`js-flow`) 어댑터 — **선택 설치**(tree-sitter, `pip install vibecode-checker[ts]`).

분석은 :mod:`.js_web_flows` 가 한다. 이 어댑터는 파일을 거르고(JS·TS, 서버 프레임워크 표지), 공용 파서(:mod:`._ts_parse`)의
결과를 넘기고, 발견을 만든다. 발견은 전부 근거 '유력'·결정 **검토**다 — Python 판(`python-flow`)과 같은 사유 문구로 감쇄한다.

엔진 순위(`policy.ENGINE_PRECISION`)에 넣지 않는다(순위 0). 같은 룰·같은 줄을 정규식·`js-taint` 가 이미 보고했으면 그쪽이 남는다.
필수 엔진도 아니다 — 없으면 이 발견만 빠지고 판정 기준은 같다. 줄 단위 대체 분석은 두지 않는다.
"""
from __future__ import annotations

from ..schema import Finding
from ._ts_parse import load_languages, parse
from .base import ScannerAdapter
from .regex_scanner import InlineIgnores, build_finding, lookup_rule

ENGINE = "js-flow"
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_JS_LANGS = {"javascript", "typescript", "js", "ts"}
_REASON = ("웹 요청 값이 변수·함수를 거쳐 이 자리에 닿고, 이 파일에서 그 값을 검사한 흔적을 찾지 못했습니다. "
           "다른 파일·프레임워크 설정에서 검사한다면 수용 예외로 기록하고, 아니라면 조치하세요")


class JsFlowScanner(ScannerAdapter):
    name = ENGINE

    def is_available(self) -> bool:
        return load_languages() is not None

    def scan(self, code: str, *, filename: str = "<memory>", language: str | None = None,
             scenario: str | None = None, profile: str = "public-default-strict",
             categories: set[str] | None = None) -> list[Finding]:
        from ..policy import attenuate
        from ..schema import Decision
        from .flow_skips import record
        from .js_web_flows import EMITTED_RULE_IDS, MAX_BYTES, has_framework_marker, scan_js_flows

        low = filename.lower()
        if not (low.endswith(_JS_SUFFIXES) or (language or "").lower() in _JS_LANGS):
            return []
        # 개인정보 평문 저장·로그 흐름(pii_flows, 2026-12-04) — 서버 표지와 무관하다(스크립트·브라우저 코드도 파일에 쓴다).
        # 값싼 선별(저장·로그 싱크 + 개인정보 이름 힌트)을 통과한 파일만 파싱한다.
        pii_findings = self._pii_findings(code, filename, categories)
        if not has_framework_marker(code, filename):
            return pii_findings                             # 파서도 부르지 않는다(라이브러리·브라우저 코드 대부분)
        if categories:
            wanted = {r for r in EMITTED_RULE_IDS if (lookup_rule(r) or {}).get("category") in categories}
            if not wanted:
                return []
        if not self.is_available():
            record(ENGINE, "error", filename)
            return pii_findings
        if len(code.encode("utf-8")) > MAX_BYTES:
            record(ENGINE, "too_large", filename)           # 서버 표지가 있는데 너무 커서 이 분석을 건너뛴다
            return []
        parsed = parse(code, filename)
        if parsed is None:
            record(ENGINE, "parse_error", filename)
            return pii_findings
        root, src = parsed
        hits = scan_js_flows(root, src, filename)
        if not hits:
            return pii_findings
        ignores = InlineIgnores(code, "javascript")
        out: list[Finding] = list(pii_findings)
        for rule_id, line_no, evidence, confidence in hits:
            rule = lookup_rule(rule_id)
            if rule is None or (categories and rule["category"] not in categories):
                continue
            if ignores.suppresses(line_no, rule_id, confidence):
                continue
            finding = build_finding(rule, filename=filename, line_no=line_no, evidence=evidence,
                                    engine=ENGINE, confidence=confidence)
            if finding.decision == Decision.block:
                finding = attenuate(finding, step="web_flow", decision=Decision.warn, reason=_REASON)
            out.append(finding)
        return out

    def _pii_findings(self, code: str, filename: str, categories: set[str] | None) -> list[Finding]:
        """개인정보 이름표가 붙은 값 → 파일 저장(`fs.writeFile*`·스트림·`localStorage`)·로그(`console`·`logger`) 흐름."""
        from ..policy import attenuate
        from ..schema import Severity
        from .pii_flows import EMITTED_RULE_IDS as PII_RULES, has_js_hints, scan_pii_flows_js

        if not has_js_hints(code) or not self.is_available():
            return []
        if categories and not any((lookup_rule(r) or {}).get("category") in categories for r in PII_RULES):
            return []
        from .js_web_flows import MAX_BYTES
        if len(code.encode("utf-8")) > MAX_BYTES:
            return []
        parsed = parse(code, filename)
        if parsed is None:
            return []
        root, src = parsed
        hits = scan_pii_flows_js(root, src, filename)
        if not hits:
            return []
        ignores = InlineIgnores(code, "javascript")
        out: list[Finding] = []
        for rule_id, line_no, evidence, confidence, tier in hits:
            rule = lookup_rule(rule_id)
            if rule is None or (categories and rule["category"] not in categories):
                continue
            if ignores.suppresses(line_no, rule_id, confidence):
                continue
            finding = build_finding(rule, filename=filename, line_no=line_no, evidence=evidence,
                                    engine=ENGINE, confidence=confidence)
            if tier == 2:
                reason = ("2급 개인정보(연락처·주소·생년월일) — 외부 전송은 수집·이용 동의나 위탁 근거가 있어야 합니다(근거 확인)"
                          if rule_id == "GOV-PII-EXFIL-001" else
                          "2급 개인정보(연락처·주소·생년월일) — 저장 시 암호화 의무 대상은 아니지만 평문 저장·로그는 유출 경로입니다")
                finding = attenuate(finding, step="pii_tier2", severity=Severity.medium, reason=reason)
            out.append(finding)
        return out

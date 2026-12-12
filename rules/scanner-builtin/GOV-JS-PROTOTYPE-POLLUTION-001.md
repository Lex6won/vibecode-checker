---
id: GOV-JS-PROTOTYPE-POLLUTION-001
title_ko: 외부 키로 객체를 재귀 병합하면서 __proto__·constructor 를 거르지 않습니다 (프로토타입 오염)
title_en: Recursive merge / path set with external keys and no __proto__ or constructor guard (prototype pollution)
status: approved
source_layer: baseline
sources:
  - publisher: OWASP
    document: OWASP Top 10 2021
    item: A03 Injection · A08 Software and Data Integrity Failures
  - publisher: MITRE
    document: CWE
    item: CWE-1321 Improperly Controlled Modification of Object Prototype Attributes
cwe: [CWE-1321, CWE-915]
severity: high
decision_default: warn
domains: [web-appsec]
languages: [javascript, typescript]
scenarios: [web-app, backend-node, frontend]
related_baseline: [KISA-JS-INPUT-02]
verified_at: 2026-12-12
review_due: 2027-06-12
engines: [trust-boundary]
tests: [tests/test_trust_boundary_wp2.py]
detection:
  # trust-boundary 엔진(설계 20 WP2). 직접 짠 함수가 (a) 매개변수의 키를 `for…in`/`Object.keys` 로 돌며 `target[key] = …` 하고 자기
  # 자신을 재귀 호출하거나, (b) `obj[k] = obj[k] || {}` 로 경로를 따라 내려가며 만들면서, 본문에 `__proto__`·`constructor`·`prototype`·
  # `hasOwnProperty`·`Object.hasOwn`·`Object.create(null)`·허용 목록 가운데 아무 거부도 없을 때. 그 함수가 `req.body`·`JSON.parse`
  # 값으로 불리면 likely, 아니면 pattern-only. lodash·deepmerge 같은 라이브러리 호출은 보지 않는다 — 최신판은 자체 방어가 있고
  # 버전은 파일만으로 알 수 없다(의존성 취약점은 SBOM·npm 표면 점검이 맡는다).
  patterns: []
  confidence: likely
  category: web-appsec
  why_it_matters: >-
    `{"__proto__": {"isAdmin": true}}` 같은 JSON 을 재귀 병합하면 `Object.prototype` 에 `isAdmin` 이 생겨 **모든 객체**가 관리자
    처럼 보입니다. 이어서 템플릿·명령 실행 라이브러리의 옵션을 오염시키면 원격 코드 실행까지 이어진 사례가 많습니다. 설정 저장·
    사용자 선호 병합 같은 평범한 기능에서 자주 나타납니다.
  public_sector_impact:
    - 권한 플래그 오염으로 인증·인가 우회
    - 서비스 전역 동작 변조·서비스 거부
  safe_fix: |
    키를 거르고, 자기 속성만 복사하고, 가능하면 프로토타입 없는 객체를 쓰세요.
        const BAD = new Set(["__proto__", "constructor", "prototype"]);
        for (const key of Object.keys(source)) {
          if (BAD.has(key) || !Object.hasOwn(source, key)) continue;
          …
        }
        const settings = Object.create(null);  // 또는 Map
    라이브러리를 쓰면 최신판(lodash ≥ 4.17.21, deepmerge ≥ 4)으로 고정하고 `structuredClone` 뒤 스키마 검증(zod 등)으로 받아들일 키만 남기세요.
  references:
    - CWE-1321 Improperly Controlled Modification of Object Prototype Attributes
    - CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes
    - OWASP Top 10 2021 A08
  can_auto_fix: false
examples:
  language: javascript
  positive:
    - "const settings = {};\nfunction deepAssign(target, source) {\n  for (const key in source) {\n    if (typeof source[key] === 'object') {\n      target[key] = target[key] || {};\n      deepAssign(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n}\napp.post('/prefs', (req, res) => { deepAssign(settings, req.body); res.end(); });"
    - "function setPath(obj, path, value) {\n  const parts = path.split('.');\n  for (const p of parts.slice(0, -1)) {\n    obj[p] = obj[p] || {};\n    obj = obj[p];\n  }\n  obj[parts[parts.length - 1]] = value;\n}\napp.post('/config', (req, res) => { setPath(config, req.body.path, req.body.value); res.end(); });"
  negative:
    - "function deepAssign(target, source) {\n  for (const key of Object.keys(source)) {\n    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n    if (typeof source[key] === 'object') {\n      target[key] = target[key] || {};\n      deepAssign(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n}"
    - "function copyOwn(target, source) {\n  for (const key in source) {\n    if (!Object.prototype.hasOwnProperty.call(source, key)) continue;\n    target[key] = source[key];\n  }\n}"
    - "const settings = Object.create(null);\nfunction assign(target, source) {\n  for (const key in source) target[key] = source[key];\n}"
    - "function pick(target, source) {\n  for (const key of ALLOWED_KEYS) {\n    if (key in source) target[key] = source[key];\n  }\n}"
    - "app.post('/settings', (req, res) => {\n  const next = _.merge({}, defaults, req.body);\n  res.json(next);\n});"
---

# 외부 키로 객체를 재귀 병합하면서 __proto__·constructor 를 거르지 않습니다

재귀 병합과 경로 설정 — 바이브코딩이 설정 저장 기능에서 가장 자주 직접 짜는 두 꼴을 본다. 키를 거르는 코드가 한 줄도 없을 때만
내고, 함수가 요청 값으로 불리는 것이 보이면 유력, 함수만 보이면 패턴 일치만으로 낮춘다.

라이브러리 `_.merge`·`deepmerge` 는 보지 않는다. 최신판은 `__proto__`·`constructor` 를 스스로 거르고, 파일만으로는 버전을 알 수 없다 —
오래된 버전의 위험은 SBOM·의존성 취약점 점검이 맡는다(모르면 침묵).

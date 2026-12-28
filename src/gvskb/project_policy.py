"""Project language inventory, syntax diagnostics and deployment policy."""

from pathlib import Path
import ast
import re

from .scanners.boundary_review import _signal

LANGS = {
    "Python": ".py .pyw",
    "JavaScript": ".js .jsx .mjs .cjs",
    "TypeScript": ".ts .tsx .mts .cts",
    "HTML": ".html .htm .xhtml",
    "CSS": ".css",
    "SCSS": ".scss",
    "Less": ".less",
    "Rust": ".rs",
    "Java": ".java .jsp .jspx",
    "Go": ".go",
    "C#": ".cs .cshtml .aspx .razor",
    "ASP": ".asp",
    "PHP": ".php .phtml .php3 .php4 .php5 .php7 .php8",
    "Kotlin": ".kt .kts",
    "Scala": ".scala",
    "Ruby": ".rb",
    "Swift": ".swift",
    "Dart": ".dart",
    "C": ".c .h",
    "C++": ".cc .cpp .hpp .cxx .hxx",
    "Visual Basic": ".vb",
    "F#": ".fs .fsx",
    "R": ".r",
    "Perl": ".pl .perl",
    "Lua": ".lua",
    "Groovy": ".groovy",
    "Objective-C": ".m .mm",
    "Shell": ".sh .bash .zsh",
    "PowerShell": ".ps1 .psm1",
    "Batch": ".cmd .bat",
    "Vue": ".vue",
    "Svelte": ".svelte",
    "Jinja": ".jinja .jinja2 .j2",
    "EJS": ".ejs",
    "Handlebars": ".hbs .handlebars",
    "Jupyter": ".ipynb",
    "HCL": ".tf .tfvars",
    "Zig": ".zig",
    "Nim": ".nim",
    "Julia": ".jl",
    "OCaml": ".ml .mli",
    "Delphi": ".pas .dpr",
    "Solidity": ".sol",
    "V": ".v",
    "ClojureScript": ".cljs",
    "Tcl": ".tcl",
    "COBOL": ".cob .cbl",
    "Fortran": ".f90 .f95 .f03",
    "CoffeeScript": ".coffee",
    "PowerShell Core": ".psd1",
    "SQL": ".sql",
    "Elixir": ".ex .exs",
    "Erlang": ".erl",
    "Haskell": ".hs",
    "Clojure": ".clj",
}
BY_EXT = {ext: lang for lang, exts in LANGS.items() for ext in exts.split()}
PERMITTED = frozenset(("Python", "JavaScript", "TypeScript"))
MARKUP = {"HTML", "CSS", "SCSS", "Less"}
PARTIAL = {
    "Shell",
    "Dockerfile",
    "SQL",
    "PowerShell",
    "Batch",
    "HCL",
    "Vue",
    "Svelte",
    "EJS",
    "Jinja",
    "Handlebars",
    "Jupyter",
    "설정 파일",
    "템플릿",
}
CONFIG = {
    "nginx.conf",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "application.yml",
    "application.properties",
    "application.yaml",
    "makefile",
}
ACTIONS = {
    "SQL": "공개 권한 등 일부만 검사했습니다. DB 계정 권한, 저장 프로시저와 실제 실행 대상을 별도 확인하세요.",
    "Dockerfile": "기본 이미지와 실행 계정 등 일부만 검사했습니다. 최종 이미지·패키지와 런타임 권한을 별도 확인하세요.",
    "Shell": "파일 권한 등 일부만 검사했습니다. 실행 계정, 외부 명령과 입력값 처리를 별도 확인하세요.",
    "Rust": "Rust 허용 결정이 보류돼 운영 배포가 제한됩니다. 승인 정책 확정 전에는 배포하지 마세요.",
}


def language(file):
    p = Path(file)
    n = p.name.lower()
    if n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile"):
        return "Dockerfile"
    if n in CONFIG:
        return "설정 파일"
    return BY_EXT.get(p.suffix.lower())


def syntax(path, code):
    """Return line + column only. Never retain source lines or parser-provided text."""
    lang = language(path)
    if lang not in PERMITTED:
        return
    if len(code) > 8_000_000:
        return "limit", 0, 0, "구문 분석 상한을 초과했습니다. 파일을 분리한 뒤 다시 점검하세요."
    if lang == "Python":
        try:
            ast.parse(code.lstrip("\ufeff"))
        except SyntaxError as exc:
            return (
                "syntax",
                exc.lineno or 1,
                exc.offset or 0,
                "Python 문법 오류입니다. 들여쓰기·괄호와 문장 구성을 확인하세요.",
            )
        except (ValueError, RecursionError, OverflowError):
            return "parse", 0, 0, "Python 구문 분석 중단. 인코딩과 중첩 깊이를 확인하세요."
    else:
        from .scanners._ts_parse import parse, walk

        try:
            parsed = parse(code, path)
            if not parsed:
                return (
                    "parser",
                    0,
                    0,
                    f"{lang} 구문 분석기를 사용할 수 없습니다. [ts] 구성 요소를 설치하고 다시 점검하세요.",
                )
            root, src = parsed
            if root.has_error:
                err = next((n for n in walk(root) if n.is_error or n.is_missing), root)
                pos = err.start_byte
                col = len(src[src.rfind(b"\n", 0, pos) + 1 : pos].decode("utf8", "replace")) + 1
                return (
                    "syntax",
                    src.count(b"\n", 0, pos) + 1,
                    col,
                    f"{lang} 문법 오류 또는 지원하지 않는 구문입니다. 빌드와 파서 호환성을 확인하세요.",
                )
        except (TypeError, ValueError, RuntimeError, RecursionError, OverflowError):
            return "parse", 0, 0, f"{lang} 구문 분석 중단. 분석기와 파일 형식을 확인하세요."


def partial_checks(path, text):
    kind = language(path)
    if kind not in {"SQL", "Dockerfile", "Shell"}:
        return
    for i, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(("#", "--", "/*", "*")):
            continue
        hit = None
        if kind == "SQL":
            if re.search(
                r"(?i)^grant\s+(?:all\b|.*\b(?:insert|delete|update|execute)\b).*?\bto\s+public\b", line[:4096]
            ):
                hit = "SQL-PUBLIC", "전체 사용자 대상 DB 권한 부여 확인", "업무에 필요한 역할과 권한으로 제한하세요."
        elif kind == "Dockerfile":
            if re.match(r"(?i)^USER\s+(?:0|root)(?:[:\s]|$)", line):
                hit = (
                    "DOCKER-USER",
                    "컨테이너 관리자 계정 사용 확인",
                    "최종 단계에서 일반 계정으로 실행하는지 확인하세요.",
                )
            elif re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?\S+:latest(?:\s|$)", line):
                hit = "DOCKER-TAG", "기본 이미지 버전이 고정되지 않음", "검증한 버전과 이미지 지문으로 고정하세요."
        elif re.match(r"^(?:sudo\s+)?chmod\s+(?:-[a-zA-Z]+\s+)*(?:0?7[0-7][2367]|[ao]\+r?w[x]?)\s", line):
            hit = "SHELL-PERM", "다른 사용자에게 쓰기 권한 부여", "소유자와 필요한 그룹에만 쓰기를 허용하세요."
        if hit:
            row = _signal(path, i, "GOV-DEPLOY-" + hit[0], "configuration", hit[1], ACTIONS[kind], hit[2])
            row.cwe = [
                {"SQL-PUBLIC": "CWE-732", "DOCKER-USER": "CWE-250", "DOCKER-TAG": "CWE-1104", "SHELL-PERM": "CWE-732"}[
                    hit[0]
                ]
            ]
            yield row


def language_mix(files):
    counts = {}
    for path, (lang, size) in files.items():
        p = Path(path.lower().replace("\\", "/"))
        if (
            lang in {"SQL", "설정 파일"}
            or set(p.parts[:-1]) & {"vendor", "docs", "node_modules", "dist", "build", "generated"}
            or p.name.endswith((".min.js", ".min.css", ".d.ts", ".d.cts", ".d.mts", ".bundle.js"))
        ):
            continue
        item = counts.setdefault(
            lang,
            {
                "language": lang,
                "bytes": 0,
                "files": 0,
                "status": "허용"
                if lang in PERMITTED
                else "화면"
                if lang in MARKUP
                else "별도 점검"
                if lang in PARTIAL
                else "보류"
                if lang == "Rust"
                else "배포 제한",
            },
        )
        item["bytes"] += size
        item["files"] += 1
    total = sum(item["bytes"] for item in counts.values())
    return [
        dict(x, percent=round(100 * x["bytes"] / total, 1) if total else 0)
        for x in sorted(counts.values(), key=lambda x: (-x["bytes"], x["language"]))
    ]


def scope_evidence(report, scope, files, issues, types):
    checked = set(report.scanned_files)
    evidence = list(issues)
    found = set()
    partial = set()
    restricted = set()
    for path, (lang, _) in files.items():
        if lang in PERMITTED | MARKUP:
            if path in checked and not path.lower().endswith((".d.ts", ".d.cts", ".d.mts")):
                found.add(lang)
            continue
        if lang in PARTIAL:
            partial.add(lang)
            code = "partial"
            message = ACTIONS.get(lang, f"{lang} 전체 동작은 확인하지 못했습니다. 별도 점검 결과를 첨부하세요.")
            if path not in checked:
                message = f"{lang} 파일을 읽어 점검하지 못했습니다. 제외 사유와 별도 점검 결과를 확인하세요."
        else:
            restricted.add(lang)
            code = "pending" if lang == "Rust" else "restricted"
            message = ACTIONS.get(
                lang, f"{lang} 실행 코드는 허용 언어(Python·JavaScript·TypeScript)에 포함되지 않아 배포가 제한됩니다."
            )
        evidence.append({"kind": code, "file": path, "language": lang, "message": message})
    coverage = report.coverage
    coverage.languages = language_mix(files)
    coverage.source_languages = sorted(found)
    coverage.restricted_languages = sorted(restricted)
    coverage.partial_languages = sorted(partial)
    coverage.input_types = sorted(types)
    if (
        scope in {"directory", "file"}
        and not (found & (PERMITTED | {"HTML"}))
        and not partial
        and not restricted
        and types
        and types <= {"문서", "설정", "선언", "스타일", "README"}
        and not report.findings
    ):
        evidence.append(
            {
                "kind": "no_source",
                "file": "·".join(sorted(types)),
                "message": "실행 소스를 확인하지 못했습니다. 프로젝트 폴더를 선택하세요.",
            }
        )
    coverage.issue_count = len(evidence)
    coverage.issues = sorted(evidence, key=lambda i: (i["kind"] in ("partial", "restricted", "pending"), i["file"]))[
        :100
    ]
    if evidence:
        coverage.complete = False


def describe(item):
    position = str(item.get("file", "")).replace("\\", "/")
    if item.get("line"):
        position += f" {item['line']}행"
        if item.get("column"):
            position += f" {item['column']}열"
    return f"{position} — {item.get('message', '')}"


def deployment(report, audited, hard):
    cov = report.coverage
    if not cov or not cov.input_scope:
        return False, "", ""
    found = set(cov.source_languages)
    has_code = bool(found & PERMITTED)
    limited = bool(cov.partial_languages or cov.restricted_languages or cov.unsupported_manifest_count)
    policy = ""
    if cov.restricted_languages:
        names = ", ".join(cov.restricted_languages)
        policy = f"배포 제한 · {names} 사용. 기관 허용 개발 언어는 Python·JavaScript·TypeScript입니다."
        if "Rust" in cov.restricted_languages:
            policy += " Rust 허용은 보류 중입니다."
    source_missing = ""
    if cov.input_scope in {"directory", "file"} and not has_code and not found.intersection({"HTML"}) and not limited:
        kinds = set(cov.input_types)
        if (
            "패키지 명세" in kinds
            and not audited
            and not report.dependency_audit
            and not (report.dependency_check or {}).get("packages_parsed")
            and not report.findings
        ):
            source_missing = (
                "패키지 명세만 있고 실행 소스를 확인하지 못했습니다. 패키지 검사 결과와 실행 소스를 확인하세요."
            )
        elif kinds and kinds <= {"문서", "설정", "선언", "스타일", "README"} and not audited and not report.findings:
            source_missing = "·".join(sorted(kinds)) + " 파일만 있습니다. 실행 소스가 있는 프로젝트 폴더를 선택하세요."
        elif (
            not report.scanned_files
            and not audited
            and not report.findings
            and not report.dependency_check
            and not report.dependency_audit
        ):
            source_missing = "검사된 파일이 0개입니다. 빈 폴더, 제외 파일과 업로드 경로를 확인하세요."
    qualifies = has_code or (not cov.restricted_languages and ("HTML" in found or audited))
    return bool(limited and qualifies and not hard), source_missing, policy


def _display(report):
    from .gate import gate_status

    gate = gate_status(report)
    cov = report.coverage
    notes = []
    if cov:
        notes.extend(describe(i) for i in cov.issues)
        if cov.issue_count > len(cov.issues):
            notes.append(f"이외 {cov.issue_count - len(cov.issues)}개 파일도 별도 확인이 필요합니다.")
        for m in cov.unsupported_manifests:
            notes.append(
                f"{m.get('file')} — {m.get('ecosystem')} 패키지 명세는 지원하지 않습니다. 별도 취약점 검사 결과를 확인하세요."
            )
    for item in getattr(report.engines, "analysis_skips", []):
        if item.engine in ("language-coverage", "configuration-coverage"):
            continue
        notes.append(f"{item.engine} · {item.file_count}개 분석 미완료 — " + ", ".join(item.files[:4]))
    if gate["requires_action"]:
        relevant = [f for f in report.findings if not f.suppressed and f.decision.value in ("block", "warn")]
        for f in relevant[:3]:
            notes.append(
                f"{f.location.file} {f.location.line}행 — {f.plain_title or f.title} · {(f.safe_fix or '해당 위치와 적용 조건을 확인하세요.')[:180]}"
            )
    if gate["scope"] == "packages":
        notes.append("패키지 검사 결과입니다. 전체 소스와 배포 설정을 포함해 다시 점검하세요.")
    elif gate["scope"] in {"snippet", "file"}:
        notes.append("제출한 코드 또는 파일만 점검했습니다. 사업 전체의 배포 검토에는 프로젝트 폴더가 필요합니다.")
    elif cov and set(cov.source_languages) == {"HTML"}:
        notes.append("HTML 정적 화면 범위입니다. 서버 코드와 배포 설정이 있으면 함께 점검하세요.")
    return gate, notes


def _mix(report):
    rows = report.coverage.languages if report.coverage else []
    for r in rows:
        try:
            pct = min(100, max(float(r.get("percent", 0)), 0))
            if pct != pct:
                continue
            yield pct, f"{r['language']} {pct:g}% · {int(r['files'])}개 ({r['status']})"
        except (KeyError, TypeError, ValueError, OverflowError):
            continue


_NOTE = "파일 크기 기준이며 검사율이나 안전도를 뜻하지 않습니다. SQL·데이터·문서·외부 라이브러리와 식별된 생성물은 비율에서 제외합니다."


def policy_html(report):
    from html import escape

    gate, notes = _display(report)
    rows = list(_mix(report))
    if len(rows) > 7:
        extra = rows[6:]
        rows = rows[:6] + [(round(sum(x for x, _ in extra), 1), "기타 · " + " / ".join(x for _, x in extra))]
    if not rows and not notes and not gate["requires_action"]:
        return ""
    palette = ("#195579", "#008479", "#7866ad", "#567a98", "#94744a", "#648b42")
    out = ['<section class="lang-review" style="margin:16px 0;overflow-wrap:anywhere;line-height:1.6">']
    if rows:
        label = escape(" / ".join(t for _, t in rows))
        out.append(
            '<b>개발 언어와 파일 구성</b><div role="img" aria-label="'
            + label
            + '" style="display:flex;height:12px;border-radius:6px;overflow:hidden;margin:8px 0;background:#e5ecf3">'
        )
        legend = []
        for idx, (pct, title) in enumerate(rows):
            color = palette[idx % len(palette)]
            out.append(f'<span style="width:{pct}%;background:{color}"></span>')
            legend.append(f'<span style="color:{color}">●</span> {escape(title)}')
        out.append("</div>" + "　".join(legend) + f"<br><small>{_NOTE}</small>")
    if notes or gate["requires_action"]:
        out.append("<p><b>판정 이유와 다음 조치</b><br>" + escape(gate["deployment_reason"]) + "</p>")
        if notes:
            out.append("<ul>" + "".join("<li>" + escape(x) + "</li>" for x in notes) + "</ul>")
    out.append("</section>")
    return "".join(out)


def policy_md(report):
    from html import escape

    gate, notes = _display(report)
    items = [t for _, t in _mix(report)]

    def clean(value):
        return re.sub(r"([\\\x60\[\]*_|])", r"\\\1", escape(" ".join(value.splitlines())))

    rows = ["**개발 언어와 파일 구성**　" + " / ".join(map(clean, items)), "", _NOTE, ""] if items else []
    if notes or gate["requires_action"]:
        rows += ["**판정 이유와 다음 조치**　" + clean(gate["deployment_reason"]), ""]
        rows += ["- " + clean(n) for n in notes] + [""]
    return rows


def constant_helpers(code):
    """Only exact literal returns or choices between literals. No wrappers or calls."""
    if not code or len(code) > 512000 or "def " not in code:
        return set()
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, OverflowError, RecursionError):
        return set()
    if not all(
        isinstance(s, ast.FunctionDef) or isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
        for s in tree.body
    ):
        return set()
    names = set()
    result = set()
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        if fn.name in names:
            return set()
        names.add(fn.name)
        if fn.decorator_list or len(fn.body) != 1 or not isinstance(fn.body[0], ast.Return):
            continue
        v = fn.body[0].value
        if isinstance(v, ast.Constant) or (
            isinstance(v, ast.IfExp)
            and isinstance(v.body, ast.Constant)
            and isinstance(v.orelse, ast.Constant)
            and isinstance(v.test, ast.Compare)
            and isinstance(v.test.left, ast.Name)
            and v.test.left.id in {a.arg for a in fn.args.args}
            and len(v.test.ops) == 1
            and isinstance(v.test.ops[0], (ast.Eq, ast.NotEq))
            and isinstance(v.test.comparators[0], ast.Constant)
        ):
            result.add(fn.name)
    return result

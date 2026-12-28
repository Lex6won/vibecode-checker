"""Track unsupported inputs independently of extension filters and source findings."""

from pathlib import Path
import re

from .scanners.asset_review import TEMPLATES
from . import project_policy as policy
from .schema import AnalysisSkip

CORE = frozenset(".py .pyw .js .jsx .mjs .cjs .ts .tsx .mts .cts .htm .html".split())
LIMITED = TEMPLATES | set(
    (
        ".xhtml .kt .kts .scala .go .rs .rb .cs .vb .swift .m .mm .c .cc .cpp .cxx .h .hpp "
        ".sh .bash .zsh .ps1 .psm1 .bat .cmd .vue .svelte .ipynb .jinja .jinja2 .j2 .twig .erb "
        ".dart .groovy .lua .r .perl .pl .sql .astro .razor .fs .fsx .clj"
    ).split()
)
LANGUAGES = set(
    "java jsp php go golang c c++ cpp csharp c# kotlin scala rust ruby swift objc shell powershell bash vue svelte sql".split()
)
MANIFESTS = {
    name: family
    for family, names in {
        "Maven": "pom.xml",
        "Gradle": "build.gradle build.gradle.kts gradle.lockfile libs.versions.toml",
        "Go": "go.mod go.sum go.work",
        "Composer": "composer.json composer.lock",
        "NuGet": "packages.config packages.lock.json directory.packages.props project.assets.json",
        "RubyGems": "gemfile gemfile.lock",
        "Cargo": "cargo.toml cargo.lock",
    }.items()
    for name in names.split()
}


class Inventory:
    """Keep counts exact even when only a bounded sample of paths can be displayed."""

    def __init__(self):
        self.groups = {}
        self.manifests = []
        self.count = 0
        self.files = {}
        self.issues = []
        self.types = set()
        self.overrides = {}
        self.referenced = set()
        self.plain_html = set()

    def probe(self, p, rel):
        from .input_evidence import link_or_special, probe

        try:
            if link_or_special(p):
                return
            extra = probe(p)
            if not extra:
                return
            self.files[rel] = (extra, p.stat(follow_symlinks=False).st_size)
            if extra in policy.PERMITTED or extra == "Shell":
                self.overrides[rel] = extra.lower()
            if extra in {"컴파일 실행 파일", "압축 파일"}:
                self.overrides[rel] = "binary"
        except OSError:
            self.issues.append(
                dict(kind="read", file=rel, message="파일 형식을 확인하지 못했습니다. 읽기 권한을 확인하세요.")
            )

    def observe(self, path, language=None):
        name = Path(path).name.casefold()
        ext = Path(name).suffix
        lang = policy.language(path)
        if lang:
            self.files[path] = (lang, 0)
        if name in {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pyproject.toml",
            "requirements.txt",
            "yarn.lock",
            "pnpm-lock.yaml",
            "poetry.lock",
            "uv.lock",
        }:
            self.types.add("패키지 명세")
        elif name.startswith("readme"):
            self.types.add("README")
        elif ext in {".md", ".txt", ".rst", ".adoc"} and name != "requirements.txt":
            self.types.add("문서")
        elif name.endswith((".d.ts", ".d.cts", ".d.mts")):
            self.types.add("선언")
        elif ext in (".css", ".scss", ".less"):
            self.types.add("스타일")
        elif ext in (".json", ".yaml", ".yml", ".xml", ".ini", ".toml") and name not in {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pyproject.toml",
        }:
            self.types.add("설정")
        elif ext in CORE and name not in {"index.d.ts"}:
            self.types.add("소스")
        family = MANIFESTS.get(name)
        if ext in {".csproj", ".vbproj", ".fsproj"}:
            family = "NuGet"
        if family:
            self.count += 1
            if len(self.manifests) < 50:
                self.manifests.append({"file": path, "ecosystem": family})
            return
        if (
            ext in LIMITED
            or (language or "").casefold() in LANGUAGES
            or (lang and lang not in policy.PERMITTED | policy.MARKUP | {"Dockerfile", "설정 파일"})
        ):
            group = "language-coverage"
        elif (
            ext in {".tf", ".tfvars", ".dockerfile"}
            or name.startswith("dockerfile.")
            or name
            in {
                "dockerfile",
                "nginx.conf",
                "compose.yaml",
                "compose.yml",
                "docker-compose.yaml",
                "docker-compose.yml",
                "application.properties",
                "application.yml",
                "application.yaml",
            }
        ):
            group = "configuration-coverage"
        else:
            return
        entry = self.groups.setdefault(group, AnalysisSkip(engine=group, reason="unsupported"))
        entry.file_count += 1
        if len(entry.files) < 20:
            entry.files.append(path)

    def parse_source(self, path, text):
        error = policy.syntax(path, text, self.files.get(path, (None,))[0])
        if error:
            kind, line, col, message = error
            self.issues.append(dict(kind=kind, file=path, line=line, column=col, message=message))

    def content(self, path, text):
        if Path(path).suffix.lower() in {".html", ".htm", ".inc", ".txt", ".xhtml"}:
            from .input_evidence import embedded

            server = embedded(text)
            if server:
                self.files[path] = (server, 0)
        if policy.language(path) in policy.PERMITTED or path in self.overrides:
            for match in re.finditer(
                r"""(?:\b(?:import|from|require|include|export)\s*(?:\(\s*)?|\bsrc\s*=\s*)['"]?([\w./\\-]+)""", text
            ):
                self.referenced.update(x.lower() for x in re.split(r"[./\\]", match[1]) if x)
        if path in self.files:
            self.files[path] = (self.files[path][0], len(text.encode("utf8", "replace")))
        ext = Path(path).suffix.casefold()
        if ext == ".xml" and re.search(r"(?i)<(?:mapper|sqlMap)\b", text):
            group = "language-coverage"
        elif ext in (".yaml", ".yml") and re.search(r"(?m)^apiVersion\s*:", text) and re.search(r"(?m)^kind\s*:", text):
            group = "configuration-coverage"
        else:
            return
        self.files.setdefault(path, ("설정 파일", len(text.encode("utf8", "replace"))))
        entry = self.groups.setdefault(group, AnalysisSkip(engine=group, reason="unsupported"))
        if path not in entry.files:
            entry.file_count += 1
            if len(entry.files) < 20:
                entry.files.append(path)

    def apply(self, report, scope):
        cov = report.coverage
        cov.input_scope = scope
        if any(item["kind"] in ("syntax", "version") for item in self.issues):
            for item in self.issues:
                p = Path(item["file"])
                if (
                    item["kind"] in ("syntax", "version")
                    and p.stem.lower() not in self.referenced
                    and any(
                        part.lower() in {"tests", "test", "fixtures", "__tests__", "testdata", "spec"}
                        for part in p.parts[:-1]
                    )
                ):
                    item.update(
                        kind="test_syntax",
                        message="시험 자료의 구문 분석 실패. 배포 대상과 실제 참조 여부를 확인하세요. "
                        + item["message"],
                    )
        policy.scope_evidence(report, scope, self.files, self.issues, self.types)
        cov.unsupported_manifest_count = self.count
        cov.unsupported_manifests = self.manifests
        if self.groups or self.count:
            cov.complete = False
        for group in sorted(self.groups):
            entry = self.groups[group]
            entry.files = sorted(p.replace(chr(92), "/") for p in entry.files)
            report.engines.analysis_skips.append(entry)


def project_scope(report):
    cov = report.coverage
    scope = getattr(cov, "input_scope", None)
    if scope in {"snippet", "file"}:
        return scope
    if any(
        Path(path).suffix.lower() in CORE and not path.lower().endswith((".d.ts", ".d.mts", ".d.cts"))
        for path in report.scanned_files
    ):
        return "project" if scope == "directory" else "unknown"
    if (report.dependency_check or {}).get("packages_parsed") or report.dependency_audit:
        return "packages"
    return "limited"


def file_ref(path):
    import hashlib

    return "F-" + hashlib.sha256(str(path).replace(chr(92), "/").encode("utf8", "replace")).hexdigest()[:12]

"""Track unsupported inputs independently of extension filters and source findings."""
from pathlib import Path
import re

from .scanners.asset_review import TEMPLATES
from . import project_policy as policy
from .schema import AnalysisSkip

CORE = frozenset(".py .pyw .js .jsx .mjs .cjs .ts .tsx .mts .cts .htm .html".split())
LIMITED = TEMPLATES | set((
    ".xhtml .kt .kts .scala .go .rs .rb .cs .vb .swift .m .mm .c .cc .cpp .cxx .h .hpp "
    ".sh .bash .zsh .ps1 .psm1 .bat .cmd .vue .svelte .ipynb .jinja .jinja2 .j2 .twig .erb "
    ".dart .groovy .lua .r .perl .pl .sql .astro .razor .fs .fsx .clj"
).split())
LANGUAGES = set("java jsp php go golang c c++ cpp csharp c# kotlin scala rust ruby swift objc shell powershell bash vue svelte sql".split())
MANIFESTS = {
    name: family for family, names in {
        "Maven": "pom.xml", "Gradle": "build.gradle build.gradle.kts gradle.lockfile libs.versions.toml",
        "Go": "go.mod go.sum go.work", "Composer": "composer.json composer.lock",
        "NuGet": "packages.config packages.lock.json directory.packages.props project.assets.json",
        "RubyGems": "gemfile gemfile.lock", "Cargo": "cargo.toml cargo.lock",
    }.items() for name in names.split()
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

    def observe(self, path, language=None):
        name = Path(path).name.casefold()
        ext = Path(name).suffix
        lang = policy.language(path)
        if lang:
            self.files[path] = (lang, 0)
        if name in {"package.json","package-lock.json","npm-shrinkwrap.json","pyproject.toml","requirements.txt","yarn.lock","pnpm-lock.yaml","poetry.lock","uv.lock"}:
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
                "package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml"}:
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
        if ext in LIMITED or (language or "").casefold() in LANGUAGES or (
                lang and lang not in policy.PERMITTED | policy.MARKUP | {"Dockerfile", "설정 파일"}):
            group = "language-coverage"
        elif (ext in {".tf", ".tfvars", ".dockerfile"} or name.startswith("dockerfile.") or
              name in {"dockerfile", "nginx.conf", "compose.yaml", "compose.yml", "docker-compose.yaml",
                       "docker-compose.yml", "application.properties", "application.yml", "application.yaml"}):
            group = "configuration-coverage"
        else:
            return
        entry = self.groups.setdefault(group, AnalysisSkip(engine=group, reason="unsupported"))
        entry.file_count += 1
        if len(entry.files) < 20:
            entry.files.append(path)

    def parse_source(self, path, text):
        error = policy.syntax(path, text)
        if error:
            kind, line, col, message = error
            self.issues.append(dict(kind=kind, file=path, line=line, column=col, message=message))

    def content(self, path, text):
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
    if any(Path(path).suffix.lower() in CORE and not path.lower().endswith((".d.ts",".d.mts",".d.cts"))
           for path in report.scanned_files):
        return "project" if scope == "directory" else "unknown"
    if (report.dependency_check or {}).get("packages_parsed") or report.dependency_audit:
        return "packages"
    return "limited"


def file_ref(path):
    import hashlib
    return "F-" + hashlib.sha256(str(path).replace(chr(92), "/").encode("utf8", "replace")).hexdigest()[:12]

"""Track unsupported inputs independently of extension filters and source findings."""
from pathlib import Path
import re

from .scanners.asset_review import TEMPLATES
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

    def observe(self, path, language=None):
        name = Path(path).name.casefold()
        ext = Path(name).suffix
        family = MANIFESTS.get(name)
        if ext in {".csproj", ".vbproj", ".fsproj"}:
            family = "NuGet"
        if family:
            self.count += 1
            if len(self.manifests) < 50:
                self.manifests.append({"file": path, "ecosystem": family})
            return
        if ext in LIMITED or (language or "").casefold() in LANGUAGES:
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

    def content(self, path, text):
        ext = Path(path).suffix.casefold()
        if ext == ".xml" and re.search(r"(?i)<(?:mapper|sqlMap)\b", text):
            group = "language-coverage"
        elif ext in (".yaml", ".yml") and re.search(r"(?m)^apiVersion\s*:", text) and re.search(r"(?m)^kind\s*:", text):
            group = "configuration-coverage"
        else:
            return
        entry = self.groups.setdefault(group, AnalysisSkip(engine=group, reason="unsupported"))
        if path not in entry.files:
            entry.file_count += 1
            if len(entry.files) < 20:
                entry.files.append(path)

    def apply(self, report, scope):
        cov = report.coverage
        cov.input_scope = scope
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
    if any(Path(path).suffix.lower() in CORE for path in report.scanned_files):
        return "project" if scope == "directory" else "unknown"
    if (report.dependency_check or {}).get("packages_parsed") or report.dependency_audit:
        return "packages"
    return "limited"


def file_ref(path):
    import hashlib
    return "F-" + hashlib.sha256(str(path).replace(chr(92), "/").encode("utf8", "replace")).hexdigest()[:12]

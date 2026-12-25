"""Local inventory only. No fetching scripts or resolving user-supplied hosts."""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .flow_skips import record

TEMPLATES = {".jsp", ".jspx", ".phtml", ".cshtml", ".php", ".php3", ".php4", ".php5",
             ".php7", ".php8", ".asp", ".aspx", ".ejs", ".hbs", ".java"}
HTML = {".html", ".htm", ".xhtml"} | (TEMPLATES - {".java"})
_PIN = re.compile(r"(@?[a-z0-9_.-]+(?:/[a-z0-9_.-]+)?)@(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?)(?:/.*)?")
_JQUERY = re.compile(r"/jquery-(\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js")
_CDNJS = re.compile(r"/ajax/libs/([a-z0-9_.-]+)/(\d+\.\d+\.\d+)/.+")
_ALIASES = {"jquery": "jquery", "lodash.js": "lodash", "vue": "vue", "quill": "quill",
            "dompurify": "dompurify", "react": "react", "bootstrap": "bootstrap"}


def package_hint(url):
    if url.username or url.password or url.port not in (None, 443):
        return None
    if url.hostname == "code.jquery.com":
        m = _JQUERY.fullmatch(url.path)
        return ("jquery", m[1]) if m else None
    if url.hostname == "cdnjs.cloudflare.com":
        m = _CDNJS.fullmatch(url.path)
        return (_ALIASES[m[1]], m[2]) if m and m[1] in _ALIASES else None
    if url.hostname in {"cdn.jsdelivr.net", "unpkg.com"}:
        prefix = "/npm/" if url.hostname == "cdn.jsdelivr.net" else "/"
        if url.path.startswith(prefix):
            m = _PIN.fullmatch(url.path[len(prefix):])
            if m and ("/" in m[1]) == m[1].startswith("@"):
                return m[1], m[2]
    return None


class ScriptSources(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.rows = []

    def handle_starttag(self, tag, attrs):
        if tag != "script":
            return
        src = (dict(attrs).get("src") or "").strip()
        if not re.match(r"^(?:https?:)?//", src, re.I):
            return
        if len(self.rows) >= 256:
            record("external-script", "budget", self.path)
            return
        try:
            url = urlsplit(src)
            hint = package_hint(url)
        except ValueError:
            hint = None
        name, version = hint or ("unidentified-external-script", None)
        self.rows.append(dict(path=f"{self.path}#script-{len(self.rows)+1}", name=name,
                              version=version, ecosystem="npm", detected_by="cdn",
                              evidence="외부 스크립트 주소에서 추정 · 파일 내용 미확인", external=True))
        if not version:
            record("external-script", "unsupported", self.path)


def external_scripts(text, path):
    parser = ScriptSources(path)
    if "<script" in text.lower():
        try:
            parser.feed(text)
            parser.close()
        except (ValueError, AssertionError, RecursionError):
            record("external-script", "parse_error", path)
    return parser.rows

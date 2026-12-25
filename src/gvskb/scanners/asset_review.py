"""Local inventory only. No fetching scripts or resolving user-supplied hosts."""
import base64
import binascii
import json
import os
from pathlib import Path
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


def trusted_inventory(root):
    """Only an operator-supplied manifest outside the scanned tree is authoritative."""
    manifest = Path(os.environ.get("GVSKB_VENDOR_MANIFEST") or ".")
    if not manifest.is_absolute() or manifest.resolve().is_relative_to(root.resolve()):
        return {}
    data = json.loads(manifest.read_text(encoding="utf-8-sig"))
    return data if isinstance(data, dict) else {}


def _sri_identity(attrs, trusted):
    # A single integrity value is unambiguous. This identifies expected bytes,
    # not the actual remote response. Dependency audit is still mandatory.
    token = (attrs.get("integrity") or "").strip()
    if not re.fullmatch(r"sha256-[A-Za-z0-9+/]{43}=", token):
        return None
    try:
        digest = base64.b64decode(token[7:], validate=True)
    except binascii.Error:
        return None
    if base64.b64encode(digest).decode() != token[7:]:
        return None
    entry = trusted.get(digest.hex())
    if not (isinstance(entry, list) and len(entry) == 2 and all(isinstance(x, str) for x in entry)):
        return None
    match = _PIN.fullmatch("@".join(entry))
    if not match or list(match.groups()) != entry or ("/" in entry[0]) != entry[0].startswith("@"):
        return None
    return tuple(entry)


class ScriptSources(HTMLParser):
    def __init__(self, path, trusted):
        super().__init__()
        self.path = path
        self.trusted = trusted
        self.rows = []

    def handle_starttag(self, tag, attrs):
        if tag != "script":
            return
        properties = dict(reversed(attrs))
        src = (properties.get("src") or "").strip()
        if not re.match(r"^(?:https?:)?//", src, re.I):
            return
        if len(self.rows) >= 256:
            record("external-script", "budget", self.path)
            return
        try:
            url = urlsplit(src)
            hint = package_hint(url)
            identity = None
            if (url.scheme == "https" and url.hostname and not url.username and not url.password
                    and (properties.get("crossorigin") or "").lower() == "anonymous"):
                identity = _sri_identity(properties, self.trusted)
            if len(attrs) != len(properties) or (identity and hint and identity != hint):
                identity = hint = None
        except ValueError:
            identity = hint = None
        name, version = identity or hint or ("unidentified-external-script", None)
        evidence = "외부 스크립트 주소에서 추정 · 파일 내용 미확인"
        if identity:
            evidence = "SRI와 기관 지문 목록 일치 · 원격 응답 미확인"
        elif not version:
            evidence = "패키지 식별 불가 · 배포본의 버전과 SRI를 확인하고 기관 지문 목록에 등록하세요."
        self.rows.append(dict(path=f"{self.path}#script-{len(self.rows)+1}", name=name,
                              version=version, ecosystem="npm", detected_by="sri" if identity else "cdn",
                              evidence=evidence, line=self.getpos()[0], external=True))
        if not version:
            record("external-script", "unsupported", self.path)


def external_scripts(text, path, trusted=None):
    parser = ScriptSources(path, trusted or {})
    if "<script" in text.lower():
        try:
            parser.feed(text)
            parser.close()
        except (ValueError, AssertionError, RecursionError):
            record("external-script", "parse_error", path)
    return parser.rows

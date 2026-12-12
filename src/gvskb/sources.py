"""출처 등록부(`rules/SOURCES.yaml`) — 룰 머리말 `sources:` 의 정본 이름과 되돌아보기.

왜. 룰 403개가 152가지 표기로 기준 문서를 가리켜 "이 기준의 어느 조항을 어느 룰이 보나"를 셀 수 없었다
(2026-12-12 점검). 등록부가 정본 publisher·document 를 정하고, 이 모듈은 세 가지를 한다.

1. ``resolve(publisher, document)`` — 정본과 글자 그대로 같은 등록 항목(없으면 None). validate-rules 가 WARN 으로 알린다.
2. ``normalize(source)`` — 예전 표기를 등록부 ``aliases`` 로 정본으로 바꾼다(문서 이름에 붙은 절 번호는 ``item`` 으로).
   한 출처가 두 문서를 뭉친 꼴("Python·JavaScript 시큐어코딩 가이드")은 둘로 가른다.
3. ``rewrite_frontmatter(text)`` — 룰 파일 머리말의 ``sources:`` 블록만 **글자 단위로** 고쳐 쓴다. 주석·다른 키·본문은
   건드리지 않는다(머리말에는 룰의 내력 주석이 많다 — YAML 을 통째로 다시 덤프하면 그것이 사라진다).

판정 필드(룰셋 지문)는 출처를 보지 않으므로 출처 정규화는 룰셋 버전을 움직이지 않는다.
"""
from __future__ import annotations

import re
from datetime import date, datetime
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

REGISTRY_FILENAME = "SOURCES.yaml"
_ORDER = ("publisher", "document", "version", "item", "url")

#: 한 출처 항목이 두 문서를 가리키는 꼴 — (publisher, document) → 갈라 쓸 (publisher, document, version) 목록.
#: item 은 양쪽에 같이 붙는다. 뒤의 것은 별도 item 을 가질 수 있다(튜플 4번째).
_SPLITS: dict[tuple[str, str], list[tuple[str, str, str | None, str | None]]] = {
    ("한국인터넷진흥원", "Python·JavaScript 시큐어코딩 가이드(2023년 개정본)"): [
        ("한국인터넷진흥원", "Python 시큐어코딩 가이드", "2023년 개정본", None),
        ("한국인터넷진흥원", "JavaScript 시큐어코딩 가이드", "2023년 개정본", None),
    ],
    ("OWASP", "ASVS V4 Access Control · API Security Top 10 2023 API5 (Broken Function Level Authorization)"): [
        ("OWASP", "OWASP ASVS 5.0", None, "V4 Access Control"),
        ("OWASP", "OWASP API Security Top 10 2023", None, "API5 (Broken Function Level Authorization)"),
    ],
}


def _as_date(v) -> date | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


@dataclass(frozen=True)
class SourceEntry:
    key: str
    publisher: str
    document: str
    kind: str
    version: str | None = None
    url: str | None = None
    items_dir: str | None = None
    note: str | None = None
    aliases: tuple[dict, ...] = field(default_factory=tuple)
    checked_at: date | None = None      # 최신판을 공식 배포처에서 마지막으로 확인한 날
    superseded_by: str | None = None    # 후속 판의 key(적히면 이 판을 인용하는 룰은 옮겨야 한다)

    @property
    def label(self) -> str:
        return f"{self.publisher} 「{self.document}」" + (f" {self.version}" if self.version else "")


def registry_path(rules_dir: Path) -> Path:
    return rules_dir / REGISTRY_FILENAME


@lru_cache(maxsize=4)
def _load(path: str) -> tuple[SourceEntry, ...]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out: list[SourceEntry] = []
    seen: set[str] = set()
    for raw in data.get("sources") or []:
        e = SourceEntry(
            key=str(raw["key"]), publisher=str(raw["publisher"]), document=str(raw["document"]), kind=str(raw.get("kind") or "기타"),
            version=(str(raw["version"]) if raw.get("version") is not None else None), url=raw.get("url"),
            items_dir=raw.get("items_dir"), note=raw.get("note"), aliases=tuple(raw.get("aliases") or ()),
            checked_at=_as_date(raw.get("checked_at")), superseded_by=(str(raw["superseded_by"]) if raw.get("superseded_by") else None),
        )
        if e.key in seen:
            raise ValueError(f"SOURCES.yaml: key 중복 {e.key}")
        seen.add(e.key)
        out.append(e)
    for e in out:
        if e.superseded_by and e.superseded_by not in seen:
            raise ValueError(f"SOURCES.yaml: {e.key} 의 superseded_by={e.superseded_by} 가 등록부에 없음")
    return tuple(out)


def registry(rules_dir: Path) -> tuple[SourceEntry, ...]:
    """등록부 전체(파일 순서). 없으면 빈 튜플 — 설치본의 rules/ 옆에 등록부가 없을 수 있다."""
    p = registry_path(rules_dir)
    return _load(str(p.resolve())) if p.is_file() else ()


def by_key(rules_dir: Path) -> dict[str, SourceEntry]:
    return {e.key: e for e in registry(rules_dir)}


def resolve(rules_dir: Path, publisher: str, document: str) -> SourceEntry | None:
    """정본과 글자 그대로 같은 항목만. 별칭은 보지 않는다 — 머리말은 정본이어야 한다."""
    for e in registry(rules_dir):
        if e.publisher == publisher and e.document == document:
            return e
    return None


def _alias_match(entry: SourceEntry, publisher: str, document: str) -> re.Match | None:
    for a in entry.aliases:
        pub_re = a.get("publisher")
        if pub_re:
            if not re.fullmatch(pub_re, publisher):
                continue
        elif publisher != entry.publisher:
            continue
        m = re.fullmatch(str(a.get("document") or ""), document)
        if m:
            return m
    return None


def _apply_entry(entry: SourceEntry, src: dict, m: re.Match | None) -> dict:
    out = {"publisher": entry.publisher, "document": entry.document}
    version = entry.version if entry.version else src.get("version")
    if version is not None:
        out["version"] = str(version)
    item = src.get("item")
    if not item and m is not None and "item" in m.groupdict() and m.group("item"):
        item = m.group("item").strip()
    if item:
        out["item"] = str(item)
    if src.get("url"):
        out["url"] = str(src["url"])
    return out


def normalize(rules_dir: Path, src: dict) -> list[dict] | None:
    """출처 하나를 정본으로. 등록부에 없는 출처는 None(바꿀 근거가 없다). 둘로 가르면 두 개를 돌려준다."""
    pub, doc = str(src.get("publisher") or ""), str(src.get("document") or "")
    split = _SPLITS.get((pub, doc))
    if split:
        out: list[dict] = []
        for p, d, v, it in split:
            piece = {"publisher": p, "document": d, "version": v, "item": it or src.get("item"), "url": src.get("url")}
            norm = normalize(rules_dir, {k: x for k, x in piece.items() if x})
            out.extend(norm or [piece])
        return out
    exact = resolve(rules_dir, pub, doc)
    if exact is not None:
        return [_apply_entry(exact, src, None)]
    for e in registry(rules_dir):
        m = _alias_match(e, pub, doc)
        if m is not None:
            return [_apply_entry(e, src, m)]
    return None


# ── 머리말 글자 단위 고쳐 쓰기 ────────────────────────────────────────────────────────────────────

_FM_RE = re.compile(r"^---\r?\n(.*?)\r?\n---", re.S)


def _fmt(value: str) -> str:
    s = yaml.safe_dump(str(value), allow_unicode=True, width=10_000).strip()
    if s.endswith("\n..."):
        s = s[:-4].rstrip()
    return s


def _emit_item(src: dict) -> list[str]:
    lines: list[str] = []
    first = True
    for k in _ORDER:
        if k in src and src[k] is not None and src[k] != "":
            lines.append(f"{'  - ' if first else '    '}{k}: {_fmt(src[k])}")
            first = False
    return lines


def _parse_item(lines: list[str]) -> dict | None:
    body = []
    for i, ln in enumerate(lines):
        if i == 0:
            stripped = ln.lstrip()
            body.append(" " * (len(ln) - len(stripped) + 2) + stripped[2:])
        else:
            body.append(ln)
    try:
        d = yaml.safe_load("\n".join(body))
    except yaml.YAMLError:
        return None
    return d if isinstance(d, dict) else None


def rewrite_frontmatter(rules_dir: Path, text: str) -> tuple[str, int, list[dict]]:
    """``sources:`` 블록의 항목 중 정본과 다른 것만 다시 쓴다. (새 본문, 바꾼 항목 수, 등록부에 없는 출처 목록)."""
    m = _FM_RE.match(text)
    if not m:
        return text, 0, []
    nl = "\r\n" if "\r\n" in text[: m.end()] else "\n"
    fm_lines = m.group(1).split(nl) if nl in m.group(1) else m.group(1).split("\n")
    try:
        start = next(i for i, ln in enumerate(fm_lines) if re.match(r"^sources:\s*$", ln))
    except StopIteration:
        return text, 0, []
    # 항목 들여쓰기: 보통 `  - ` 이지만 `- `(0칸)도 유효한 YAML 이다. 첫 항목 줄로 판정한다.
    indent = "  "
    for ln in fm_lines[start + 1:]:
        if ln.strip() and not ln.lstrip().startswith("#"):
            indent = ln[: len(ln) - len(ln.lstrip())] if ln.lstrip().startswith("- ") else "  "
            break
    head = indent + "- "
    cont = indent + "  "
    end = start + 1
    while end < len(fm_lines) and (fm_lines[end].strip() == "" or fm_lines[end].startswith(head)
                                   or fm_lines[end].startswith(cont)):
        end += 1
    # 끝의 빈 줄은 다음 키의 것 — 블록에서 뺀다
    while end > start + 1 and fm_lines[end - 1].strip() == "":
        end -= 1
    block = fm_lines[start + 1:end]
    # 항목 나누기: `- ` 로 시작하는 줄이 항목 머리. 그 앞의 들여쓴 주석은 앞 항목(또는 블록 머리)에 붙인다.
    items: list[list[str]] = []
    lead: list[str] = []
    for ln in block:
        if ln.startswith(head):
            items.append([ln])
        elif items:
            items[-1].append(ln)
        else:
            lead.append(ln)
    # 0칸 들여쓰기 블록은 항목을 모두 표준 들여쓰기(`  - `)로 다시 쓴다(한 목록에 들여쓰기가 섞이면 YAML 이 깨진다)
    force = indent != "  "
    out_block: list[str] = list(lead)
    changed = 0
    unknown: list[dict] = []
    for it in items:
        data_lines = [ln for ln in it if not ln.lstrip().startswith("#") and ln.strip()]
        extra = [ln for ln in it if ln.lstrip().startswith("#")]
        parsed = _parse_item(data_lines)
        if parsed is None:
            out_block.extend(it)
            continue
        norm = normalize(rules_dir, parsed)
        if norm is None:
            unknown.append(parsed)
            out_block.extend(it)
            continue
        current = {k: str(parsed[k]) for k in _ORDER if parsed.get(k) not in (None, "")}
        wanted = [{k: str(n[k]) for k in _ORDER if n.get(k) not in (None, "")} for n in norm]
        if wanted == [current] and not force:
            out_block.extend(it)
            continue
        changed += 1
        for n in wanted:
            out_block.extend(_emit_item(n))
        out_block.extend(extra)
    new_fm = fm_lines[: start + 1] + out_block + fm_lines[end:]
    new_text = text[: m.start(1)] + nl.join(new_fm) + text[m.end(1):]
    return new_text, changed, unknown


def unregistered_sources(rules_dir: Path, sources: list) -> list[tuple[str, str]]:
    """룰의 출처 중 등록부 정본과 글자 그대로 같지 않은 (publisher, document)."""
    if not registry(rules_dir):
        return []
    out = []
    for s in sources:
        pub, doc = getattr(s, "publisher", None), getattr(s, "document", None)
        if pub is None and isinstance(s, dict):
            pub, doc = s.get("publisher"), s.get("document")
        if resolve(rules_dir, str(pub), str(doc)) is None:
            out.append((str(pub), str(doc)))
    return out

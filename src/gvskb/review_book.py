"""Offline review form and private, transactional review history.

Opinions are not adjudicated labels or exceptions. Only pseudonyms, bounded
reason codes and report identifiers are persisted by the form.
"""

from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
import sqlite3

from .schema import ScanReport

OPINION = {"tp": "정탐", "fp": "오탐 의심", "over": "등급 과다", "hold": "판단 보류", "fn": "미탐", "tn": "정상 재확인"}
CAUSE = {
    "data": "입력 경로",
    "guard": "보호 처리",
    "scope": "점검 범위",
    "text": "문구·예시",
    "actual": "실제 동작 확인",
    "other": "추가 근거 필요",
}
ACTION = {"open": "미조치", "fixed": "수정", "accepted": "위험 수용", "exception": "예외 처리"}
HEAD = """<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>점검 의견 관리</title><style>
body{max-width:1120px;margin:2rem auto;padding:0 1rem;color:#163048;background:#f5f8fc;
font:16px/1.65 system-ui,sans-serif;word-break:keep-all;overflow-wrap:anywhere}
h1{line-height:1.25} b,small{display:block} article,header,table{background:white;padding:1rem;margin:1rem 0;border:1px solid #d5dee8;border-radius:12px}
select,input,button{font:inherit;border:1px solid #aabbcc;background:white;padding:.4rem;border-radius:6px;margin:.25rem}
button{color:white;background:#135674;cursor:pointer}footer{position:sticky;bottom:0;background:#f5f8fc;padding:.6rem}
table{width:100%;border-collapse:collapse}th,td{padding:.6rem;border-bottom:1px solid #cad6e4;text-align:left}
@media print{footer{display:none}article,tr{break-inside:avoid}}
</style><body>"""


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _options(name, title, items):
    return (
        f'<label>{title}<select name="{name}">'
        + "".join(f'<option value="{k}">{v}</option>' for k, v in items.items())
        + "</select></label>"
    )


def findings(report):
    for i, f in enumerate(report.findings, 1):
        yield i, f.rule_id, f.location.file, f.location.line, f.plain_title or f.title, f.severity.value


def form(report, binding):
    out = [
        HEAD,
        "<header><h1>점검 의견 작성</h1>점검 번호 " + escape(report.inspection_id or "이전 보고서"),
        "<p>의견이 있는 항목만 선택하세요. 조치 상태는 담당자가 확인한 내용입니다. 이 파일로 배포나 예외가 승인되지 않습니다.</p>",
        "내려받은 JSON은 같은 점검 보고서와 함께 가져오세요. HTML에는 파일명과 경로가 포함되므로 내부에서만 사용하세요.</header>",
    ]
    for i, rule, file, line, title, severity in findings(report):
        out += [
            f'<article data-index="{i}"><small>{i} · {escape(rule)} · {escape(severity)}</small>',
            f"<b>{escape(title)}</b>{escape(file)} {line or 0}행<br>",
            _options("vote", "의견", {"": "선택 안 함", **{k: v for k, v in OPINION.items() if k not in ("fn", "tn")}}),
            _options("reason", "근거", {"": "선택", **CAUSE}),
            _options("action", "처리", ACTION),
            "</article>",
        ]
    out += [
        '<article data-index="0"><b>별도 확인한 지점</b>여러 지점은 한 건씩 저장하세요.<br>',
        _options("vote", "의견", {"": "선택 안 함", "fn": "미탐", "tn": "정상 재확인"}),
        '<label>검사 파일<select name="file">'
        + "".join(f'<option value="{i}">{escape(p)}</option>' for i, p in enumerate(report.scanned_files))
        + "</select></label>",
        '<label>행<input name="line" type="number" min="1" style="width:5em"></label>',
        '<label>규칙 ID<input name="rule" placeholder="GOV-…"></label>',
        _options("reason", "근거", {"": "선택", **CAUSE}),
        _options("action", "처리", ACTION),
        "</article>",
        '<footer><button id="save">의견 JSON 내려받기</button><span role="status" id="status"></span></footer>',
    ]
    return (
        "".join(out)
        + """
<script>
document.getElementById("save").onclick=()=>{
 const rows=[],status=document.getElementById("status");
 for(const box of document.querySelectorAll("article")){
  const val=k=>box.querySelector('[name="'+k+'"]')?.value;
  if(!val("vote"))continue;
  const r={index:Number(box.dataset.index),vote:val("vote"),reason:val("reason"),action:val("action")};
  if(!r.index)Object.assign(r,{file:Number(val("file")),rule:val("rule"),line:Number(val("line"))});
  if(!r.reason || (!r.index && (!val("file") || !Number.isInteger(r.line) || r.line<1 || !/^[A-Z][A-Z0-9_-]{1,79}$/.test(r.rule)))){
   status.textContent="선택한 항목의 근거와 별도 확인 위치를 확인하세요."; box.scrollIntoView();return;
  }
  rows.push(r);
 }
 if(!rows.length){status.textContent="의견을 먼저 선택하세요.";return}
 const a=document.createElement("a");
 a.href=URL.createObjectURL(new Blob([JSON.stringify({binding:"BIND",rows})],{type:"application/json"}));
 a.download="review.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
 status.textContent=rows.length+"건 다운로드 요청. 파일 저장 후 CLI에서 가져오세요.";
};
</script></body></html>""".replace("BIND", binding)
    )


def ingest(db, report, binding, data, project):
    if not isinstance(data, dict) or binding != data.get("binding"):
        raise ValueError("원본 보고서와 의견 파일이 일치하지 않습니다.")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{2,64}", project):
        raise ValueError("기관·사업 가명 ID를 영문, 숫자, _ 또는 - 로 지정하세요.")
    entries = data.get("rows")
    if not entries or not isinstance(entries, list) or len(entries) > len(report.findings) + 1:
        raise ValueError("검토 대상 수를 확인하세요.")
    seen = set()
    seen_subjects = set()
    inserted = 0
    with db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY, subject TEXT, binding TEXT, project TEXT, version TEXT, rule TEXT, vote TEXT, reason TEXT, action TEXT, severity TEXT, prior INTEGER, recorded TEXT DEFAULT CURRENT_TIMESTAMP, details TEXT)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS subject_index ON reviews(subject,binding)")
        db.execute("BEGIN IMMEDIATE")
        for row in entries:
            if not isinstance(row, dict):
                raise ValueError("의견 형식 오류")
            i, vote, reason, action = [row.get(k) for k in ("index", "vote", "reason", "action")]
            if not (
                type(i) is int
                and 0 <= i <= len(report.findings)
                and i not in seen
                and all(isinstance(x, str) for x in (vote, reason, action))
                and vote in OPINION
                and reason in CAUSE
                and action in ACTION
                and ((i == 0) == (vote in ("fn", "tn")))
            ):
                raise ValueError("중복·누락 또는 잘못된 판정입니다.")
            seen.add(i)
            if i:
                f = report.findings[i - 1]
                file, line, rule = f.location.file, f.location.line, f.rule_id
                fp, severity = f.match_fingerprint, f.severity.value
                meta = dict(
                    engine=f.engine,
                    confidence=f.confidence,
                    decision=f.decision.value,
                    suppressed=f.suppressed,
                    evidence=digest(f.evidence),
                )
            else:
                j, line, rule = row.get("file"), row.get("line"), row.get("rule")
                if not (
                    type(j) is int
                    and 0 <= j < len(report.scanned_files)
                    and type(line) is int
                    and 0 < line <= 10000000
                    and isinstance(rule, str)
                    and re.fullmatch(r"[A-Z][A-Z0-9_-]{1,79}", rule)
                ):
                    raise ValueError("별도 확인 위치를 확인하세요.")
                file, fp, severity, meta = report.scanned_files[j], None, "unknown", {}
                if any(
                    f.rule_id == rule and f.location.file == file and f.location.line == line for f in report.findings
                ):
                    raise ValueError("해당 위치에 이미 같은 발견이 있습니다.")
            subject = digest([project, file, rule, fp or line])
            if subject in seen_subjects:
                raise ValueError("동일 지문이 중복되었습니다. 위치와 근거를 확인하세요.")
            seen_subjects.add(subject)
            latest = db.execute(
                "SELECT id,vote,reason,action,binding FROM reviews WHERE subject=? ORDER BY id DESC LIMIT 1", (subject,)
            ).fetchone()
            if (
                latest
                and latest[4] != binding
                and db.execute(
                    "SELECT 1 FROM reviews WHERE subject=? AND binding=? LIMIT 1", (subject, binding)
                ).fetchone()
            ):
                raise ValueError("더 최근 점검에 등록된 의견이 있습니다. 해당 보고서를 확인하세요.")
            if latest and latest[1:] == (vote, reason, action, binding):
                continue
            meta.update(
                inspection=report.inspection_id,
                rules=report.ruleset_digest,
                profile=report.profile_digest,
                snapshot=getattr(report.source_snapshot, "content_tree_hash", None),
                scope=digest(report.declared_scope),
                language=Path(file).suffix[:12],
                line=line,
                fingerprint=fp,
            )
            db.execute(
                "INSERT INTO reviews(subject,binding,project,version,rule,vote,reason,action,severity,prior,details) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    subject,
                    binding,
                    digest(project),
                    report.engine_version,
                    rule,
                    vote,
                    reason,
                    action,
                    severity,
                    latest[0] if latest else None,
                    json.dumps(meta),
                ),
            )
            inserted += 1
    return inserted


def dashboard(db):
    groups = defaultdict(list)
    for version, rule, project, vote, reason, severity, prior in db.execute("""
        SELECT r.version,r.rule,r.project,r.vote,r.reason,r.severity,p.action
        FROM reviews r LEFT JOIN reviews p ON p.id=r.prior AND p.binding<>r.binding
        WHERE r.id IN (SELECT max(id) FROM reviews GROUP BY subject,version)"""):
        groups[version, rule, reason].append((project, vote, severity, prior))
    out = [
        HEAD,
        "<h1>현장 의견 추이</h1><p>버전·사례별 최신 의견입니다. 독립 검토 전의 의견으로 공식 성능이나 승인 여부를 판단하지 마세요. ",
        "오탐 의심 비중은 정탐과 오탐 의심 합계 10건부터 표시합니다. 재발 후보는 이전 점검에서 수정한 뒤 다시 보고된 사례입니다.</p>",
        "<div style='overflow:auto'><table><tr>"
        + "".join(
            f"<th>{k}</th>"
            for k in (
                "버전",
                "규칙·근거",
                "사업",
                "정탐",
                "오탐 의심",
                "비중",
                "미탐",
                "등급 과다",
                "보류",
                "정상 재확인",
                "고위험 오탐 의심",
                "재발 후보",
            )
        )
        + "</tr>",
    ]
    for (version, rule, why), entries in sorted(groups.items(), key=lambda x: str(x[0])):
        votes = [x[1] for x in entries]
        fp, tp = votes.count("fp"), votes.count("tp")
        values = [
            version,
            rule + " · " + CAUSE[why],
            len(set(x[0] for x in entries)),
            tp,
            fp,
            f"{100 * fp / (fp + tp):.1f}%" if fp + tp >= 10 else "표본 부족",
            *(votes.count(k) for k in ("fn", "over", "hold", "tn")),
            sum(x[1] == "fp" and x[2] in ("high", "critical") for x in entries),
            sum(x[3] == "fixed" and x[1] != "tn" for x in entries),
        ]
        out.append("<tr>" + "".join("<td>" + escape(str(n)) + "</td>" for n in values) + "</tr>")
    return "".join(out) + "</table></div></body></html>"


def run(args):
    from .field_labels import labels_path

    path = Path(args.book) if args.book else (labels_path().with_suffix(".sqlite3") if labels_path() else None)
    try:
        if not args.dashboard:
            if not args.report:
                raise ValueError("점검 결과 JSON을 지정하세요.")
            raw = Path(args.report).read_bytes()
            report = ScanReport.model_validate_json(raw)
            binding = sha256(raw).hexdigest()
        if args.sheet:
            html = form(report, binding)
        else:
            if not path:
                raise ValueError("의견 기록이 꺼져 있습니다.")
            path.parent.mkdir(exist_ok=True, parents=True)
            with closing(sqlite3.connect(path)) as db:
                if args.ingest:
                    data = json.loads(Path(args.ingest).read_text("utf-8-sig"))
                    count = ingest(db, report, binding, data, args.project or "")
                    print(f"의견 {count}건 저장 · {path}")
                    return 0
                html = dashboard(db)
        target = Path(args.sheet or args.dashboard)
        if target.suffix.lower() != ".html" or target.exists():
            raise ValueError("새 HTML 파일 이름을 지정하세요.")
        with target.open("x", encoding="utf8") as stream:
            stream.write(html)
        print(target)
        return 0
    except (ValueError, OSError, sqlite3.Error, RecursionError) as exc:
        print(
            "점검 의견 처리 실패 — "
            + (str(exc) if type(exc) is ValueError else "입력 형식과 저장 경로, 기존 의견 유무를 확인하세요.")
        )
        return 2

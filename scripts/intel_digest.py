# -*- coding: utf-8 -*-
"""월간 인텔 초안 룰 다이제스트 — 사람이 카드를 하나하나 보지 않아도 되도록.

매월 1일 GitHub Actions가 실행해 rules/intel-proposed/ 상태를 요약한 마크다운을
stdout으로 출력하고, 워크플로가 이를 이슈로 게시한다. 유지관리자는 이슈 하나만
읽고 "우선 검토 후보"에 대해서만 승격 여부를 판단하면 된다.

2026-12-12(설계 20 후속 5단계) 개편 — 초안은 OSV PyPI·npm 권고에 같은 CVE 가 있는
KEV 항목만 만들어지므로(생태계 교차), 카드마다 다음을 함께 보여 준다.
- **패키지(생태계)**: 어느 PyPI·npm 패키지의 취약점인가
- **의존성 검사가 덮음**: 패키지 검사가 영향 버전을 이미 가려내는가(카드 머리말의
  `OSV:` 참조 줄로 센다) — 승격해도 판정은 안 바뀐다는 뜻
- **관련 체커 룰**: 같은 CWE 를 보는 승인 탐지 룰(`related_baseline`) — 코드 검사로도
  보이는 약점 유형인지

우선 검토 후보 선정 기준(자동):
- severity: critical  → 랜섬웨어 캠페인 악용이 확인된 KEV (가장 시급)
- 만료 임박(30일 내) → 곧 자동 폐기되므로 승격하려면 지금 결정해야 함

사용: PYTHONPATH=src python scripts/intel_digest.py [rules/intel-proposed]
"""
from __future__ import annotations

import io
import re
import sys
from datetime import date, timedelta
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

_FM_FIELD = {
    "id": re.compile(r"^id:\s*(\S+)\s*$", re.M),
    "title": re.compile(r"^title_ko:\s*'?(.+?)'?\s*$", re.M),
    "status": re.compile(r"^status:\s*(\S+)\s*$", re.M),
    "severity": re.compile(r"^severity:\s*(\S+)\s*$", re.M),
    "verified_at": re.compile(r"^verified_at:\s*(\d{4}-\d{2}-\d{2})\s*$", re.M),
    "review_due": re.compile(r"^review_due:\s*(\d{4}-\d{2}-\d{2})\s*$", re.M),
    "cwe": re.compile(r"^cwe:\s*\[(.*?)\]\s*$", re.M),
    "related": re.compile(r"^related_baseline:\s*\[(.*?)\]\s*$", re.M),
    # render_kev_rule 이 쓰는 한 줄: "    - 'OSV: GHSA-…, PYSEC-… — PyPI: pkg, npm: pkg'"
    "osv": re.compile(r"^\s+- 'OSV:\s*(.+?)\s+—\s+(.+?)'\s*$", re.M),
}


def _list(raw: str) -> list[str]:
    return [t.strip().strip("'\"") for t in raw.split(",") if t.strip().strip("'\"")]


def _parse(path: Path) -> dict:
    head = path.read_text(encoding="utf-8")[:6000]
    out: dict = {"file": path.name}
    for key, rx in _FM_FIELD.items():
        m = rx.search(head)
        if key == "osv":
            out["osv_advisories"] = _list(m.group(1)) if m else []
            out["packages"] = _list(m.group(2).replace("''", "'")) if m else []
        elif key in ("cwe", "related"):
            out[key] = _list(m.group(1)) if m else []
        else:
            out[key] = m.group(1) if m else ""
    out["deps_covered"] = bool(out["packages"])
    return out


def _d(value: str) -> date | None:
    try:
        return date.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def _row(c: dict) -> str:
    pkgs = ", ".join(f"`{p}`" for p in c["packages"]) or "—"
    cwes = ", ".join(c["cwe"]) or "—"
    related = ", ".join(f"`{r}`" for r in c["related"]) or "없음"
    covered = "예" if c["deps_covered"] else "미확인"
    return f"| `{c['id']}` | {pkgs} | {covered} | {cwes} | {related} | {c['review_due'] or '—'} |"


def _table(cards: list[dict], limit: int) -> None:
    print("| 카드 | 패키지(생태계) | 의존성 검사가 덮음 | CWE | 관련 체커 룰(같은 CWE) | 폐기 예정일 |")
    print("|---|---|---|---|---|---|")
    for c in cards[:limit]:
        print(_row(c))
    if len(cards) > limit:
        print(f"| … | 외 {len(cards) - limit}건 | | | | |")
    print()


def main() -> int:
    rules_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("rules/intel-proposed")
    today = date.today()
    soon = today + timedelta(days=30)

    cards = []
    if rules_dir.exists():
        cards = [_parse(p) for p in sorted(rules_dir.glob("INTEL-*.md"))]
    proposed = [c for c in cards if c["status"] == "proposed"]
    approved = [c for c in cards if c["status"] == "approved"]

    new_this_month = [c for c in proposed
                      if (d := _d(c["verified_at"])) and (today - d).days <= 31]
    expiring = [c for c in proposed
                if (d := _d(c["review_due"])) and today <= d <= soon]
    ransomware = [c for c in proposed if c["severity"] == "critical"]
    covered = [c for c in proposed if c["deps_covered"]]
    with_rules = [c for c in proposed if c["related"]]
    unconfirmed = [c for c in proposed if not c["deps_covered"]]

    print(f"## 인텔 초안 룰 월간 다이제스트 — {today.isoformat()}")
    print()
    print("| 항목 | 수 |")
    print("|---|---|")
    print(f"| 대기 중 초안(proposed) | {len(proposed)} |")
    print(f"| 이번 달 신규 | {len(new_this_month)} |")
    print(f"| 의존성 검사가 덮음(OSV PyPI·npm 등록) | {len(covered)} |")
    print(f"| 같은 CWE 를 보는 승인 탐지 룰이 있음 | {len(with_rules)} |")
    print(f"| 30일 내 자동 폐기 예정 | {len(expiring)} |")
    print(f"| 승격 완료(approved) | {len(approved)} |")
    print()

    if not proposed:
        print("**이번 달 조치 필요 없음** — 대기 중 초안이 없습니다. "
              "(KEV 데이터는 캐시로 계속 판정에 반영되고 있습니다. 초안은 OSV PyPI·npm 에 "
              "등록된 CVE 만 만들어지므로, 체커 대상 밖 KEV 는 애초에 카드가 되지 않습니다.)")
        return 0

    if ransomware:
        print("### 우선 검토 후보 — 랜섬웨어 악용 확인(critical)")
        print()
        print("승격할 가치가 가장 높은 카드입니다. 파일을 열어 `status: approved`로 "
              "바꾸면 지식 검색에서 확정 정보로 노출됩니다(코드 스캔에는 영향 없음).")
        print()
        _table(ransomware, 15)

    print("### 대기 중 초안 전체")
    print()
    print("「의존성 검사가 덮음」이 **예**이면 패키지 검사가 영향 버전을 이미 가려내므로 "
          "승격은 설명을 보이게 할 뿐 판정을 바꾸지 않습니다. 「관련 체커 룰」이 **없음**이면 "
          "그 약점 유형은 코드 검사로는 보지 않고 패키지 검사로만 걸립니다.")
    print()
    _table(proposed, 40)

    if unconfirmed:
        print("### 생태계 미확인 카드")
        print()
        print("OSV PyPI·npm 교차 없이 만들어진 카드입니다(필터 도입 전 생성 또는 OSV 캐시 없이 생성). "
              "다음 일일 갱신에서 OSV 에 없는 CVE 는 자동 폐기됩니다.")
        print()
        for c in unconfirmed[:20]:
            print(f"- `{c['id']}` — {c['title']}")
        print()

    if expiring:
        print("### 30일 내 자동 폐기 예정")
        print()
        print("승격하지 않으면 아래 카드는 기한이 지나 자동 삭제됩니다. "
              "**아무것도 하지 않아도 안전합니다** — 위협 데이터 자체는 캐시로 계속 반영됩니다.")
        print()
        for c in expiring[:20]:
            print(f"- `{c['id']}` — {c['title']} ({c['review_due']} 폐기)")
        print()

    print("---")
    print("*자동 생성 다이제스트입니다. 초안 카드는 스캐너에 집행되지 않으며(status 게이트), "
          "기한이 지나면 자동 폐기됩니다 — 이 이슈는 '승격할 것만 고르는' 용도입니다. "
          "초안은 CISA KEV 가운데 OSV PyPI·npm 권고에 같은 CVE 가 등록된 항목(체커 대상 언어)만 만들어집니다.*")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""gvskb CLI — MCP 없이도 단독으로 쓸 수 있는 공공 보안 스캐너 명령어.

공무원이 IT 부서 도움 없이 자기 PC에서 ``gvskb scan ./프로젝트`` 한 줄로
보고용 마크다운을 받아볼 수 있도록 설계되어 있습니다.

Subcommands:
    gvskb scan <path>            파일 또는 디렉토리 검사 → Markdown/JSON
    gvskb check-package <name>   PyPI/npm 패키지 단건 검사 (OSV.dev)
    gvskb report <findings.json> 저장된 ScanReport JSON을 Markdown으로 변환
    gvskb rules                  로드된 룰 수와 ID 목록
    gvskb status --json          설치 신원·커밋을 자동화용 JSON으로 출력
    gvskb doctor                 실행 환경·룰·MCP·네트워크 진단
    gvskb validate-rules         룰 frontmatter·중복·regex·만료·엔진 선언 검증
    gvskb catalog                점검 카탈로그(룰 ↔ 엔진 ↔ 검증) 생성 · --check 로 최신 여부
    gvskb update-intel           CISA KEV·OSV 등 외부 보안 피드를 로컬 캐시에 갱신
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from .intel import DEFAULT_PROPOSED_DIR, promote_kev_to_rules
from .report import render_html, render_markdown
from .report_style import embed_fonts
from .scanner import DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES, scan_path
from .schema import ScanReport

EXIT_OK = 0
EXIT_FINDINGS_WARN = 1
EXIT_FINDINGS_BLOCK = 2
EXIT_UNDETERMINED = 3        # 판정 불가 — 검사된 것이 없거나 필수 엔진이 돌지 않았다('경고'와 구분)
EXIT_USAGE = 64
EXIT_NOT_FOUND = 66


# 라이브러리 기본값을 **그대로** 쓴다. 예전에는 여기에 500 을 따로 적어 두었는데,
# scanner.DEFAULT_MAX_FILES 를 20,000 으로 올렸을 때 이 줄이 남아 CLI 만 500 에
# 묶여 있었다 — 실제로 사용자가 쓰는 경로가 조용히 절단되고 있었다.
# 같은 숫자를 두 곳에 적으면 언젠가 어긋난다. 재선언하지 않는다.
SCAN_MAX_FILES_DEFAULT = DEFAULT_MAX_FILES


def _scan_reproduce_command(args: argparse.Namespace) -> str:
    """Reconstruct the minimal `gvskb scan` invocation that produced this run.

    Only non-default options are emitted so the command stays readable for the
    common case (`gvskb scan <path>`).

    **판정을 바꾸는 옵션은 하나도 빠뜨리면 안 된다.** 보고서는 이 명령 위에
    "같은 결과를 다시 만들거나 다른 환경에서 검증하려면"이라고 적는다 — 재현을
    명시적으로 주장하는 문장이다. 그런데 ``--include-installed``(전이 의존성
    포함 여부)와 ``--env``(쿨다운 기준일 3·7·14일)가 빠져 있었고, 둘 다 빠지면
    **발견이 줄어드는 방향**으로 결과가 달라진다. 검증하러 재실행한 사람이 더
    깨끗한 결과를 받고 "해소됐다"고 읽게 된다 — 도구가 스스로 만드는 초록불이다.

    종료 코드만 바꾸는 것(``--fail-on``)과 부산물만 만드는 것(``--registry-bundle``)
    은 넣지 않는다. 명령이 길어질 뿐 재현되는 판정은 같다.
    """
    parts: list[str] = ["gvskb", "scan", str(args.path)]
    if args.profile and args.profile != "public-default-strict":
        parts += ["--profile", args.profile]
    if args.scenario:
        parts += ["--scenario", args.scenario]
    if args.max_files and args.max_files != SCAN_MAX_FILES_DEFAULT:
        parts += ["--max-files", str(args.max_files)]
    if getattr(args, "max_file_bytes", None) and args.max_file_bytes != DEFAULT_MAX_FILE_BYTES:
        parts += ["--max-file-bytes", str(args.max_file_bytes)]
    # 46차 — 패키지 검사는 기본(local)이다. 기본과 다를 때만 적는다: online 은 외부 조회가
    # 더해져 발견이 **늘** 수 있고, off 는 **줄** 수 있다. 둘 다 재현에 필요하다.
    # **적용된** 모드를 적는다(환경변수 GVSKB_DEPS_MODE 로 바뀐 것도 포함) — 요청만 적으면 다른 PC 의
    # 재현자가 기본값으로 돌려 다른 결과를 받는다(검증 지적 MEDIUM-2).
    mode = getattr(args, "_deps_mode", None) or _requested_deps_mode(args)
    if mode and mode != "local":
        parts += ["--deps", mode]
    if getattr(args, "include_installed", False):
        parts += ["--include-installed"]
    if getattr(args, "pii_patterns", None):
        parts += ["--pii-patterns", str(args.pii_patterns)]   # 기관 패턴은 발견을 **늘리는** 입력 — 재현에 필요
    if getattr(args, "env", None):
        parts += ["--env", str(args.env)]
    return " ".join(parts)


_USER_LABEL_MAX = 200
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _user_label(value: str | None) -> str | None:
    """사용자가 적은 짧은 글(대상 버전·검사 범위)을 문서에 실을 모양으로 — 숨은 문자를 지우고 200자로 자른다.

    값을 고치거나 추정하지 않는다. 비면 None(리포트는 「입력하지 않음」).
    """
    if value is None:
        return None
    text = re.sub(r"\s+", " ", _CONTROL_CHARS.sub(" ", str(value))).strip()
    return text[:_USER_LABEL_MAX] or None


def _scan_exit_code(report: ScanReport, fail_on: str) -> int:
    """`--fail-on` 정책 → 종료코드.

    판정은 ``gate.gate_status`` 한 곳에서만 계산한다. 예전에는 여기서
    ``report.summary.blocked`` 를 직접 읽었는데, 그 값은 **소스 발견만** 본다 —
    의존성 감사는 스캔이 끝난 뒤에 붙기 때문이다. 그래서 CRITICAL 취약 패키지가
    있어도 보고서 본문은 "배포 불가"인데 종료코드는 0 이었다.
    """
    from .gate import gate_status, should_fail

    if not should_fail(report, fail_on):
        return EXIT_OK
    status = gate_status(report)
    if status["blocked"]:
        return EXIT_FINDINGS_BLOCK
    if status["verdict"] == "undetermined":
        return EXIT_UNDETERMINED
    return EXIT_FINDINGS_WARN


def _emit_doc_report(
    report: ScanReport,
    *,
    fmt: str,
    output: str | None,
    reproduce_command: str | None,
) -> None:
    """Stream or save a human report (markdown/html).

    파일 저장(-o) 시에는 비전공 사용자가 바로 열어볼 수 있도록 항상 .md 와 .html
    을 함께 만든다. stdout 출력일 때만 선택한 형식 하나를 낸다.
    """
    # 저장할 때는 **저장될 경로를 문서 안에 새긴다.** stderr 한 줄은 놓치기 쉽고,
    # 파일만 전달받은 사람은 원본이 어디 있는지 알 방법이 없다. 화면으로만
    # 흘려보내는 경우(`--stdout`)에는 저장 경로가 없으므로 적지 않는다.
    # 렌더러마다 **자기 경로**를 새긴다 — HTML 이 .md 경로를 자기 위치라고 적고
    # 있었다(실측 2026-08-29). 결재·감사에 인용되는 문서가 자기 출처를 틀리게 말했다.
    saved_md = str(Path(output).with_suffix(".md")) if output else None
    saved_html = str(Path(output).with_suffix(".html")) if output else None

    md = render_markdown(report, reproduce_command=reproduce_command, saved_path=saved_md)
    html_doc = render_html(report, reproduce_command=reproduce_command, saved_path=saved_html)

    if not output:
        text = html_doc if fmt == "html" else md
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return

    out = Path(output)
    # -o 로 규약 밖 경로를 준 경우 한 줄 안내 — 강제하지는 않는다(사용자 선택 존중).
    # 에이전트가 임의 경로를 지정해 점검 이력이 흩어지는 것을 줄이기 위함이다.
    from .report_store import REPORT_DIR_NAME
    if REPORT_DIR_NAME not in str(out).replace("\\", "/"):
        print(
            f"[gvskb] 참고: 표준 보관 위치는 <검사경로>/{REPORT_DIR_NAME}/ 입니다 "
            "(-o 를 생략하면 자동으로 그곳에 저장됩니다).",
            file=sys.stderr,
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    md_path = out.with_suffix(".md")
    html_path = out.with_suffix(".html")
    md_path.write_text(md, encoding="utf-8")
    html_path.write_text(embed_fonts(html_doc), encoding="utf-8")
    print(
        f"[gvskb] saved report: {md_path} + {html_path} "
        f"(scanned={len(report.scanned_files)}, findings={report.summary.finding_count})",
        file=sys.stderr,
    )


def _requested_deps_mode(args: argparse.Namespace) -> str | None:
    """사용자가 요청한 패키지 검사 모드 — ``--deps`` 가 우선, 예전 ``--check-deps`` 는 online 별칭."""
    explicit = getattr(args, "deps", None)
    if explicit:
        return str(explicit)
    if getattr(args, "check_deps", False):
        return "online"
    return None


def _auto_refresh_intel() -> None:
    """패키지 검사 직전 위협정보 자동 갱신 — 실패·망분리·옵트아웃은 조용히 넘어간다.

    본문은 ``deps_check.auto_refresh_intel`` 로 옮겼다(CLI·MCP 공용). 이름은 기존 테스트·
    문서가 가리키므로 남긴다.
    """
    try:
        from .deps_check import auto_refresh_intel
        auto_refresh_intel()
    except Exception:  # noqa: BLE001 — 갱신 실패가 검사를 막으면 안 된다
        return


def _run_dependency_audit(
    root: Path,
    report: ScanReport,
    env_grade: str | None = None,
    include_installed: bool | None = None,
    mode: str | None = None,
    _explicit: bool = False,
) -> dict | None:
    """스캔 결과에서 매니페스트를 찾아 패키지 취약·악성 검사를 수행한다.

    본문은 ``deps_check.run_dependency_audit`` 에 있다(CLI·MCP 가 같은 코드를 쓴다 — 46차).
    ``mode`` 가 None 이면 예전 동작(``GVSKB_MODE=offline`` 이면 로컬, 아니면 온라인).
    """
    from .deps_check import run_dependency_audit

    result = run_dependency_audit(
        root, report, mode=mode, env_grade=env_grade, include_installed=include_installed,
    )
    # 못 찾았다는 알림은 사용자가 모드를 **직접 지정**했을 때만 — 기본 검사에서 정적 페이지마다
    # 같은 줄이 찍히면 소음이 된다. 기록은 보고서 머리표(패키지 매니페스트 없음)에 남는다.
    if getattr(report.coverage, "unsupported_manifest_count", 0):
        print(f"[gvskb] 미지원 패키지 목록 {report.coverage.unsupported_manifest_count}개 · 별도 점검 필요", file=sys.stderr)
    elif result is None and mode in ("local", "online") and _explicit:
        print(
            "[gvskb] 패키지 검사: 검사할 매니페스트(requirements*.txt·pyproject.toml·package.json·락파일)를 "
            "찾지 못했습니다 — 패키지가 없는 프로젝트가 아니라면 파일 위치를 확인하세요.",
            file=sys.stderr,
        )
    return result


def _emit_registry_bundle(
    args: argparse.Namespace,
    dependency_audit: dict | None,
    saved_report: Path | None,
) -> None:
    """반입 번들을 쓴다 — 명시 경로(``--registry-bundle``)와 리포트 사이드카.

    리포트를 파일로 남길 때만 사이드카를 만든다. 화면으로만 출력한 실행(``--stdout``)
    에서 파일이 슬그머니 생기면, 담당자가 만든 줄 모르는 반출 심사 대상이 디스크에
    남게 된다.
    """
    if not dependency_audit or not (dependency_audit.get("audits") or []):
        return
    explicit = getattr(args, "registry_bundle", None)
    if not explicit and saved_report is None:
        return
    # 46차 — 패키지 검사가 기본이 되면서 **모든** 검사에 반입 번들 사이드카가 따라붙게 됐다. 번들은
    # 기관 레지스트리 제출물(반출 심사 대상)이라 사용자가 뜻하지 않은 파일이 매번 생기면 안 된다.
    # 예전 `--check-deps`(=online 요청) 때와 같은 조건, 즉 사용자가 온라인 조회를 **요청**했거나 경로를
    # 명시했을 때만 만든다. 망분리라 local 로 내려갔어도 요청은 요청이다(예전 동작과 같다).
    if not explicit and getattr(args, "_deps_requested", None) != "online":
        return

    from .tools.registry_bundle import bundle_notice, build_bundle, write_bundle

    bundle = build_bundle(dependency_audit, caller="cli:manual")
    targets: list[Path] = []
    if explicit:
        targets.append(Path(explicit))
    if saved_report is not None:
        targets.append(saved_report.with_name(saved_report.stem + ".registry-bundle.json"))

    for t in targets:
        try:
            path, sidecar = write_bundle(bundle, t)
        except OSError as exc:
            # 번들 쓰기 실패가 검사 실패는 아니다 — 단, 침묵하지도 않는다.
            print(f"[gvskb] ⚠ 반입 번들을 쓰지 못했습니다({t}): {exc}", file=sys.stderr)
            continue
        print(f"[gvskb] 반입 번들 저장: {path} (+ {sidecar.name})", file=sys.stderr)
    print(bundle_notice(bundle), file=sys.stderr)


def _cmd_scan(args: argparse.Namespace) -> int:
    # (#1) 존재하지 않는 경로를 "위험 없음"으로 침묵 처리하지 않는다 — 보안
    # 도구에서 경로 오타를 통과시키면 거짓 안심을 준다. 명확히 실패시킨다.
    target = Path(args.path)
    if not target.exists():
        print(
            f"[gvskb] 경로를 찾을 수 없습니다: {target}\n"
            f"         경로(오타·상대경로)를 확인하세요. 검사를 수행하지 않았습니다.",
            file=sys.stderr,
        )
        return EXIT_NOT_FOUND

    # (#4) 알 수 없는 프로파일을 조용히 수용하지 않는다 — 오타 시 의도와 다른
    # 정책이 적용될 수 있으므로 즉시 경고한다.
    #
    # **여기서 args.profile 을 바꾸지 않는다.** 예전에는 기본값으로 미리 치환했는데,
    # 그러면 스캐너가 정상 프로파일을 받은 것으로 보여 `profile_fallback` 이 남지
    # 않았다 — stderr 경고는 휘발되고 **결재 붙임으로 나가는 리포트에는 운영자가
    # 무엇을 요청했는지 흔적이 없었다**(하네스 지적, 2026-08-03).
    # 스캐너가 대체·기록을 함께 처리하므로 여기서는 알리기만 한다. 재현 명령에도
    # 운영자가 실제로 친 값이 남아, 그 명령을 다시 실행하면 같은 결과가 나온다.
    try:
        from .profiles import DEFAULT_PROFILE_ID, list_profiles
        known = set(list_profiles())
        if known and args.profile not in known:
            print(
                f"[gvskb] ⚠ 알 수 없는 프로파일 '{args.profile}' — 기본값 "
                f"'{DEFAULT_PROFILE_ID}'로 진행합니다. (사용 가능: {', '.join(sorted(known))})",
                file=sys.stderr,
            )
    except Exception:
        pass  # 프로파일 목록을 못 읽어도 스캔 자체는 진행

    report = scan_path(
        args.path,
        scenario=args.scenario,
        profile=args.profile,
        max_files=args.max_files,
        max_file_bytes=getattr(args, "max_file_bytes", None) or DEFAULT_MAX_FILE_BYTES,
        pii_patterns=getattr(args, "pii_patterns", None),
    )

    # 패키지(의존성) 검사 — 46차부터 **기본 실행**이다. 기본 모드 local 은 로컬 위협정보
    # 캐시만 대조하므로 프로젝트 정보가 PC 밖으로 나가지 않는다. `--deps online` 이면 OSV·
    # 공식 저장소 조회(패키지명·버전만 전송), `--deps off` 면 생략하되 생략 사실을 기록한다.
    from .deps_check import attach_dependency_check, resolve_deps_mode, user_notice

    requested = _requested_deps_mode(args)
    deps_mode, deps_note = resolve_deps_mode(requested)
    if getattr(args, "check_deps", False) and not getattr(args, "deps", None):
        # 47차 — 포털·하네스가 0.5 시절 호출을 그대로 박아 두어 기본(local)과 신선도 게이트를
        # 우회하고 있었다. 별칭은 유지하되 그 사실을 한 줄 알린다(종료코드·결과는 바꾸지 않는다).
        print(
            "[gvskb] 참고: `--check-deps` 는 `--deps online`(외부 조회) 과 같습니다. 0.6.0 부터 패키지 검사는 "
            "기본으로 수행되므로, 폐쇄망·개발 PC 의 기본 호출에서는 옵션을 빼거나 `--deps local` 을 쓰세요.",
            file=sys.stderr,
        )
    args._deps_requested = requested   # 반입 번들 사이드카 조건(_emit_registry_bundle)이 읽는다
    args._deps_mode = deps_mode        # 재현 명령(_scan_reproduce_command)이 적용 모드를 읽는다
    if deps_note:
        print(f"[gvskb] 패키지 검사 모드: {deps_note}", file=sys.stderr)
    dep_audit = _run_dependency_audit(
        target, report,
        env_grade=getattr(args, "env", None),
        include_installed=(True if getattr(args, "include_installed", False) else (False if getattr(args, "no_installed", False) else None)),
        mode=deps_mode,
        _explicit=requested is not None,
    )
    dep_record = attach_dependency_check(
        report, mode=deps_mode, requested=requested, audit=dep_audit, note=deps_note,
    )
    if (_dep_msg := user_notice(dep_record)):
        print(f"[gvskb] {_dep_msg}", file=sys.stderr)

    # (#1) 경로는 존재하지만 검사 대상 파일이 0개인 경우(빈 폴더·확장자 불일치)
    # 도 "위험 없음"으로 오해하지 않도록 경고한다.
    if not report.scanned_files:
        print(
            "[gvskb] ⚠ 검사된 파일이 없습니다 (스캔 대상 0개). "
            "지원 확장자·제외 디렉터리·--max-files 설정을 확인하세요.",
            file=sys.stderr,
        )

    # 게이트 판정을 보고서에 새긴다 — 의존성 감사가 붙은 **뒤**여야 한다.
    from .gate import attach_gate
    attach_gate(report)
    if report.gate and report.gate.get("requires_action"):
        print("[gvskb] " + report.gate["reason"] + " " + report.gate["deployment_reason"], file=sys.stderr)
    # 재현 명령도 결과 안에 새긴다 — `gvskb report` 로 다시 렌더해도 잃지 않게.
    report.reproduce_command = _scan_reproduce_command(args)
    # 사용자가 적은 대상 버전·검사 대상 범위 — 판정과 무관한 머리 정보라 재현 명령에는 넣지 않는다.
    report.project_version = _user_label(getattr(args, "project_version", None))
    report.declared_scope = _user_label(getattr(args, "declared_scope", None))
    if getattr(args, "baseline", None):
        from .recheck import compare_reports, load_evidence
        try:
            prior = ScanReport.model_validate(load_evidence(args.baseline))
            report.comparison = compare_reports(prior, report)
        except (OSError, ValueError, RecursionError):
            print("[gvskb] 이전 보고서의 경로·형식 또는 검사 대상을 확인하세요.", file=sys.stderr)
            return EXIT_UNDETERMINED
    # 이 체커가 구판이면 **보고서가 스스로 말하게** 한다(머리표 '판정 기준' 칸 + stderr).
    # 비차단·하루 캐시·망분리/옵트아웃 시 무동작 — release_check 참조.
    try:
        from .release_check import stamp_report
        stamp_report(report)
    except Exception:  # noqa: BLE001 — 릴리스 확인 실패가 검사를 막으면 안 된다
        pass

    if args.format in ("json", "sarif"):
        if args.format == "sarif":
            from .report import render_sarif
            payload = render_sarif(report)
        else:
            payload = report.model_dump(mode="json")
        output_text = json.dumps(payload, ensure_ascii=False, indent=2)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output_text, encoding="utf-8")
            print(
                f"[gvskb] saved {args.format} report to {out_path} "
                f"(scanned={len(report.scanned_files)}, findings={report.summary.finding_count})",
                file=sys.stderr,
            )
            _emit_registry_bundle(args, report.dependency_audit, out_path)
        else:
            sys.stdout.write(output_text)
            if not output_text.endswith("\n"):
                sys.stdout.write("\n")
            _emit_registry_bundle(args, report.dependency_audit, None)
    else:
        # -o 를 주지 않아도 **규약 위치에 저장**한다(--stdout 으로만 끈다).
        # 기존에는 화면에 흘려보내 사라졌고, 결재에 첨부할 파일이 남지 않았다.
        output = args.output
        if not output and not getattr(args, "stdout", False):
            from .report_store import (
                REPORT_DIR_NAME,
                default_report_basename,
                ensure_writable,
                gitignore_hint,
                resolve_report_path,
            )
            # `--report-dir` 은 이번 한 번만 — 설정·환경변수보다 우선한다.
            once = getattr(args, "report_dir", None)
            explicit = (
                str(Path(once).expanduser()
                    / default_report_basename(args.path, shared=True))
                if once else None
            )
            base, fallback_note = ensure_writable(
                resolve_report_path(args.path, explicit=explicit))
            output = str(base)
            if fallback_note:
                print(f"[gvskb] ⚠ {fallback_note}", file=sys.stderr)
            elif REPORT_DIR_NAME in str(base).replace("\\", "/"):
                print(f"[gvskb] {gitignore_hint()}", file=sys.stderr)
        _emit_doc_report(
            report,
            fmt=args.format,
            output=output,
            reproduce_command=_scan_reproduce_command(args),
        )
        _emit_registry_bundle(args, report.dependency_audit, Path(output) if output else None)

    _emit_sbom(args, report)
    return _scan_exit_code(report, args.fail_on)


def _emit_sbom(args: argparse.Namespace, report: ScanReport) -> None:
    """`--sbom <경로>` 로 CycloneDX 를 저장한다.

    의존성 검사 없이 SBOM 만 달라고 하면 **빈 문서를 조용히 쓰지 않는다** —
    컴포넌트 0개짜리 SBOM 은 "의존성이 없다"로 읽히는데, 실제로는 안 본 것이다.
    """
    path = getattr(args, "sbom", None)
    if not path:
        return
    from .sbom import to_cyclonedx

    audit = report.dependency_audit
    if not audit or not any((a.get("checks") or []) for a in _sbom_audits(audit)):
        print(
            "[gvskb] ⚠ --sbom: 패키지 검사 결과가 없어 SBOM 을 쓰지 않았습니다. "
            "매니페스트(requirements*.txt·package.json·락파일)가 검사 경로 안에 있는지, "
            "`--deps off` 로 생략하지 않았는지 확인하세요 — 컴포넌트 0개짜리 SBOM 은 "
            "'의존성이 없다'로 읽힙니다.",
            file=sys.stderr,
        )
        return
    doc = to_cyclonedx(
        audit,
        target=str(report.target),
        engine_version=report.engine_version,
        ruleset_version=report.ruleset_version,
        ruleset_digest=report.ruleset_digest,
        generated_at=report.generated_at,
        name=getattr(args, "project_name", None),
        project_version=report.project_version,
        declared_scope=report.declared_scope,
        inspection_id=report.inspection_id,
        unsupported_manifest_count=getattr(report.coverage, "unsupported_manifest_count", 0),
    )
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    n_vuln = len(doc.get("vulnerabilities") or [])
    print(f"[gvskb] SBOM(CycloneDX {doc['specVersion']}) 저장: {out} "
          f"— 컴포넌트 {len(doc['components'])}개 · 취약점 {n_vuln}건", file=sys.stderr)


def _sbom_audits(audit: dict) -> list[dict]:
    inner = audit.get("audits")
    return [a for a in inner if isinstance(a, dict)] if isinstance(inner, list) else [audit]


def _cmd_sbom_report(args: argparse.Namespace) -> int:
    """SBOM → HTML 열람 보고서(설계 A3). 원본에 없는 값은 「원본 미기재」로 둔다."""
    from .sbom_html import render_sbom_html_file

    try:
        out = render_sbom_html_file(args.file, args.output)
    except (OSError, ValueError) as exc:
        print(f"[gvskb] SBOM HTML 을 만들지 못했습니다: {exc}", file=sys.stderr)
        return 2
    print(f"[gvskb] SBOM HTML 저장: {out}", file=sys.stderr)
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    """건네받은 SBOM 을 그대로 검사한다 — 소스가 없어도 컴포넌트는 볼 수 있다."""
    import asyncio as _asyncio

    from .sbom import SbomParseError, parse_sbom
    from .tools.check_package import check_package_impl

    try:
        text = Path(args.file).read_text(encoding="utf-8-sig")
    except OSError as exc:
        print(f"[gvskb] SBOM 파일을 읽지 못했습니다: {exc}", file=sys.stderr)
        return EXIT_NOT_FOUND
    try:
        parsed = parse_sbom(text)
    except SbomParseError as exc:
        print(f"[gvskb] {exc}", file=sys.stderr)
        return EXIT_USAGE

    pkgs = parsed["packages"][: args.limit]
    dropped = len(parsed["packages"]) - len(pkgs)

    async def _run() -> list[dict]:
        return [await check_package_impl(p["name"], version=p["version"],
                                         ecosystem=p["ecosystem"])
                for p in pkgs]

    checks = _asyncio.run(_run()) if pkgs else []
    vuln = [c for c in checks if c.get("verdict") in ("vulnerable", "malicious")]
    unchecked = [c for c in checks if not c.get("checked")]

    if args.json:
        sys.stdout.write(json.dumps({
            "format": parsed["format"], "spec_version": parsed["spec_version"],
            "checked_count": len(checks), "vulnerable_count": len(vuln),
            "unchecked_count": len(unchecked),
            "skipped": parsed["skipped"], "truncated_count": max(0, dropped),
            "checks": checks,
        }, ensure_ascii=False, indent=2) + "\n")
    else:
        print(f"SBOM: {parsed['format']} {parsed['spec_version'] or ''}".rstrip())
        print(f"  컴포넌트 {len(parsed['packages'])}개 중 {len(checks)}개 검사 · "
              f"취약 {len(vuln)}종 · 판정 불가 {len(unchecked)}종")
        for c in vuln:
            print(f"  [{c.get('max_cve') or '?'}] {c['name']} {c.get('version')} "
                  f"— 취약점 {c.get('vulnerability_count')}건"
                  + (f" · 권고 {c['recommended_version']}" if c.get("recommended_version") else ""))
        # 건너뛴 것과 잘린 것은 **반드시** 말한다. 조용히 빠지면 "안전"으로 읽힌다.
        if parsed["skipped"]:
            print(f"  ⚠ SBOM 에서 읽지 못한 컴포넌트 {len(parsed['skipped'])}개 "
                  "— '안전'이 아니라 '보지 못함'입니다:")
            for s in parsed["skipped"][:5]:
                print(f"      · {s['name']}: {s['reason']}")
            if len(parsed["skipped"]) > 5:
                print(f"      · 외 {len(parsed['skipped']) - 5}개")
        if dropped > 0:
            print(f"  ⚠ 상한(--limit {args.limit})에 걸려 {dropped}개를 검사하지 "
                  "않았습니다 — 상한을 올려 다시 검사하세요.")
        if unchecked:
            print("  ⚠ 판정 불가는 '안전'이 아닙니다 — 온라인 환경에서 다시 검사하세요.")

    if vuln:
        return EXIT_FINDINGS_BLOCK
    return EXIT_FINDINGS_WARN if (unchecked or parsed["skipped"] or dropped > 0) else EXIT_OK


def _single_check_mode(requested: str | None) -> str | None:
    """단건 조회(check-package)의 경로 — 요청값 → ``GVSKB_DEPS_MODE`` → None(기본: 온라인, 망분리면 로컬).

    scan 의 기본은 local 이지만 단건 **설치 전 확인**은 다르다: 로컬 캐시만으로는 존재하지 않는
    패키지(슬롭스쿼팅)를 '알려진 문제 없음'으로 읽게 되므로 온라인 실재 확인이 핵심 가치다(VCPS-C4).
    그래서 기본을 바꾸지 않고, 기관이 ``GVSKB_DEPS_MODE`` 로 정했거나 사용자가 ``--deps`` 로 고르면 따른다.
    ``off`` 는 단건 조회에 뜻이 없으므로 무시한다(47차, 하네스 관찰 반영).
    """
    from .deps_check import ENV_DEPS_MODE

    mode = (requested or "").strip().lower() or None
    if mode is None:
        env = os.environ.get(ENV_DEPS_MODE, "").strip().lower()
        if env in ("local", "online"):
            mode = env
    return mode


def _check_package_headline(result: dict) -> str:
    """단건 검사의 사람용 한 줄 — '검사하지 못함(판정 불가)'과 '검사했지만 사람이 볼 것(확인 필요)'을 가른다.

    예전에는 둘 다 「판정 불가 … update-intel 후 재검사」였다. 로컬 위협정보로 깨끗하게 대조된 패키지도 그렇게
    나와, 이미 최신인 위협정보를 다시 받으라는 엉뚱한 조치로 읽혔다(2026-11-09 재검토). 종료 코드는 바꾸지 않는다.
    """
    verdict = result.get("verdict")
    if not result.get("checked", False):
        if verdict == "not_found":
            return "[gvskb] ✖ 공식 저장소에 없는 패키지입니다 — 설치하지 말고 이름을 확인하세요."
        return ("[gvskb] ⚠ 판정 불가 — 검사를 끝내지 못했습니다. '안전'이 아닙니다. 사유는 결과의 note 를 보세요"
                "(위협정보가 없거나 이 생태계를 담지 않았거나 버전 적용을 해석하지 못한 경우 등).")
    if verdict == "checked_stale":
        return ("[gvskb] ⚠ 확인 필요 — 위협정보가 기준일보다 오래돼 '이상 없음'을 확정하지 못했습니다. "
                "최신 위협정보를 받은 뒤(`gvskb update-intel`, 폐쇄망은 번들 반입) 다시 검사하세요.")
    if verdict == "checked_clean" and result.get("check_mode") in ("local", "offline") and result.get("exists") is None:
        return ("[gvskb] ⚠ 확인 필요 — 위협정보 대조에서 악성·알려진 취약점은 나오지 않았습니다. 다만 공식 저장소 "
                "실재·발행일(쿨다운)은 확인하지 못했습니다. 처음 쓰는 패키지면 `--deps online` 으로 한 번 확인하세요"
                "(폐쇄망은 레지스트리 정보 번들 반입).")
    return f"[gvskb] ⚠ 확인 필요({verdict}) — 사람이 볼 사유가 있습니다. 결과의 note 를 확인하세요."


def _cmd_check_package(args: argparse.Namespace) -> int:
    from .tools.check_package import check_package_impl

    result = asyncio.run(check_package_impl(
        name=args.name, ecosystem=args.ecosystem, version=args.version,
        env_grade=getattr(args, "env", None),
        mode=_single_check_mode(getattr(args, "deps", None)),
    ))
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2))
    sys.stdout.write("\n")
    if (
        result.get("is_malicious_package")
        or result.get("verdict") in ("not_found", "registry_rejected")
    ):
        # 미존재(슬롭스쿼팅 의심)는 VCPS-C4-EXISTENCE 기준 차단급이다.
        # 기관 레지스트리가 명시적으로 차단한 패키지도 CI 를 통과시키면 안 된다.
        return EXIT_FINDINGS_BLOCK
    if result.get("vulnerability_count"):
        return EXIT_FINDINGS_WARN
    # 판정 불가(캐시 없는 오프라인·API 실패)는 '안전'이 아니다 — CI 게이트가
    # "검사 못 함"을 통과(0)로 처리하지 않도록 warn 코드로 실패시킨다.
    if not result.get("checked", False) or result.get("requires_review"):
        print(_check_package_headline(result), file=sys.stderr)
        return EXIT_FINDINGS_WARN
    return EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    src = Path(args.findings_json)
    if not src.exists():
        print(f"[gvskb] file not found: {src}", file=sys.stderr)
        return EXIT_NOT_FOUND
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[gvskb] invalid JSON: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = ScanReport.model_validate(data)
    except Exception as exc:
        print(f"[gvskb] not a ScanReport: {exc}", file=sys.stderr)
        return EXIT_USAGE
    _emit_doc_report(
        report,
        fmt=getattr(args, "format", "markdown"),
        output=args.output,
        reproduce_command=args.reproduce_command or report.reproduce_command,
    )
    return EXIT_OK


def _cmd_label(args: argparse.Namespace) -> int:
    """현장 판정 기록·통계 — 보고서의 발견을 정탐(tp)·오탐(fp)으로, 없는 발견을 미탐(fn)으로 적는다."""
    from .field_labels import ENV_PATH, add_label, labels_path, stats

    path = Path(args.file) if getattr(args, "file", None) else None
    if getattr(args, "stats", False) or not args.report or not args.finding:
        table = stats(path)
        if getattr(args, "json", False):
            sys.stdout.write(json.dumps(table, ensure_ascii=False, indent=2) + "\n")
            return EXIT_OK
        where = path or labels_path()
        if not table:
            print(f"현장 라벨이 없습니다 ({where or ENV_PATH + '=off'}). 예: gvskb label report.json 3 --verdict fp --note \"상수만 조립\"")
            return EXIT_OK
        print(f"현장 의견 — {where} · 오탐률은 판정한 경고 중 오탐 비중입니다. 점검 판정은 변경되지 않습니다.")
        print(f"{'룰':34} {'정탐':>4} {'오탐':>4} {'미탐':>4} {'오탐률':>6}  상태")
        for rule, s in sorted(table.items(), key=lambda kv: (-(kv[1]['fp_rate'] or 0), kv[0])):
            rate = f"{s['fp_rate'] * 100:.0f}%" if s["fp_rate"] is not None else "-"
            level = {"ok": "정상", "probation": "개선 검토", "disable": "우선 검토", "insufficient": f"판정 {s['tp'] + s['fp']}건 — 10건부터 추세 표시"}[s["level"]]
            print(f"{rule:34} {s['tp']:>4} {s['fp']:>4} {s['fn']:>4} {rate:>6}  {level}")
        return EXIT_OK
    if not args.finding or not args.verdict:
        print("[gvskb] 사용법: gvskb label <보고서.json> <발견번호|발견id|fp:지문|룰@파일:줄> --verdict tp|fp|fn [--note 문장]", file=sys.stderr)
        return EXIT_USAGE
    try:
        gate = Path(args.gate_labels) if getattr(args, "gate_labels", None) else None
        rec = add_label(args.report, args.finding, args.verdict, args.note or "", path=path, gate_labels=gate)
    except (LookupError, ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"[gvskb] {exc}", file=sys.stderr)
        return EXIT_USAGE
    label = {"tp": "정탐", "fp": "오탐", "fn": "미탐"}[args.verdict]
    print(f"기록: {rec['rule']} {rec['file_name']}:{rec['line']} → {label}  ({path or labels_path()})")
    s = stats(path).get(rec["rule"])
    if s and s["fp_rate"] is not None:
        print(f"  이 룰의 현장 판정 {s['tp'] + s['fp']}건 · 오탐률 {s['fp_rate'] * 100:.0f}% · 상태 {s['level']}")
    return EXIT_OK


def _cmd_version(_args: argparse.Namespace) -> int:
    from . import __version__
    print(f"vibecode-checker (gvskb) {__version__}")
    return EXIT_OK


def _safe_intel_summary() -> dict:
    """status 는 설치 판단 전에 불리므로 어떤 예외로도 죽지 않는다 — 실패는 값으로 돌려준다."""
    try:
        from . import diagnostics
        return diagnostics.intel_summary()
    except Exception as exc:  # noqa: BLE001
        return {"state": "unknown", "error": str(exc)}


def _safe_audit_summary() -> dict:
    try:
        from . import audit
        return audit.summary()
    except Exception as exc:  # noqa: BLE001
        return {"enabled": None, "error": str(exc)}


def _cmd_audit(args: argparse.Namespace) -> int:
    """감사로그(0.8 기본 켬) — status(위치·개수·최근) · tail(최근 이벤트) · verify(사슬 검증) · prune(보존 기간 밖 삭제).

    prune 은 `--yes` 가 있어야 지운다. 감사 기록 삭제는 기관의 명시적 결정이어야 하고, 기본은 지우지 않는 것이다.
    """
    from . import audit

    if args.action == "status":
        s = audit.summary()
        if args.json:
            sys.stdout.write(json.dumps(s, ensure_ascii=False, indent=2) + "\n")
        elif not s["enabled"]:
            print("감사로그: 꺼짐(GVSKB_AUDIT_DIR=off) — 점검 이력이 기록되지 않습니다")
        else:
            print(f"감사로그: {s['dir']} ({'기본 위치' if s['default_dir'] else 'GVSKB_AUDIT_DIR'})")
            print(f"  파일 {s['files']}개 · {s['bytes']:,} bytes · 최근 {s['last_event_at'] or '기록 없음'}"
                  f" · 쓰기 {'가능' if s['writable'] else '불가'} · 보존 {s['retain_months'] or '무기한(자동 삭제 없음)'}")
        return EXIT_OK
    if args.action == "tail":
        rows = audit.tail(args.n)
        if args.json:
            sys.stdout.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
        else:
            for r in rows:
                print(f"{r.get('timestamp', '?')}  {r.get('event_type', '?'):<20} {r.get('tool', ''):<16} "
                      f"{r.get('rule_id') or r.get('package') or ''} {r.get('verdict') or (r.get('decision') or '')}")
            if not rows:
                print("(기록 없음)")
        return EXIT_OK
    if args.action == "verify":
        d = audit.audit_dir()
        if d is None or not d.exists():
            print("감사로그 폴더가 없거나 꺼져 있습니다", file=sys.stderr)
            return EXIT_NOT_FOUND
        results = {p.name: audit.verify_chain(p) for p in sorted(d.glob("audit-*.jsonl"))}
        bad = {k: v for k, v in results.items() if not v["ok"]}
        if args.json:
            sys.stdout.write(json.dumps({"ok": not bad, "files": results}, ensure_ascii=False, indent=2) + "\n")
        else:
            for name, v in results.items():
                print(f"  {'OK ' if v['ok'] else 'BAD'} {name}  {v['rows']}건" + (f"  — {v['broken_at']}행에서 끊김({v['reason']})" if not v["ok"] else ""))
            print("사슬 검증: " + ("이상 없음" if not bad else f"손상 {len(bad)}개 파일 — 기록이 고쳐졌거나 지워졌을 수 있습니다"))
        return EXIT_OK if not bad else EXIT_FINDINGS_BLOCK
    if args.action == "prune":
        d = audit.audit_dir()
        if d is None or not d.exists():
            print("감사로그 폴더가 없거나 꺼져 있습니다", file=sys.stderr)
            return EXIT_NOT_FOUND
        if not args.months or args.months <= 0:
            print("--months N (1 이상) 이 필요합니다", file=sys.stderr)
            return EXIT_USAGE
        victims = audit.prune(d, args.months, dry_run=not args.yes)
        for p in victims:
            print(("삭제 " if args.yes else "삭제 예정 ") + p.name)
        if not victims:
            print("보존 기간 밖 파일 없음")
        elif not args.yes:
            print(f"{len(victims)}개 — 실제로 지우려면 --yes 를 붙이세요(되돌릴 수 없습니다)")
        return EXIT_OK
    return EXIT_USAGE


def _cmd_status(args: argparse.Namespace) -> int:
    """Return a small, stable installation-identity contract for local portals.

    ``doctor --json`` is intentionally broad and can include environment warnings
    that are irrelevant to a version comparison.  A portal needs one narrower
    answer: which package is executing, where did pip obtain it, and which git
    commit (if any) identifies it.  This command performs no network probe and
    must stay safe to call before an install or update decision.
    """
    from . import __version__
    from . import diagnostics

    from .ruleset import read_lock
    from .scanners.regex_scanner import _resolve_rules_dir
    from .schema import SCAN_REPORT_SCHEMA_VERSION

    if getattr(args, "verify_intel", None) and not args.json:
        print("--verify-intel 은 --json 과 함께 사용하세요.", file=sys.stderr)
        return 2
    lock = read_lock(_resolve_rules_dir()) or {}
    payload = {
        "schema_version": 1,
        "installed": True,
        "version": __version__,
        "install_identity": diagnostics.install_identity(),
        "runtime_freshness": diagnostics.runtime_freshness(),
        # 포털이 "예상한 체커와 실행본이 같은가"를 값으로 대조하는 데 쓰는 세 가지.
        # 버전 문자열만으로는 같은 0.3.0 안의 다른 커밋을 구분할 수 없다.
        "install_digest": diagnostics.install_digest(),
        "ruleset": {"version": lock.get("version"), "digest": lock.get("digest")},
        "scan_report_schema_version": SCAN_REPORT_SCHEMA_VERSION,
        # 포털이 업로드 전에 검사 기능을 구분한다. 개별 결과의 지문·완전성은 별도로 검증한다.
        "pilot_evidence_version": 1,
        # 47차 — 포털·하네스가 "지금 이 설치본이 패키지 판정을 할 수 있는가"와 "판정을 어떻게 옮겨
        # 적어야 하는가"를 같은 호출로 받는다. 둘 다 네트워크·캐시 본문 파싱 없이 답한다.
        "gate_contract": diagnostics.gate_contract(),
    }
    if args.json:
        payload["intel"] = _safe_intel_summary()   # 텍스트 모드는 쓰지 않으므로 계산하지 않는다(리뷰 L-8)
        if getattr(args, "verify_intel", None):
            from .intel.bundle import verify_installed_bundle

            proof = verify_installed_bundle(args.verify_intel)
            if payload["intel"].get("state") != "ok":
                proof = {"verified": False, "manifest_digest": None}
            payload["intel"].update(proof)
        payload["audit"] = _safe_audit_summary()   # 0.8 — 포털 /health 가 "점검 이력이 기록되고 있는가"를 읽는다
    if args.json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False))
        sys.stdout.write("\n")
    else:
        identity = payload["install_identity"]
        print(f"vibecode-checker {payload['version']}")
        print(f"commit: {identity.get('short_commit') or '확인 불가'}")
        print(f"source: {identity.get('commit_source') or '확인 불가'}")
    return EXIT_OK


def _cmd_upgrade(args: argparse.Namespace) -> int:
    """최신 릴리스 대조 → 갱신 명령 출력(기본) 또는 실행(``--run``).

    왜 "출력"이 기본인가: 기관 PC 는 pip 실행 권한·프록시·가상환경이 제각각이라 도구가
    몰래 설치를 바꾸면 안 된다. 명령을 보여 주고 사람이 실행하는 것이 감사 가능한 경로다.
    ``--run`` 은 **이 파이썬**(`sys.executable`)의 pip 로 설치한다 — 다른 가상환경에
    설치돼 "갱신했는데 그대로"가 되는 사고를 막는다.
    """
    import subprocess

    from . import __version__
    from .release_check import RELEASES_PAGE, check_for_update

    info = check_for_update(force=True, timeout=10.0)
    if args.json:
        sys.stdout.write(json.dumps(info, ensure_ascii=False, indent=2) + "\n")
    if info is None:
        print(
            f"[gvskb] 최신 릴리스를 확인할 수 없습니다(망분리·옵트아웃·네트워크). "
            f"설치본 {__version__}. 릴리스 페이지: {RELEASES_PAGE}",
            file=sys.stderr,
        )
        return EXIT_FINDINGS_WARN
    if not info["update_available"]:
        if not args.json:
            print(f"vibecode-checker {info['installed']} — 최신입니다 (릴리스 {info['tag']}).")
        return EXIT_OK

    cmd = info.get("install_command")
    if not args.json:
        print(f"vibecode-checker {info['installed']} → 최신 {info['latest']} ({info['tag']}) 있음.")
        print(f"갱신 명령: {cmd or info.get('page_url')}")
    if not args.run or not cmd:
        return EXIT_FINDINGS_WARN

    if sys.platform.startswith("win") and Path(sys.argv[0]).suffix.lower() == ".exe":
        print(
            "[gvskb] ⚠ Windows 에서 `gvskb.exe` 로 실행 중이라 실행 파일이 잠겨 설치가 실패할 수 있습니다. "
            "실패하면 `python -m gvskb upgrade --run` 또는 위 갱신 명령을 새 터미널에서 실행하세요.",
            file=sys.stderr,
        )
    pip_cmd = [sys.executable, "-m", "pip", "install", "--force-reinstall", str(info["wheel_url"])]
    print(f"[gvskb] 실행: {' '.join(pip_cmd)}", file=sys.stderr)
    rc = subprocess.call(pip_cmd)
    if rc != 0:
        print(f"[gvskb] pip 종료 코드 {rc} — 위 갱신 명령을 직접 실행하세요.", file=sys.stderr)
        return EXIT_FINDINGS_BLOCK
    # 설치본이 바뀌었는지 **새 프로세스**로 확인한다(이 프로세스는 옛 코드를 들고 있다).
    subprocess.call([sys.executable, "-m", "gvskb", "status"])
    return EXIT_OK


def _cmd_rules(_args: argparse.Namespace) -> int:
    from .scanner import RULES as RUNTIME_RULES

    print(f"runtime rules loaded: {len(RUNTIME_RULES)}")
    for r in RUNTIME_RULES:
        print(f"  {r['rule_id']:32s} {r['severity'].value:8s} {r['plain_title']}")
    return EXIT_OK


def _resolve_rules_dir_for_eval(override: str | None) -> Path:
    if override:
        return Path(override)
    from .scanners.regex_scanner import _resolve_rules_dir as _rd
    return _rd()


def _cmd_evaluate(args: argparse.Namespace) -> int:
    from . import evaluation

    rules_dir = _resolve_rules_dir_for_eval(args.rules_dir)
    report = evaluation.evaluate_all(rules_dir)

    if args.format == "json":
        text = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        text = evaluation.format_markdown(report)
    else:
        text = evaluation.format_text(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(
            f"[gvskb] saved {args.format} evaluation to {out_path}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")

    # Any rule below 100% precision or recall surfaces as WARN exit so CI can gate.
    has_miss = any(
        (m.recall is not None and m.recall < 1.0)
        or (m.precision is not None and m.precision < 1.0)
        for m in report.per_rule
    )
    return EXIT_FINDINGS_WARN if has_miss else EXIT_OK


def _cmd_config(args: argparse.Namespace) -> int:
    """보고서 저장 폴더를 보고·지정·해제한다.

    **어디에 저장되는지 항상 말한다.** 지정한 뒤에도, 지우고 난 뒤에도,
    아무것도 안 했을 때도 — 실제로 쓰일 경로와 그 근거를 함께 찍는다.
    설정만 바꾸고 결과를 안 보여주면 사용자는 또 어디에 저장되는지 모른다.
    """
    from .report_store import (
        CONFIG_KEY_REPORT_DIR,
        REPORT_DIR_ENV,
        config_path,
        configured_report_dir,
        read_config,
        write_config,
    )

    values = read_config()
    changed = False

    if args.clear_report_dir:
        values.pop(CONFIG_KEY_REPORT_DIR, None)
        changed = True
    if args.report_dir:
        target = Path(args.report_dir).expanduser()
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"[gvskb] 폴더를 만들 수 없습니다: {target} — {exc.strerror or exc}",
                  file=sys.stderr)
            return EXIT_USAGE
        # 상대경로로 저장하면 실행 위치에 따라 딴 데 생긴다. 절대경로로 못 박는다.
        values[CONFIG_KEY_REPORT_DIR] = str(target.resolve())
        changed = True

    if changed:
        saved_to = write_config(values)
        print(f"[gvskb] 설정 저장: {saved_to}")

    configured, reason = configured_report_dir()
    print("보고서 저장 위치")
    if configured is None:
        print("  현재  : 검사한 폴더 안 .check-reports/  (검사할 때마다 그 폴더 옆에 생깁니다)")
    else:
        print(f"  현재  : {configured}")
    print(f"  근거  : {reason}")
    print(f"  설정  : {config_path()}")
    if os.environ.get(REPORT_DIR_ENV, "").strip():
        print(f"  참고  : 환경변수 {REPORT_DIR_ENV} 가 설정 파일보다 우선합니다")
    print()
    print("  바꾸려면 :  gvskb config --report-dir \"D:\\보안점검\"")
    print("  되돌리려면:  gvskb config --clear-report-dir")
    print("  한 번만  :  gvskb scan <경로> --report-dir \"D:\\임시\"")
    return EXIT_OK


def _cmd_doctor(args: argparse.Namespace) -> int:
    from . import diagnostics

    network = not args.offline
    report = diagnostics.run_diagnostics(network=network)

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2))
        sys.stdout.write("\n")
    else:
        sys.stdout.write(diagnostics.format_text_report(report))
        sys.stdout.write("\n")

    overall = report["overall"]
    if overall == "error":
        return EXIT_FINDINGS_BLOCK
    if overall == "warn":
        return EXIT_FINDINGS_WARN
    return EXIT_OK


def _cmd_update_intel(args: argparse.Namespace) -> int:
    from .intel import IntelCache, default_cache_dir, update_sources
    from .intel.sources.base import SOURCES

    cache_dir = Path(args.cache_dir) if args.cache_dir else default_cache_dir()
    cache = IntelCache(cache_dir)

    # GVSKB_MODE=offline → force --from-cache so the air-gapped policy is honored
    # without callers needing to remember the flag.
    offline_env = os.environ.get("GVSKB_MODE", "").lower() == "offline"
    if offline_env and not args.from_cache:
        print("[gvskb] GVSKB_MODE=offline detected — using cache only", file=sys.stderr)
        args.from_cache = True

    # Determine which sources to refresh
    if args.all:
        source_ids = list(SOURCES.keys())
    elif args.source:
        source_ids = [args.source]
    else:
        print("[gvskb] specify --source <id> or --all", file=sys.stderr)
        return EXIT_USAGE

    if args.from_cache:
        # Air-gapped mode: do not call network. Just report cache contents.
        # 신선도 초과 캐시를 [ OK ]로 보여주면 몇 달 묵은 반입 캐시가 최신처럼
        # 보인다 — age를 표시하고 stale이면 WARN으로 강등한다.
        out: list[dict] = []
        for sid in source_ids:
            entry = cache.load(sid)
            if entry is None:
                out.append({
                    "source_id": sid, "status": "warn", "item_count": 0,
                    "cache_path": str(cache.path_for(sid)), "fetched_at": "",
                    "error": "no cached data",
                })
                continue
            age = entry.age_days()
            stale = entry.is_stale()
            out.append({
                "source_id": sid,
                "status": "warn" if stale else "ok",
                "item_count": entry.item_count,
                "cache_path": str(cache.path_for(sid)),
                "fetched_at": entry.fetched_at,
                "age_days": age,
                "error": (
                    f"stale: {'?' if age is None else age}일 경과 — 외부망에서 update-intel 후 재반입 권장"
                    if stale else ""
                ),
            })
        if args.promote:
            out.append(_promote_kev_from_cache(cache, args))
        _print_update_results(out, json_mode=args.json)
        return EXIT_OK if all(r["status"] == "ok" for r in out) else EXIT_FINDINGS_WARN

    results = update_sources(source_ids, cache=cache)
    out = [r.to_dict() for r in results]

    # 감사로그 — 어떤 피드를 언제 갱신했는지 남긴다.
    from .audit import record_update_intel
    record_update_intel(source_ids)
    # 0.8 투명성 로그 — 소스별 결과·건수를 해시 사슬로(온라인 갱신은 서명 대상이 아니라 signed=None).
    from .intel import translog
    translog.record("update", tool="update-intel",
                    sources=[{"id": r["source_id"], "item_count": r.get("item_count")} for r in out if r.get("status") != "error"],
                    ok=not any(r.get("status") == "error" for r in out),
                    error="; ".join(f"{r['source_id']}: {r.get('error')}" for r in out if r.get("status") == "error") or None)

    if args.promote:
        out.append(_promote_kev_from_cache(cache, args))

    _print_update_results(out, json_mode=args.json)

    if any(r["status"] == "error" for r in out):
        return EXIT_FINDINGS_BLOCK
    if any(r["status"] == "warn" for r in out):
        return EXIT_FINDINGS_WARN
    return EXIT_OK


def _cmd_registry_meta(args: argparse.Namespace) -> int:
    """A13 — 폐쇄망 패키지 레지스트리 정보 번들: collect(외부망) · import/verify(서버) · status."""
    from .tools import registry_meta as rm

    cache_dir = Path(args.cache_dir) if args.cache_dir else None
    if args.action == "status":
        result = rm.status(cache_dir)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif result["state"] == "absent":
            print("레지스트리 정보 번들: 받은 적 없음 — 로컬 검사는 실재·발행일을 확인하지 못합니다.")
        else:
            print(f"레지스트리 정보 번들: {result['item_count']}건 · 마지막 반입 {result['imported_at']} · "
                  f"가장 오래된 수집 {result['oldest_collected_at']} · 기준일({result['max_age_days']}일) 초과 {result['stale_count']}건")
        return EXIT_OK
    if not args.file:
        print(f"[gvskb] ✖ registry-meta {args.action}: 파일 경로를 주세요.", file=sys.stderr)
        return EXIT_USAGE
    if args.action == "collect":
        if not args.out:
            print("[gvskb] ✖ collect 에는 --out <번들.zip> 이 필요합니다.", file=sys.stderr)
            return EXIT_USAGE
        seed = None
        if args.sign_key_env:
            from .intel.signing import load_seed_hex

            raw = os.environ.get(args.sign_key_env, "")
            if not raw.strip():
                print(f"[gvskb] ✖ 서명 키 환경변수 {args.sign_key_env} 가 비어 있습니다.", file=sys.stderr)
                return EXIT_USAGE
            try:
                seed = load_seed_hex(raw)
            except ValueError as exc:
                print(f"[gvskb] ✖ 서명 키 형식 오류: {exc}", file=sys.stderr)
                return EXIT_USAGE
        try:
            entries = rm.request_from_bytes(Path(args.file).read_bytes())
        except (OSError, rm.RegistryMetaError) as exc:
            print(f"[gvskb] ✖ 요청 파일: {exc}", file=sys.stderr)
            return EXIT_USAGE

        def progress(done: int, total: int) -> None:
            if done == total or done % 200 == 0:
                print(f"[gvskb] 수집 {done}/{total}", file=sys.stderr)

        rows, failed = asyncio.run(rm.collect(entries, concurrency=args.concurrency, progress=progress))
        result = rm.export_bundle(rows, args.out, sign_seed=seed, key_id=args.key_id, failed=failed)
        result["failed"] = failed[:50]
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"[gvskb] 번들 저장: {result['bundle']} — 수집 {result['item_count']}건 · 실패 {result['failed_count']}건 · "
                  f"서명 {'있음(' + str(result['key_id']) + ')' if result['signed'] else '없음'}")
            for f in failed[:10]:
                print(f"    실패: {f['ecosystem']} {f['name']} {f['version'] or ''} — {f['error']}")
        return EXIT_OK if not failed else EXIT_FINDINGS_WARN
    result = rm.import_bundle(args.file, cache_dir=cache_dir, verify_only=(args.action == "verify"),
                              allow_unsigned=bool(getattr(args, "allow_unsigned", False)))
    if args.action == "import":
        from .intel import translog
        translog.record("registry_meta_import" if result.get("ok") else "registry_meta_reject", tool="registry-meta",
                        cache_dir=cache_dir, ok=bool(result.get("ok")),
                        sources=[{"id": "registry-meta", "item_count": result.get("item_count")}] if result.get("ok") else [],
                        signed=result.get("signed"), key_id=result.get("key_id"),
                        unsigned_import=bool(result.get("ok")) and bool(result.get("unsigned_import")), error=result.get("error"))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("ok"):
        verb = "검증 통과" if args.action == "verify" else "반입 완료"
        print(f"[gvskb] 레지스트리 정보 번들 {verb} — {result['item_count']}건"
              + (f" (새로 {result.get('added', 0)} · 갱신 {result.get('replaced', 0)} · 더 최근 정보 유지 {result.get('kept_newer', 0)})"
                 if args.action == "import" else "")
              + f" · 서명 {'확인(' + str(result['key_id']) + ')' if result['signed'] else '없음'}"
              + (f" · 형식 오류로 버린 행 {result['rejected_rows']}" if result.get("rejected_rows") else ""))
        if result.get("warning"):
            print(f"[gvskb] ⚠ {result['warning']}", file=sys.stderr)
    else:
        print(f"[gvskb] ✖ {result.get('error')}", file=sys.stderr)
    return EXIT_OK if result.get("ok") else EXIT_FINDINGS_BLOCK


def _cmd_intel_bundle(args: argparse.Namespace) -> int:
    """망분리 반입 번들 — export(외부망, 서명 가능)·import(망분리, 서명+sha256 전수 검증)·verify·keygen."""
    from .intel.bundle import export_bundle, import_bundle, verify_bundle

    cache_dir = Path(args.cache_dir) if args.cache_dir else None
    action = args.action

    if action == "keygen":
        # 비밀키는 **파일로만** 남긴다(화면에 찍지 않는다). 공개키는 화면에 — 소스에 붙여 넣을 값이다.
        from .intel.signing import ENV_SIGNING_KEY, generate_seed, key_id_for, public_key_from_seed

        target = args.out or args.bundle
        if not target:
            print("[gvskb] ✖ keygen: 비밀키 파일 경로를 주세요 (`--out intel-signing.key`)", file=sys.stderr)
            return EXIT_USAGE
        out = Path(target)
        if out.exists() and not args.force:
            print(f"[gvskb] ✖ 이미 있습니다: {out} — 덮어쓰려면 --force (기존 키로 서명된 번들은 새 키로 검증되지 않습니다)",
                  file=sys.stderr)
            return EXIT_FINDINGS_WARN
        seed = generate_seed()
        pub = public_key_from_seed(seed)
        kid = args.key_id or f"gvskb-intel-{key_id_for(pub)}"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(seed.hex() + "\n", encoding="utf-8")
        try:
            os.chmod(out, 0o600)
        except OSError:
            pass
        result = {"ok": True, "key_id": kid, "public_key": pub.hex(), "secret_file": str(out)}
        if args.json:
            sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        else:
            print(f"[gvskb] 서명 키를 만들었습니다 — 비밀키 파일: {out} (이 파일은 저장소에 넣지 말고 오프라인 보관)")
            print(f"        key_id    : {kid}")
            print(f"        public_key: {pub.hex()}")
            print("        다음 절차:")
            print(f"          1) GitHub 저장소 Settings → Secrets 에 {ENV_SIGNING_KEY} = (비밀키 파일 내용) 등록,")
            print(f"             Variables 에 GVSKB_INTEL_KEY_ID = {kid} 등록")
            print("          2) src/gvskb/intel/signing.py 의 TRUSTED_PUBLIC_KEYS 에 위 key_id·public_key 추가 → 배포")
            print("          3) 서명 없는 번들은 기본 거부됩니다(0.7.0) — 공개키가 배포된 뒤에는 이 키로 서명한 번들만 반입")
        return EXIT_OK

    if not args.bundle:
        print(f"[gvskb] ✖ {action}: 번들 zip 경로를 주세요.", file=sys.stderr)
        return EXIT_USAGE

    if action == "export":
        seed = None
        if args.sign_key_env:
            from .intel.signing import load_seed_hex

            raw = os.environ.get(args.sign_key_env, "")
            if not raw.strip():
                print(f"[gvskb] ✖ 서명 키 환경변수 {args.sign_key_env} 가 비어 있습니다 — 서명 없이 내보내려면 옵션을 빼세요.",
                      file=sys.stderr)
                return EXIT_USAGE
            try:
                seed = load_seed_hex(raw)
            except ValueError as exc:
                print(f"[gvskb] ✖ 서명 키 형식 오류: {exc}", file=sys.stderr)
                return EXIT_USAGE
        result = export_bundle(args.bundle, cache_dir=cache_dir, sign_seed=seed, key_id=args.key_id,
                               allow_shrink=args.allow_shrink)
    elif action == "verify":
        result = verify_bundle(args.bundle, allow_unsigned=args.allow_unsigned)
    else:
        result = import_bundle(args.bundle, cache_dir=cache_dir, allow_shrink=args.allow_shrink,
                               allow_unsigned=args.allow_unsigned)
        if result.get("ok"):
            from .audit import record_update_intel
            record_update_intel(list(result.get("sources", [])), tool="intel-bundle-import")
        # 0.8 투명성 로그 — 반입·거부 모두 남긴다(거부도 "그날 무엇이 들어오려 했는가"다).
        from .intel import translog
        translog.record("bundle_import" if result.get("ok") else "bundle_reject", tool="intel-bundle", cache_dir=cache_dir,
                        sources=list(result.get("sources") or []), ok=bool(result.get("ok")),
                        signed=result.get("signed"), key_id=result.get("key_id"),
                        unsigned_import=bool(result.get("ok")) and not result.get("signed"),
                        bundle_sha256=result.get("sha256"), error=result.get("error"),
                        skipped_older=result.get("skipped_older") or None, rejected_shrink=result.get("rejected_shrink") or None)

    if args.json:
        sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    elif result.get("ok"):
        verb = {"export": "내보냈습니다", "verify": "검증했습니다(쓰지 않음)",
                "import": "반입했습니다(무결성 검증 통과)"}[action]
        print(f"[gvskb] 번들 {verb}: {result.get('bundle') or result.get('cache_dir') or args.bundle}")
        print(f"        sources: {', '.join(result.get('sources', [])) or '(없음)'}")
        if result.get("skipped_older"):
            print(f"        건너뜀(기존 캐시가 더 최신): {', '.join(result['skipped_older'])}")
        if result.get("warning"):
            print(f"[gvskb] ⚠ {result['warning']}", file=sys.stderr)
        if result.get("signed"):
            print(f"        서명: {'붙임' if action == 'export' else '확인됨'} (key_id={result.get('key_id')})")
        elif action == "export":
            print("        서명: 없음 — 받는 PC 는 서명 없는 번들을 기본 거부합니다(0.7.0). `--sign-key-env` 로 서명해 내보내세요")
        else:
            print("        서명: 없음(명시 예외로 반입) — 출처가 증명되지 않은 위협정보입니다. 보고서·doctor 에 "
                  "'서명 없는 위협정보'로 표시되며 패키지 판정은 조건부입니다")
        if action == "import":
            print("        다음: `gvskb doctor --offline` 로 캐시 존재·신선도를 확인하세요.")
    else:
        print(f"[gvskb] ✖ {result.get('error', 'unknown error')}", file=sys.stderr)
    # 일부 소스를 축소로 거부한 것은 **반입 성공**(나머지는 반영, 거부한 소스는 기존 캐시 유지)으로 0 을 돌려준다 —
    # 0 이 아니면 '전체 실패'로 다루는 호출자(포털 intel-sync.ps1: 번들을 rejected\ 로 옮김)가 있다. 사실은
    # stderr 경고와 --json 의 rejected_shrink 로 알린다(게시 전 재검증은 그것을 읽어 멈춘다).
    return EXIT_OK if result.get("ok") else EXIT_FINDINGS_WARN


def _cmd_intel_sync(args: argparse.Namespace) -> int:
    """인텔 캐시 자동 동기화 — 설정된 소스(폴더·URL)에서 번들을 당겨 반입한다."""
    from .intel.autopull import autopull_status, maybe_auto_update

    if args.status:
        st = autopull_status()
        if args.json:
            sys.stdout.write(json.dumps(st, ensure_ascii=False, indent=2) + "\n")
        else:
            print(f"[gvskb] 자동 갱신: {'켜짐' if st['enabled'] else '꺼짐(GVSKB_AUTO_UPDATE=off)'}")
            print(f"        갱신 필요: {'예' if st['needs_refresh'] else '아니오'} — {st['reason']}")
            print(f"        소스(폴더): {st['source_dir'] or '<미설정>'}")
            print(f"        소스(URL) : {st['source_url']}")
            if st["last_attempt_at"]:
                print(f"        마지막 시도: {st['last_attempt_at']} ({st['last_result']})")
        return EXIT_OK

    result = maybe_auto_update(force=args.force, verbose=not args.json)
    if args.json:
        sys.stdout.write(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n")
    elif result.skipped_reason:
        print(f"[gvskb] 건너뜀: {result.skipped_reason}")
    elif result.ok:
        print(f"[gvskb] 인텔 캐시 갱신 완료 ← {result.source}")
        print(f"        sources: {', '.join(result.sources_updated or [])}")
    else:
        print(f"[gvskb] ✖ {result.error}", file=sys.stderr)

    # 0.8 투명성 로그 — 당겨 반입한 것·실패한 것을 남긴다(건너뜀은 상태 변화가 없어 적지 않는다).
    if not result.skipped_reason:
        from .intel import translog
        translog.record("intel_sync" if result.ok else "bundle_reject", tool="intel-sync", ok=bool(result.ok),
                        sources=list(result.sources_updated or []), error=(None if result.ok else str(result.error or "")),
                        warning=(str(result.warning) if getattr(result, "warning", "") else None))
    if result.ok:
        from .audit import record_update_intel
        record_update_intel(list(result.sources_updated or []), tool="intel-sync")
        # 일부 소스 축소 거부(기존 캐시 유지)는 성공으로 본다 — 경고는 maybe_auto_update 가 stderr 로,
        # --json 은 warning 필드로 남긴다.
        return EXIT_OK
    # 건너뜀(이미 최신)은 성공으로 본다 — CI에서 불필요한 실패를 만들지 않는다.
    return EXIT_OK if result.skipped_reason else EXIT_FINDINGS_WARN


def _promote_kev_from_cache(cache, args: argparse.Namespace) -> dict:
    """Convert the cached CISA KEV catalog into proposed-rule MD files."""
    entry = cache.load("cisa-kev")
    if entry is None:
        return {
            "source_id": "promote-kev",
            "status": "warn",
            "item_count": 0,
            "cache_path": str(cache.path_for("cisa-kev")),
            "error": "no cisa-kev cache to promote (run --source cisa-kev first)",
        }
    # 생태계 교차(설계 20 후속 5단계): OSV PyPI·npm 권고에 같은 CVE 가 있는 KEV 항목만
    # 초안이 된다. OSV 캐시가 없으면 교차를 못 하므로 초안을 만들지도, 지우지도 않는다.
    from .intel import cwe_rule_index, osv_package_index, prune_expired_proposed, prune_out_of_scope_proposed
    osv_index = osv_package_index(cache.load("osv-vulns"))
    if osv_index is None:
        return {
            "source_id": "promote-kev",
            "status": "warn",
            "item_count": 0,
            "cache_path": str(cache.path_for("osv-vulns")),
            "error": "no osv-vulns cache — PyPI·npm 생태계 교차를 할 수 없어 초안을 만들지 않습니다 (run --source osv-vulns first)",
        }
    rules_dir = Path(args.rules_dir) if args.rules_dir else Path(DEFAULT_PROPOSED_DIR)
    limit = args.promote_limit if args.promote_limit and args.promote_limit > 0 else None
    result = promote_kev_to_rules(
        entry,
        rules_dir,
        overwrite=args.promote_overwrite,
        limit=limit,
        osv_index=osv_index,
        cwe_index=cwe_rule_index(rules_dir.parent),   # 승인 탐지 룰은 초안 폴더의 부모(rules/)에
    )
    # 수명주기: 승격과 함께, 기한(review_due)이 지나도록 승인되지 않은 초안과
    # 생태계 밖(OSV PyPI·npm 에 없는 CVE) 초안을 자동 폐기한다 — 사람이 카드를
    # 하나하나 정리하지 않아도 목록이 최신·대상 안으로 유지.
    prune = prune_expired_proposed(rules_dir)
    scope_prune = prune_out_of_scope_proposed(rules_dir, osv_index)
    payload = result.to_dict()
    payload.update({
        "source_id": "promote-kev",
        "status": "ok",
        "item_count": payload["created_count"] + payload["skipped_existing_count"],
        "delta": payload["created_count"],
        "cache_path": payload["rules_dir"],
        "pruned_expired_count": prune["pruned_count"],
        "pruned_expired": prune["pruned"],
        "pruned_out_of_scope_count": scope_prune["pruned_count"],
        "pruned_out_of_scope": scope_prune["pruned"],
    })
    return payload


def _print_update_results(results: list[dict], *, json_mode: bool) -> None:
    if json_mode:
        sys.stdout.write(json.dumps(results, ensure_ascii=False, indent=2))
        sys.stdout.write("\n")
        return
    for r in results:
        marker = {"ok": "[ OK ]", "warn": "[WARN]", "error": "[ERR ]"}.get(r["status"], "[ ?? ]")
        delta = r.get("delta")
        delta_str = f" (Δ {delta:+d})" if delta else ""
        line = f"{marker}  {r['source_id']:20s} items={r.get('item_count', 0)}{delta_str}"
        print(line)
        if r.get("fetched_at"):
            print(f"        fetched_at: {r['fetched_at']}")
        if r.get("cache_path"):
            print(f"        cache: {r['cache_path']}")
        if r.get("error"):
            print(f"        error: {r['error']}")


def _cmd_repro(args: argparse.Namespace) -> int:
    """재현성 골든(0.8-3) — 평가 말뭉치를 돌려 환경 무관 지문을 만들고 커밋된 골든과 대조한다.

    `check`(기본)는 다르면 종료 1. `update` 는 골든을 다시 쓴다 — 의도한 판정 변경일 때만, CHANGELOG 와 함께.
    필수 엔진이 없는 PC 에서는 그 엔진이 필요한 프로젝트를 건너뛴다(통과가 아니라 '대조 안 함').
    """
    from . import repro

    golden_path = Path(args.golden) if args.golden else repro.GOLDEN_PATH
    corpus = Path(args.corpus) if args.corpus else repro.CORPUS_DIR
    if not corpus.is_dir():
        print(f"[gvskb] 말뭉치 폴더가 없습니다: {corpus}", file=sys.stderr)
        return EXIT_NOT_FOUND
    current = repro.build(corpus)
    if args.action == "update":
        path = repro.write_golden(current, golden_path)
        print(f"[gvskb] 재현성 골든 갱신 → {path} (프로젝트 {len(current['projects'])}개, 룰셋 {current['meta'].get('ruleset_version')})",
              file=sys.stderr)
        return EXIT_OK
    if not golden_path.exists():
        print(f"[gvskb] 골든이 없습니다: {golden_path} — `gvskb repro update` 로 만드세요", file=sys.stderr)
        return EXIT_NOT_FOUND
    golden = repro.load_golden(golden_path)
    result = repro.compare(golden, current)
    if args.json:
        sys.stdout.write(json.dumps({"clean": repro.is_clean(result), "golden_meta": golden.get("meta"),
                                     "current_meta": current["meta"], **result}, ensure_ascii=False, indent=2) + "\n")
    else:
        print(repro.format_result(result))
        gm, cm = golden.get("meta", {}), current["meta"]
        if gm.get("ruleset_version") != cm.get("ruleset_version"):
            print(f"  (참고) 골든 룰셋 {gm.get('ruleset_version')} ≠ 현재 {cm.get('ruleset_version')} — 지문이 같으면 문제 없음")
    return EXIT_OK if repro.is_clean(result) else 1


def _cmd_intel_log(args: argparse.Namespace) -> int:
    """위협정보 투명성 로그(0.8-5) — 반입·갱신·거부 이력과 해시 사슬 검증. `--verify` 는 손상 시 종료 2."""
    from .intel import translog

    summary = translog.summary()
    verify = translog.verify()
    rows = translog.read(args.n)
    if args.json:
        sys.stdout.write(json.dumps({"summary": summary, "verify": verify, "rows": rows}, ensure_ascii=False, indent=2) + "\n")
    else:
        print(f"위협정보 이력: {summary['entries']}건 · {summary['path']}")
        last = summary["last_import_at"]
        if last:
            sig = "서명 확인" if summary["last_signed"] else ("서명 없음(예외 반입)" if summary["last_unsigned_import"] else "서명 해당 없음")
            print(f"  마지막 반입 {last} · {summary['last_action']} · {', '.join(summary['last_sources']) or '-'} · {sig}")
        if summary["reject_count"]:
            print(f"  거부 {summary['reject_count']}건 · 마지막 {summary['last_reject_at']}")
        print("  사슬: " + ("이상 없음(해시 사슬 — 서명은 아님)" if verify["ok"] else f"손상 — {verify['broken_at']}행({verify['reason']})"))
        print(translog.format_rows(rows))
    if args.verify and not verify["ok"]:
        return EXIT_FINDINGS_BLOCK
    return EXIT_OK


def _cmd_verify_report(args):
    from .recheck import verify_pair
    try:
        identity = verify_pair(args.report, args.sha256, args.sbom, args.sbom_sha256)
    except (ValueError, OSError, TypeError, KeyError, RecursionError):
        print("대조 실패 · 원본 해시, 점검 ID 및 파일 형식을 확인하세요.", file=sys.stderr)
        return EXIT_UNDETERMINED
    print(f"기준 해시 대조 완료 · 점검 ID {identity} · 보안 승인 여부는 별도입니다.")
    return EXIT_OK


def _cmd_verify_tree(args: argparse.Namespace) -> int:
    """배포 전 소스 대조(0.9 P2) — 배포하려는 폴더가 점검 보고서의 소스와 같은가. 같음 0 · 다름 1 · 판정 불가 3."""
    from .verify_tree import format_result, load_report, verify_tree

    root = Path(args.path)
    if not root.is_dir():
        print(f"[gvskb] 폴더가 없습니다: {root}", file=sys.stderr)
        return EXIT_NOT_FOUND
    try:
        report = load_report(Path(args.report))
    except (OSError, ValueError) as exc:
        print(f"[gvskb] 점검 결과 JSON 을 읽지 못했습니다: {exc}", file=sys.stderr)
        return EXIT_NOT_FOUND
    result = verify_tree(root, report)
    if args.json:
        sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    else:
        print(format_result(result))
    return {"same": EXIT_OK, "changed": 1}.get(result["state"], 3)


def _cmd_contract(args: argparse.Namespace) -> int:
    """결과 계약 정본 출력(0.8) — 판정·사유·라벨·종료코드·필드·스키마 정책을 코드에서 그대로 낸다.

    포털·하네스·MCP 소비자는 이 출력(또는 보고서의 gate.verdict_label 등)을 읽고, 문구를 자기 코드에 적지 않는다.
    `--markdown` 은 사람이 읽는 표, 기본은 JSON. `--out` 이 있으면 파일에 쓴다(계약 문서·골든 스냅샷 갱신용).
    """
    from . import contract as contract_mod

    text = contract_mod.to_markdown() if args.markdown else contract_mod.to_json()
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"[gvskb] contract v{contract_mod.CONTRACT_VERSION} → {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def _cmd_ruleset(args: argparse.Namespace) -> int:
    """룰셋 신원 확인·갱신 — 게이트의 재현성 전제.

    확인만 하는 것이 기본이고, `--bump` 를 줘야 잠금 파일을 쓴다. 룰을 고칠
    때마다 자동으로 갱신하면 '버전을 올렸다'는 사람의 판단이 사라져, 잠금
    파일이 그냥 현재 상태를 따라다니는 장식이 된다.
    """
    from . import ruleset as ruleset_mod
    from .diagnostics import _resolve_rules_dir
    from .loader import load_all_rules

    rules_dir = Path(args.rules_dir) if args.rules_dir else _resolve_rules_dir()[0]
    if not rules_dir.exists():
        print(f"[gvskb] rules dir not found: {rules_dir}", file=sys.stderr)
        return EXIT_NOT_FOUND

    rules = load_all_rules(rules_dir)
    verdict = ruleset_mod.verify_lock(rules, rules_dir)

    if args.bump:
        path = ruleset_mod.write_lock(
            rules_dir, version=args.bump,
            digest=verdict["actual"], rule_count=verdict["rule_count"],
        )
        if args.json:
            sys.stdout.write(json.dumps(
                {"written": str(path), "version": args.bump, "digest": verdict["actual"],
                 "rule_count": verdict["rule_count"], "previous": verdict["version"]},
                ensure_ascii=False, indent=2) + "\n")
        else:
            prev = verdict["version"] or "(없음)"
            print(f"룰셋 잠금 갱신: {prev} → {args.bump}")
            print(f"  지문 {verdict['actual']} · 룰 {verdict['rule_count']}건")
            print(f"  {path}")
        return EXIT_OK

    if args.json:
        sys.stdout.write(json.dumps(verdict, ensure_ascii=False, indent=2) + "\n")
    else:
        mark = {"ok": "OK", "drift": "드리프트", "missing": "선언 없음"}[verdict["status"]]
        print(f"[{mark}] {verdict['message']}")
        print(f"  룰 {verdict['rule_count']}건 · 지문 {verdict['actual']}")
    return EXIT_OK if verdict["status"] == "ok" else EXIT_FINDINGS_BLOCK


def _cmd_catalog(args: argparse.Namespace) -> int:
    """점검 카탈로그 생성·확인(설계 21 1단계). 룰셋 버전은 잠금 파일에서 읽어 머리에 적는다."""
    from . import catalog as cat_mod
    from . import ruleset as ruleset_mod
    from .diagnostics import _resolve_rules_dir

    rules_dir = Path(args.rules_dir) if args.rules_dir else _resolve_rules_dir()[0]
    if not rules_dir.exists():
        print(f"[gvskb] rules dir not found: {rules_dir}", file=sys.stderr)
        return EXIT_NOT_FOUND
    lock = ruleset_mod.read_lock(rules_dir) or {}
    version = lock.get("version")
    if args.check:
        ok, msg = cat_mod.check(rules_dir, Path(args.out) if args.out else None, ruleset_version=version)
        print(("[OK] " if ok else "[FAIL] ") + msg)
        return EXIT_OK if ok else EXIT_FINDINGS_BLOCK
    text = cat_mod.generate(rules_dir, fmt=args.format, ruleset_version=version)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"[gvskb] 카탈로그 저장 → {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _cmd_validate_rules(args: argparse.Namespace) -> int:
    from . import validation
    from .diagnostics import _resolve_rules_dir

    rules_dir = Path(args.rules_dir) if args.rules_dir else _resolve_rules_dir()[0]
    if not rules_dir.exists():
        print(f"[gvskb] rules dir not found: {rules_dir}", file=sys.stderr)
        return EXIT_NOT_FOUND

    report = validation.validate_rules_dir(rules_dir)

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2))
        sys.stdout.write("\n")
    else:
        sys.stdout.write(validation.format_text_report(report))
        sys.stdout.write("\n")

    overall = report["overall"]
    if overall == "error":
        return EXIT_FINDINGS_BLOCK
    # `--fail-on error` 는 CI 용이다. `review_due` 만료처럼 **달력 때문에 언젠가
    # 반드시 켜지는** WARN 이 있어서, 기본값으로 CI 를 걸면 어느 날 아무도 코드를
    # 바꾸지 않았는데 빨간불이 된다. 그러면 팀은 검사를 통째로 꺼 버린다.
    # 재현성(룰셋 드리프트)과 오탐 archetype 은 ERROR 라 이 설정에서도 막힌다.
    if overall == "warn" and getattr(args, "fail_on", "warn") != "error":
        return EXIT_FINDINGS_WARN
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gvskb",
        description="공공 바이브코딩 보안 가드레일 (vibecode-checker) CLI",
    )
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="파일/디렉토리 검사")
    scan.add_argument("path", help="검사할 파일 또는 디렉토리 경로")
    scan.add_argument(
        "--format", choices=["markdown", "html", "json", "sarif"], default="markdown",
        help="출력 형식 (기본: markdown). markdown/html 은 파일 저장(-o) 시 .md·.html 을 함께 생성. "
             "sarif 는 CI·보안도구 연동용 SARIF 2.1.0 (GitHub code scanning 업로드 가능)",
    )
    scan.add_argument(
        "--output", "-o",
        help="결과 저장 경로(확장자 제외). 미지정 시 <검사경로>/.check-reports/ 에 "
             "날짜·시각 이름으로 자동 저장합니다. GVSKB_REPORT_DIR 로 기관 공용 폴더 지정 가능",
    )
    scan.add_argument(
        "--stdout", action="store_true",
        help="파일로 저장하지 않고 화면에만 출력(파이프 연결용)",
    )
    scan.add_argument(
        "--report-dir", metavar="폴더",
        help="이번 검사만 이 폴더에 저장 (매번 쓰려면 `gvskb config --report-dir`)",
    )
    scan.add_argument("--scenario", help="시나리오 힌트 (예: data-pipeline, llm-integration)")
    scan.add_argument(
        "--profile", default="public-default-strict",
        help="정책 프로파일 이름 (기본: public-default-strict)",
    )
    scan.add_argument("--max-files", type=int, default=SCAN_MAX_FILES_DEFAULT,
                      help=f"최대 검사 파일 수 (기본 {SCAN_MAX_FILES_DEFAULT})")
    scan.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES,
                      help=f"파일 하나의 크기 상한(바이트, 기본 {DEFAULT_MAX_FILE_BYTES:,}). "
                           "넘는 실행 소스는 coverage.oversized_source_files 에 남고 승인 판정이 나오지 않습니다")
    scan.add_argument(
        "--deps", choices=["local", "online", "off"], default=None, metavar="{local,online,off}",
        help="패키지(의존성) 검사 모드 (기본 local). local=로컬 위협정보 캐시로 취약·악성 대조, "
             "자동 갱신 시 외부 접속 가능 / online=OSV.dev·공식 저장소까지 조회(패키지명·버전만 전송, 실재·발행일·"
             "쿨다운 확인) / off=생략(생략 사실이 보고서에 남음). 기관 기본값은 GVSKB_DEPS_MODE 로. "
             "위협정보가 없으면 판정 불가, 오래됐으면 조건부로 내려갑니다",
    )
    scan.add_argument(
        "--check-deps", action="store_true",
        help="(구 옵션) `--deps online` 과 같음. 패키지 검사는 이제 기본으로 수행됩니다",
    )
    scan.add_argument(
        "--sbom", metavar="경로",
        help="검사 결과를 CycloneDX 1.6 SBOM 으로 저장 (조달 제출·자산 대장용). "
             "패키지 검사(기본 수행)의 결과로 만듭니다 — `--deps off` 면 컴포넌트 0개짜리 "
             "문서가 되어 '의존성이 없다'로 읽히므로 그 경우 쓰지 않고 알립니다. "
             "판정 불가·상한 절단도 문서에 그대로 기록됩니다",
    )
    scan.add_argument(
        "--project-name", metavar="이름", default=None,
        help="SBOM 에 실을 프로젝트 이름. 미지정 시 검사 경로의 **마지막 구간만** 씁니다 "
             "— SBOM 은 조달처로 나가는 문서라 전체 경로(사용자명·디렉터리 구조)를 "
             "싣지 않습니다. 기관 정식 명칭이 따로 있으면 여기에 주세요",
    )
    scan.add_argument(
        "--project-version", metavar="버전", default=None,
        help="점검 대상 프로그램의 버전(예: v1.0.2). SBOM 원본 metadata.component.version 과 두 리포트 머리에 "
             "그대로 싣습니다. 주지 않으면 비워 둡니다 — 매니페스트에서 추정하지 않습니다",
    )
    scan.add_argument(
        "--declared-scope", metavar="텍스트", default=None,
        help="점검을 시작할 때 정한 검사 대상 범위(예: \"Python 서버 · 웹 프런트엔드\"). SBOM 속성 "
             "gvskb:declared_scope 와 두 리포트에 싣습니다. 주지 않으면 비워 둡니다",
    )
    scan.add_argument(
        "--pii-patterns", metavar="YAML", default=None,
        help="기관 개인정보 패턴 파일(YAML: name · patterns[{name, regex, severity, validator}]). 모든 검사 파일에 "
             "추가로 대조해 GOV-PII-ORGPATTERN-001 로 보고하고 보고서 「검토 범위」에 '기관 패턴 N건 적용'을 적습니다. "
             "룰셋 지문에는 들어가지 않습니다(기관마다 다른 값)",
    )
    scan.add_argument(
        "--include-installed", action="store_true",
        help="의존성 검사 범위를 **설치 흔적까지** 확대(.venv의 dist-info·*.whl·node_modules). "
             "매니페스트에 없는 전이 의존성의 취약점까지 잡습니다. 주지 않아도 점검 폴더 안에 node_modules·"
             "site-packages 가 있으면 자동으로 켜집니다(2026-12-04)",
    )
    scan.add_argument(
        "--no-installed", action="store_true",
        help="설치 흔적 자동 재고를 끕니다(매니페스트·벤더 번들만 검사)",
    )
    scan.add_argument("--baseline", help="같은 경로를 점검한 이전 JSON과 소스 지적 비교")
    scan.add_argument(
        "--registry-bundle", metavar="파일", default=None,
        help="기관 레지스트리 반입용 번들(JSON)을 이 경로에 생성. 패키지 판정만 담기며 "
             "코드 조각·파일 경로·findings 는 담기지 않습니다(연동합의 §3). "
             "무결성 확인용 .sha256 을 함께 만듭니다. "
             "번들 자체도 '어떤 기관이 어떤 패키지를 쓰는가'라는 정보이므로 반출 심사 대상입니다",
    )
    scan.add_argument(
        "--env", choices=["E0", "E1", "E2"], default=None,
        help="실행환경 등급 — 쿨다운(발행 후 대기) 기준일 결정: E0=개인PC 일회성(3일), "
             "E1=개인PC 반복도구(7일, 기본), E2=내부서버 공용(14일). 발행일은 `--deps online` 에서만 확인됩니다",
    )
    scan.add_argument(
        "--fail-on", choices=["block", "warn", "never", "dependency"], default="warn",
        help="0이 아닌 종료 코드를 낼 최소 수준 (기본 warn). "
             "CI 게이트에서 block만 차단하고 warn은 통과시키려면 --fail-on block, "
             "절대 실패시키지 않으려면 --fail-on never. "
             "dependency 는 **의존성 차단만** 실패시키고 소스 발견은 보고만 합니다 — "
             "의존성은 사실 조회라 오탐이 거의 없고 소스 룰은 추론이라 맥락을 타므로, "
             "소스 오탐 하나 때문에 게이트를 통째로 끄는 것을 막습니다",
    )
    scan.set_defaults(func=_cmd_scan)

    pkg = sub.add_parser("check-package", help="단일 패키지의 실재·취약점·악성·쿨다운 검사")
    pkg.add_argument("name", help="패키지 이름")
    pkg.add_argument("--ecosystem", choices=["pypi", "npm"], default="pypi")
    pkg.add_argument("--version", help="검사할 버전 (권장 — 미지정 시 전체 이력 기준의 보수적 판정)")
    pkg.add_argument(
        "--env", choices=["E0", "E1", "E2"], default=None,
        help="실행환경 등급(쿨다운 기준일): E0=3일, E1=7일(기본), E2=14일",
    )
    pkg.add_argument(
        "--deps", choices=["local", "online"], default=None, metavar="{local,online}",
        help="단건 조회 경로. local=로컬 위협정보 캐시만(네트워크 0) · online=공식 저장소·OSV 조회(실재·발행일 확인, "
             "패키지명·버전만 전송). 미지정 시 GVSKB_DEPS_MODE, 그것도 없으면 설치 전 확인의 목적상 online "
             "(GVSKB_MODE=offline 이면 자동으로 local)",
    )
    pkg.set_defaults(func=_cmd_check_package)

    rep = sub.add_parser("report", help="저장된 ScanReport JSON을 Markdown/HTML로 변환")
    rep.add_argument("findings_json", help="ScanReport가 저장된 JSON 파일 경로")
    rep.add_argument("--output", "-o", help="결과 저장 경로. 미지정 시 stdout")
    rep.add_argument(
        "--format", choices=["markdown", "html"], default="markdown",
        help="stdout 출력 형식 (기본: markdown). 파일 저장(-o) 시 .md·.html 을 함께 생성",
    )
    rep.add_argument(
        "--reproduce-command",
        default=None,
        help="리포트의 재현 절차 섹션에 표시할 정확한 명령어. 미지정 시 target/profile 기반 자동 생성",
    )
    rep.set_defaults(func=_cmd_report)

    rules = sub.add_parser("rules", help="로드된 런타임 룰 목록 출력")
    rules.set_defaults(func=_cmd_rules)

    ver = sub.add_parser("version", help="설치된 버전 출력")
    ver.set_defaults(func=_cmd_version)

    status = sub.add_parser("status", help="설치 신원·커밋 상태 (자동화용)")
    status.add_argument("--json", action="store_true", help="안정된 JSON 계약으로 출력")
    status.add_argument("--verify-intel", metavar="BUNDLE", help="JSON 조회 시 서명된 목록과 로컬 캐시 본문을 대조")
    status.set_defaults(func=_cmd_status)

    upg = sub.add_parser(
        "upgrade",
        help="최신 릴리스 확인 — 갱신 명령을 출력(--run 이면 pip 로 바로 교체 설치)",
    )
    upg.add_argument("--run", action="store_true",
                     help="최신 wheel 을 이 파이썬에 --force-reinstall 로 설치 "
                          "(Windows 는 `python -m gvskb upgrade --run` 권장)")
    upg.add_argument("--json", action="store_true", help="JSON 출력")
    upg.set_defaults(func=_cmd_upgrade)

    eva = sub.add_parser(
        "evaluate",
        help="룰 examples 기반 precision/recall/F1 메트릭 출력",
    )
    eva.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="출력 형식 (기본 text)",
    )
    eva.add_argument(
        "--rules-dir",
        default=None,
        help="평가에 사용할 룰 디렉토리. 미지정 시 패키지 기본 위치",
    )
    eva.add_argument(
        "--output", "-o",
        default=None,
        help="결과 저장 경로. 미지정 시 stdout",
    )
    eva.set_defaults(func=_cmd_evaluate)

    # 보고서를 어디 둘지 **기억시킨다.** 예전에는 환경변수뿐이라 Windows 에서
    # 시스템 속성 창을 열어야 했고, 실사용에서 "찾기가 너무 어렵다"는 말이 나왔다.
    cfg = sub.add_parser(
        "config",
        help="보고서 저장 폴더 등 설정 — 인자 없이 실행하면 현재 설정을 보여줍니다",
    )
    cfg.add_argument(
        "--report-dir", metavar="경로",
        help=r'보고서를 모아 둘 폴더 (예: "D:\보안점검" · "\\파일서버\점검보고서")',
    )
    cfg.add_argument("--clear-report-dir", action="store_true",
                     help="지정을 지우고 기본값(검사한 폴더 안 .check-reports/)으로 되돌립니다")
    cfg.set_defaults(func=_cmd_config)

    doctor = sub.add_parser("doctor", help="실행 환경·룰·MCP·네트워크 진단")
    doctor.add_argument("--json", action="store_true", help="JSON 출력 (자동화용)")
    doctor.add_argument("--offline", action="store_true",
                        help="네트워크 점검 건너뛰기 (망분리 환경)")
    doctor.set_defaults(func=_cmd_doctor)

    sb = sub.add_parser(
        "sbom",
        help="건네받은 SBOM(CycloneDX·SPDX JSON)의 컴포넌트를 검사 — 소스가 없어도 됩니다",
    )
    sb.add_argument("file", help="SBOM 파일 경로 (.json)")
    sb.add_argument("--limit", type=int, default=2000,
                    help="검사할 최대 컴포넌트 수 (기본 2000). 초과분은 건수를 알려 줍니다")
    sb.add_argument("--json", action="store_true", help="JSON 출력")
    sb.set_defaults(func=_cmd_sbom)

    lab = sub.add_parser(
        "label",
        help="현장 판정 기록 — 보고서의 발견을 정탐·오탐으로, 없는 발견을 미탐으로 적어 룰별 현장 오탐률에 되먹임",
        description="보고서를 읽고 내린 판정을 이 PC 에 익명으로 쌓습니다(코드 없이 룰·해시·마스킹 증거만). "
                    "의견은 규칙 개선 검토에만 사용합니다. 점검 판정은 바뀌지 않습니다.",
    )
    lab.add_argument("report", nargs="?", help="ScanReport JSON 경로(없으면 --stats 와 같다)")
    lab.add_argument("finding", nargs="?",
                     help="발견 번호(1부터) · 발견 id 접두 · fp:지문(match_fingerprint, 줄이 밀려도 같은 발견) · 룰@파일:줄 (미탐은 룰@파일:줄)")
    lab.add_argument("--verdict", choices=["tp", "fp", "fn"], help="tp=정탐 · fp=오탐 · fn=미탐")
    lab.add_argument("--note", help="한 줄 이유(200자)")
    lab.add_argument("--stats", action="store_true", help="룰별 현장 오탐률 표")
    lab.add_argument("--json", action="store_true", help="통계를 JSON 으로")
    lab.add_argument("--file", help="라벨 파일 경로(기본: GVSKB_FIELD_LABELS 또는 ~/.gvskb/field-labels.jsonl)")
    lab.add_argument("--gate-labels", metavar="JSON",
                     help="같은 판정을 정밀도 게이트 라벨(scripts/precision_gate.py --labels 형식: tree·file·line·rule·fingerprint·verdict)로도 "
                          "이 JSON 목록에 덧붙입니다. 트리·파일 경로가 그대로 들어가므로 저장소 밖 파일을 쓰세요")
    lab.set_defaults(func=_cmd_label)

    from .review_book import run as review_book
    book = sub.add_parser("feedback", help="오프라인 의견표와 사업별 검토 이력 관리")
    book.add_argument("report", nargs="?", help="원본 점검 JSON")
    modes = book.add_mutually_exclusive_group(required=True)
    modes.add_argument("--sheet", metavar="HTML", help="검토용 HTML 만들기")
    modes.add_argument("--ingest", metavar="JSON", help="HTML에서 내려받은 의견 저장")
    modes.add_argument("--dashboard", metavar="HTML", help="버전·규칙별 의견 통계")
    book.add_argument("--project", help="의견 저장 시 기관·사업을 구별하는 가명 ID")
    book.add_argument("--book", help="내부 전용 SQLite 경로")
    book.set_defaults(func=review_book)

    sr = sub.add_parser(
        "sbom-report",
        help="SBOM(CycloneDX JSON)을 사람이 읽는 HTML 보고서로 — 패키지 목록·의존관계·취약점·원본 범위(값 보강·판정 없음)",
    )
    sr.add_argument("file", help="CycloneDX SBOM 파일 경로 (.sbom.cdx.json)")
    sr.add_argument("--output", "-o", help="HTML 저장 경로. 미지정 시 <stem>.sbom.html")
    sr.set_defaults(func=_cmd_sbom_report)

    rs = sub.add_parser("ruleset", help="룰셋 버전·지문 확인(게이트 재현성) · --bump 로 갱신")
    rs.add_argument("--rules-dir", help="대상 룰 디렉토리 (기본: 자동 해석)")
    rs.add_argument("--bump", metavar="버전", help="잠금 파일을 이 버전으로 갱신 (예: 2026.08.2)")
    rs.add_argument("--json", action="store_true", help="JSON 출력")
    rs.set_defaults(func=_cmd_ruleset)

    ct = sub.add_parser("contract", help="결과 계약 정본(판정·사유·라벨·종료코드·필드) 출력 — 기본 JSON, --markdown 은 표")
    ct.add_argument("--markdown", action="store_true", help="사람이 읽는 마크다운 표로 출력")
    ct.add_argument("--out", help="파일에 쓴다(미지정 시 표준출력)")
    ct.set_defaults(func=_cmd_contract)

    vr = sub.add_parser("verify-report", help="별도 신뢰 기록의 SHA-256 값과 점검 결과·SBOM 대조")
    vr.add_argument("report")
    vr.add_argument("--sha256", required=True)
    vr.add_argument("--sbom")
    vr.add_argument("--sbom-sha256")
    vr.set_defaults(func=_cmd_verify_report)

    vt = sub.add_parser("verify-tree", help="배포 전 소스 대조 — 폴더가 점검 보고서(JSON)의 소스와 같은가(같음 0 · 다름 1 · 판정 불가 3)")
    vt.add_argument("path", help="배포하려는 소스 폴더")
    vt.add_argument("--report", required=True, help="점검 결과 JSON(gvskb scan --format json)")
    vt.add_argument("--json", action="store_true", help="JSON 출력")
    vt.set_defaults(func=_cmd_verify_tree)

    rp = sub.add_parser("repro", help="재현성 골든 — 평가 말뭉치 지문을 커밋된 골든과 대조(check) · 갱신(update)")
    rp.add_argument("action", nargs="?", choices=("check", "update"), default="check")
    rp.add_argument("--golden", help="골든 파일 경로(기본: tests/fixtures/golden_repro_v1.json)")
    rp.add_argument("--corpus", help="말뭉치 폴더(기본: eval_corpus/projects)")
    rp.add_argument("--json", action="store_true", help="JSON 출력(check)")
    rp.set_defaults(func=_cmd_repro)

    au = sub.add_parser("audit", help="감사로그(0.8 기본 켬 ~/.gvskb/audit) — status · tail · verify(사슬) · prune(보존)")
    au.add_argument("action", nargs="?", choices=("status", "tail", "verify", "prune"), default="status")
    au.add_argument("-n", type=int, default=20, help="tail 개수(기본 20)")
    au.add_argument("--months", type=int, help="prune — 이번 달 포함 보존할 개월 수")
    au.add_argument("--yes", action="store_true", help="prune — 실제로 지운다(없으면 예정 목록만)")
    au.add_argument("--json", action="store_true", help="JSON 출력")
    au.set_defaults(func=_cmd_audit)

    il = sub.add_parser("intel-log", help="위협정보 투명성 로그 — 반입·갱신·거부 이력(해시 사슬) · --verify 는 손상 시 종료 2")
    il.add_argument("-n", type=int, default=20, help="최근 n 건(기본 20)")
    il.add_argument("--verify", action="store_true", help="사슬이 손상되면 종료코드 2")
    il.add_argument("--json", action="store_true", help="JSON 출력")
    il.set_defaults(func=_cmd_intel_log)

    validate = sub.add_parser("validate-rules", help="룰 frontmatter·중복·regex·만료 검증")
    validate.add_argument("--rules-dir", help="검증할 룰 디렉토리 (기본: 자동 해석)")
    validate.add_argument("--json", action="store_true", help="JSON 출력")
    validate.add_argument(
        "--fail-on", choices=["error", "warn"], default="warn",
        help="0이 아닌 종료 코드를 낼 최소 수준 (기본 warn). "
             "CI 에서는 error 를 쓰세요 — review_due 만료처럼 **달력 때문에 언젠가 "
             "반드시 켜지는** 경고가 있어 warn 으로 걸면 어느 날 아무도 코드를 "
             "바꾸지 않았는데 빨간불이 됩니다(그러면 팀은 검사를 꺼 버립니다). "
             "룰셋 드리프트와 오탐 archetype 은 ERROR 라 이 설정에서도 막힙니다",
    )
    validate.set_defaults(func=_cmd_validate_rules)

    cat = sub.add_parser("catalog", help="점검 카탈로그 — 룰 ↔ 엔진(깊이·범위) ↔ 검증을 룰 머리말·엔진 등록부에서 생성(설계 21)")
    cat.add_argument("--rules-dir", help="룰 디렉토리 (기본: 자동 해석)")
    cat.add_argument("--format", choices=["markdown", "json"], default="markdown")
    cat.add_argument("--out", help="파일에 쓴다(미지정 시 표준출력). 저장소에서는 rules/CATALOG.md")
    cat.add_argument("--check", action="store_true", help="저장된 rules/CATALOG.md 가 현재 룰·등록부와 같은지만 확인(다르면 1)")
    cat.set_defaults(func=_cmd_catalog)

    upd = sub.add_parser(
        "update-intel",
        help="외부 보안 피드(CISA KEV, OSV 등)를 로컬 캐시에 갱신",
    )
    upd.add_argument("--source", help="갱신할 단일 source id (예: cisa-kev, osv-malicious, osv-vulns)")
    upd.add_argument("--all", action="store_true", help="등록된 모든 출처 갱신")
    upd.add_argument("--from-cache", action="store_true",
                     help="네트워크 호출 없이 캐시 상태만 보고 (망분리 환경)")
    upd.add_argument("--cache-dir", help="캐시 디렉토리 오버라이드 (기본: ~/.gvskb/cache)")
    upd.add_argument("--json", action="store_true", help="JSON 출력")
    upd.add_argument("--promote", action="store_true",
                     help="CISA KEV 캐시를 status=proposed 룰 MD로 자동 생성")
    upd.add_argument("--rules-dir",
                     help="proposed 룰을 쓸 디렉토리 (기본: rules/intel-proposed)")
    upd.add_argument("--promote-limit", type=int, default=0,
                     help="한 번에 생성할 룰 수 상한 (기본 0=무제한)")
    upd.add_argument("--promote-overwrite", action="store_true",
                     help="기존 proposed 파일을 덮어쓰기 (기본: skip)")
    upd.set_defaults(func=_cmd_update_intel)

    bundle = sub.add_parser(
        "intel-bundle",
        help="망분리 반입 번들 — export(외부망, 서명 가능) · import(망분리, 서명+sha256 전수 검증) · "
             "verify(쓰지 않고 검증) · keygen(서명 키 생성)",
    )
    bundle.add_argument("action", choices=["export", "import", "verify", "keygen"],
                        help="export=캐시→zip, import=zip→캐시(검증), verify=검증만(망연계 수신 서버용), "
                             "keygen=Ed25519 서명 키 생성(관리자, 처음 한 번)")
    bundle.add_argument("bundle", nargs="?", default=None,
                        help="번들 zip 경로 (keygen 은 비밀키 파일 경로 또는 --out)")
    bundle.add_argument("--cache-dir", help="캐시 디렉토리 오버라이드 (기본: ~/.gvskb/cache)")
    bundle.add_argument("--sign-key-env", metavar="환경변수", default=None,
                        help="export 시 서명 — 비밀키(64 hex)를 담은 **환경변수 이름**(값이 아님). "
                             "명령줄에 키를 적지 않기 위한 방식. CI 는 GVSKB_INTEL_SIGNING_KEY")
    bundle.add_argument("--key-id", default=None, help="서명 키 식별자(export·keygen). 미지정 시 공개키 지문으로 생성")
    bundle.add_argument("--out", default=None, help="keygen: 비밀키 파일 경로")
    bundle.add_argument("--force", action="store_true", help="keygen: 기존 키 파일 덮어쓰기")
    bundle.add_argument("--allow-shrink", action="store_true",
                        help="import: 악성·KEV·취약점 목록이 기존 캐시보다 크게 줄어도 받는다(의도한 축소일 때만). "
                             "export: 서명 번들에 '의도한 축소' 표시를 넣어 받는 PC 가 축소 검사를 건너뛰게 한다")
    bundle.add_argument("--allow-unsigned", action="store_true",
                        help="import/verify: 서명 없는 번들을 받는다(0.7.0 부터 기본 거부). 출처를 직접 확인한 번들에만 — "
                             "반입 사실이 보고서·doctor 에 '서명 없는 위협정보'로 남고 패키지 판정은 조건부가 된다. "
                             "서명이 틀린 번들은 이 옵션으로도 받지 않는다")
    bundle.add_argument("--json", action="store_true", help="JSON 출력")
    bundle.set_defaults(func=_cmd_intel_bundle)

    rmeta = sub.add_parser(
        "registry-meta",
        help="폐쇄망 패키지 레지스트리 정보 번들 — collect(외부망: 요청 파일→서명 번들) · import/verify(서버) · status",
    )
    rmeta.add_argument("action", choices=["collect", "import", "verify", "status"],
                       help="collect=요청 파일의 패키지를 공식 저장소에서 조회해 번들로, import=번들 검증 후 서버 캐시에 합침, "
                            "verify=쓰지 않고 검증만, status=받은 정보 요약")
    rmeta.add_argument("file", nargs="?", default=None, help="collect: 요청 파일(.json) · import/verify: 번들(.zip)")
    rmeta.add_argument("--out", default=None, help="collect: 만들 번들 zip 경로")
    rmeta.add_argument("--sign-key-env", metavar="환경변수", default=None,
                       help="collect: 서명 비밀키(64 hex)를 담은 **환경변수 이름**(값이 아님). 공개키는 서버의 GVSKB_INTEL_TRUSTED_KEYS 에 등록")
    rmeta.add_argument("--key-id", default=None, help="collect: 서명 키 식별자")
    rmeta.add_argument("--concurrency", type=int, default=8, help="collect: 동시 조회 수(기본 8)")
    rmeta.add_argument("--cache-dir", help="캐시 디렉토리 오버라이드 (기본: GVSKB_CACHE_DIR 또는 ~/.gvskb/cache)")
    rmeta.add_argument("--allow-unsigned", action="store_true",
                       help="import/verify: 서명 없는 번들을 받는다(0.7.0 부터 기본 거부). 출처를 직접 확인한 번들에만")
    rmeta.add_argument("--json", action="store_true", help="JSON 출력")
    rmeta.set_defaults(func=_cmd_registry_meta)

    sync = sub.add_parser(
        "intel-sync",
        help="인텔 캐시 자동 동기화 — 설정된 소스(GVSKB_INTEL_DIR 폴더 → GVSKB_INTEL_URL)에서 번들을 당겨 반입",
    )
    sync.add_argument("--force", action="store_true",
                      help="신선도·재시도 간격을 무시하고 즉시 당김")
    sync.add_argument("--status", action="store_true",
                      help="당김 없이 현재 설정·필요 여부만 출력")
    sync.add_argument("--json", action="store_true", help="JSON 출력")
    sync.set_defaults(func=_cmd_intel_sync)

    return p


def _force_utf8_streams() -> None:
    """Ensure stdout/stderr accept Korean and em-dashes on Windows cp949 consoles."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _force_utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    # 구버전 사본이 현재 코드를 가리는 상태면 결과를 믿기 전에 사용자가 보게 한다.
    # (doctor 는 자체 진단에 이미 포함하므로 중복 출력하지 않는다)
    if getattr(args, "command", None) not in {"doctor", "status"}:
        try:
            from .diagnostics import warn_if_install_broken
            warn_if_install_broken()
        except Exception:  # noqa: BLE001 — 진단 실패가 명령 실행을 막으면 안 된다
            pass
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

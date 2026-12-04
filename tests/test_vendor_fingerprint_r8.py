"""벤더 라이브러리 지문·배포 폴더 설치 흔적 — 2026-12-04(8회차 구조 개선 WP3).

실측 사고 두 가지: ① `xlsx.js`(미니파이드 아님)를 `.min.` 규칙이 놓쳐 소스 룰이 남의 라이브러리를 훑고 취약점 조회는 빠짐
② 배포 폴더의 `node_modules` 가 조용히 제외되고 설치 흔적 재고도 기본으로 꺼져 전이 의존성이 어느 경로에도 안 걸림.
"""
from __future__ import annotations

import json
from pathlib import Path

from gvskb.deps_check import has_installed_tree
from gvskb.scanner import VENDOR_BUNDLE_SKIP_REASON, _looks_like_vendor_bundle_name, scan_path
from gvskb.tools.js_fingerprints import FINGERPRINTS, fingerprint
from gvskb.tools.vendor_bundle import identify_vendor_bundle

SHEETJS_HEAD = "/*! xlsx.js (C) 2013-present SheetJS -- http://sheetjs.com */\nvar XLSX = {};\nfunction make_xlsx_lib(XLSX){\nXLSX.version = '0.18.5';\n"


def test_fingerprint_table_has_the_libraries_public_apps_vendor() -> None:
    names = {k.lower() for k, _n, _f, _c in FINGERPRINTS} | {n.lower() for _k, n, _f, _c in FINGERPRINTS}
    for lib in ("xlsx", "jquery", "bootstrap", "lodash", "moment.js", "axios", "vue", "dompurify", "ckeditor", "tinymce", "select2", "sweetalert2", "datatables.net"):
        assert lib in names, lib


def test_fingerprint_identifies_sheetjs_by_content_regardless_of_name() -> None:
    assert fingerprint(SHEETJS_HEAD, "lib.js") == ("xlsx", "0.18.5", "내용 지문(xlsx)")
    assert fingerprint('var XLSX={};function make_xlsx_lib(e){e.version="0.18.5";', "xlsx.full.min.js")[:2] == ("xlsx", "0.18.5")
    assert fingerprint("/*! jQuery v3.6.0 | (c) OpenJS Foundation */", "x.js")[:2] == ("jquery", "3.6.0")
    assert fingerprint("", "bootstrap-4.6.0.min.js")[:2] == ("bootstrap", "4.6.0")      # `.min` 을 버전으로 먹지 않는다
    assert fingerprint("var app = 1;", "app.js") is None


def test_identify_vendor_bundle_prefers_fingerprint() -> None:
    vb = identify_vendor_bundle("static/js/xlsx.js", SHEETJS_HEAD + "var pad = 1;" * 100)
    assert (vb.name, vb.version) == ("xlsx", "0.18.5") and vb.evidence.startswith("라이브러리 지문")


def test_library_filenames_are_vendor_candidates_but_app_names_are_not() -> None:
    for name in ("xlsx.js", "jquery.dataTables.js", "jquery-3.6.0.js", "bootstrap.bundle.js", "chart.umd.js", "vue.js", "react-dom.production.min.js", "angular.js", "d3.v7.js"):
        assert _looks_like_vendor_bundle_name(name), name
    for name in ("app.js", "reactor.js", "charts-page.js", "main.js", "vuex-store.js", "server.js"):
        assert not _looks_like_vendor_bundle_name(name), name


def test_unminified_library_in_a_plain_name_is_skipped_from_source_rules_and_identified(tmp_path: Path) -> None:
    lib = tmp_path / "static" / "lib.js"
    lib.parent.mkdir()
    # 큰 비압축 라이브러리 본문 — 머리글 배너 + 버전 대입 + (소스 룰이 걸릴 법한) eval 호출
    lib.write_text(SHEETJS_HEAD + "function f(){ return eval(x); }\n" + "var pad = 1;\n" * 6000, encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert any(s.path.endswith("lib.js") and s.reason == VENDOR_BUNDLE_SKIP_REASON for s in report.skipped_files)
    assert not any(f.location.file.endswith("lib.js") for f in report.findings)
    assert [(v["name"], v["version"]) for v in report.vendor_bundles] == [("xlsx", "0.18.5")]


def test_small_or_bannerless_js_is_still_scanned_as_source(tmp_path: Path) -> None:
    src = tmp_path / "util.js"
    src.write_text("function f(x){ return eval(x); }\n" + "var pad = 1;\n" * 6000, encoding="utf-8")
    report = scan_path(tmp_path)
    assert any(f.location.file.endswith("util.js") for f in report.findings)
    assert report.vendor_bundles == []


def test_has_installed_tree_detects_node_modules_and_site_packages(tmp_path: Path) -> None:
    assert not has_installed_tree(tmp_path)
    (tmp_path / "deploy" / "node_modules" / "left-pad").mkdir(parents=True)
    (tmp_path / "deploy" / "node_modules" / "left-pad" / "package.json").write_text(json.dumps({"name": "left-pad", "version": "1.3.0"}), encoding="utf-8")
    assert has_installed_tree(tmp_path)
    other = tmp_path / "py"
    (other / ".venv" / "Lib" / "site-packages").mkdir(parents=True)
    assert has_installed_tree(other)

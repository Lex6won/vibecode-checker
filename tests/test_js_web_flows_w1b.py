"""js-flow W1-b — 반사 XSS·SQL 싱크, Next.js 출처, 함수 요약 2단계, 문장 순서 판정, 건너뜀 기록.

원칙은 W1-a 와 같다 — 그 값(필드)이 다른 데 쓰인 적 없을 때만, 필드별로, 모르면 침묵. 이번에 바뀐 판정은 하나다:
같은 처리 함수 안에서 위험한 자리보다 **뒤에** 오는 쓰임은 그 자리를 침묵시키지 않는다(그 자리의 첫 실행은 이미 검사 없이
일어났다). 반복문 몸체를 두 번 돌아도 '앞선 문장'은 첫 바퀴 기준이다. 안쪽 함수(콜백) 안의 쓰임은 언제 실행되는지 몰라
어느 자리보다도 앞선 것으로 친다.
"""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

SSRF, PATH, REDIRECT, CMD = "KISA-JS-INPUT-12", "KISA-JS-INPUT-03", "KISA-JS-INPUT-07", "KISA-JS-INPUT-05"
XSS, SQL = "KISA-JS-INPUT-13", "KISA-JS-INPUT-01"

EXPRESS = (
    "const express = require('express');\n"
    "const fs = require('fs');\n"
    "const path = require('path');\n"
    "const mysql = require('mysql2/promise');\n"
    "const app = express();\n"
    "const pool = mysql.createPool({ host: 'db' });\n"
)
KOA = (
    "const Koa = require('koa');\n"
    "const Router = require('@koa/router');\n"
    "const app = new Koa();\n"
    "const router = new Router();\n"
    "app.use(router.routes());\n"
)
HONO = (
    "import { Hono } from 'hono';\n"
    "const app = new Hono();\n"
)


def _hits(code: str, header: str = EXPRESS, filename: str = "app.js") -> list[tuple[str, int, str, str]]:
    from gvskb.scanners._ts_parse import parse
    from gvskb.scanners.js_web_flows import scan_js_flows

    source = header + textwrap.dedent(code)
    root, src = parse(source, filename)
    hits = scan_js_flows(root, src, filename, strict=True)
    assert all(confidence == "likely" for *_, confidence in hits)
    return hits


def _rules(code: str, header: str = EXPRESS, filename: str = "app.js") -> set[str]:
    return {rule for rule, *_ in _hits(code, header, filename)}


# ---------------------------------------------------------------------------
# 반사 XSS(KISA-JS-INPUT-13) — 조각에 HTML 이 있을 때만
# ---------------------------------------------------------------------------

XSS_CASES = [
    ("변수 + HTML 조각", """
        app.get('/a', (req, res) => {
          const name = req.query.name;
          res.send('<p>Hello ' + name + '</p>');
        });
    """, {XSS}),
    ("템플릿을 변수에 담아 보냄", """
        app.get('/a', (req, res) => {
          const q = req.query.q;
          const html = `<h2>${q}</h2>`;
          res.send(html);
        });
    """, {XSS}),
    ("반복문에서 += 로 만든 HTML", """
        app.post('/a', (req, res) => {
          let out = '<ul>';
          for (const item of req.body.items) {
            out += '<li>' + item + '</li>';
          }
          res.send(out + '</ul>');
        });
    """, {XSS}),
    ("같은 파일 함수가 HTML 을 돌려줌", """
        function page(title) { return `<html><title>${title}</title></html>`; }
        app.get('/a', (req, res) => {
          res.send(page(req.query.t));
        });
    """, {XSS}),
    ("res.write 와 end", """
        app.get('/a', (req, res) => {
          const msg = req.query.msg;
          res.write('<div>' + msg);
          res.end('</div>');
        });
    """, {XSS}),
    ("값만 그대로 보냄 — HTML 인지 모른다", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.send(v);
        });
    """, set()),
    ("HTML 조각 없는 평문", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.send('Hello, ' + v);
        });
    """, set()),
    ("모르는 함수로 감쌈(이스케이프일 수 있다)", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.send('<p>' + escapeHtml(v) + '</p>');
        });
    """, set()),
    ("응답 형식을 평문으로 정함", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.type('text/plain');
          res.send('<p>' + v + '</p>');
        });
    """, set()),
    ("체인으로 JSON 형식", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.set('Content-Type', 'application/json').send('<p>' + v + '</p>');
        });
    """, set()),
    ("객체 응답은 JSON", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.send({ html: '<p>' + v });
        });
    """, set()),
    ("부등호가 HTML 이 아님", """
        app.get('/a', (req, res) => {
          const v = req.query.v;
          res.send('a < b : ' + v);
        });
    """, set()),
]


@pytest.mark.parametrize("label,code,expected", XSS_CASES, ids=[c[0] for c in XSS_CASES])
def test_reflected_xss(label: str, code: str, expected: set[str]) -> None:
    assert _rules(code) == expected


def test_koa_body_and_hono_html() -> None:
    assert _rules("""
        router.get('/a', (ctx) => {
          const n = ctx.query.n;
          ctx.body = `<b>${n}</b>`;
        });
    """, KOA) == {XSS}
    assert _rules("""
        router.get('/a', (ctx) => {
          const n = ctx.query.n;
          ctx.body = { n };
        });
    """, KOA) == set()
    assert _rules("""
        router.get('/a', (ctx) => {
          const n = ctx.query.n;
          ctx.type = 'text/plain';
          ctx.body = '<b>' + n;
        });
    """, KOA) == set()
    # c.html 은 응답이 HTML 이라고 밝혔다 — 값만 넣어도 보고한다
    assert _rules("""
        app.get('/a', (c) => {
          const n = c.req.query('n');
          return c.html(n);
        });
    """, HONO, "app.ts") == {XSS}


def test_fastify_reply_send_string_is_not_xss() -> None:
    """Fastify 는 문자열 응답을 text/plain 으로 보낸다 — XSS 자리로 보지 않는다."""
    header = "const fastify = require('fastify')();\n"
    assert _rules("""
        fastify.get('/a', async (request, reply) => {
          const n = request.query.n;
          reply.send('<p>' + n + '</p>');
        });
    """, header) == set()


# ---------------------------------------------------------------------------
# SQL(KISA-JS-INPUT-01) — 값을 결합한 SQL 문장일 때만
# ---------------------------------------------------------------------------

SQL_CASES = [
    ("결합한 질의를 변수에 담음", """
        app.get('/u', async (req, res) => {
          const name = req.query.name;
          const sql = "SELECT * FROM users WHERE name = '" + name + "'";
          const [rows] = await pool.query(sql);
          res.json(rows);
        });
    """, {SQL}),
    ("조건을 += 로 붙임", """
        app.get('/u', async (req, res) => {
          let sql = 'SELECT id FROM orders WHERE 1=1';
          const status = req.query.status;
          if (status) sql += ` AND status = '${status}'`;
          res.json(await pool.execute(sql));
        });
    """, {SQL}),
    ("knex.raw 템플릿", """
        const knex = require('knex')({ client: 'pg' });
        app.get('/u', async (req, res) => {
          const col = req.query.sort;
          res.json(await knex.raw(`SELECT * FROM items ORDER BY ${col}`));
        });
    """, {SQL}),
    ("better-sqlite3 prepare", """
        const Database = require('better-sqlite3');
        const db = new Database('a.db');
        app.get('/u', (req, res) => {
          const id = req.params.id;
          res.json(db.prepare('DELETE FROM notes WHERE id = ' + id).run());
        });
    """, {SQL}),
    ("자리표시자와 값 배열", """
        app.get('/u', async (req, res) => {
          const name = req.query.name;
          const [rows] = await pool.query('SELECT * FROM users WHERE name = ?', [name]);
          res.json(rows);
        });
    """, set()),
    ("질의 문자열이 SQL 로 보이지 않음(GraphQL)", """
        app.get('/u', async (req, res) => {
          const id = req.query.id;
          res.json(await gql.query(`query { user(id: "${id}") { name } }`));
        });
    """, set()),
    ("모르는 함수로 감쌈", """
        app.get('/u', async (req, res) => {
          const name = req.query.name;
          res.json(await pool.query('SELECT * FROM t WHERE n = ' + pool.escape(name)));
        });
    """, set()),
    ("숫자로 바꿈", """
        app.get('/u', async (req, res) => {
          const id = Number(req.query.id);
          res.json(await pool.query('SELECT * FROM t WHERE id = ' + id));
        });
    """, set()),
]


@pytest.mark.parametrize("label,code,expected", SQL_CASES, ids=[c[0] for c in SQL_CASES])
def test_sql_injection(label: str, code: str, expected: set[str]) -> None:
    assert _rules(code) == expected


def test_parameter_array_use_is_not_harmless() -> None:
    """값 배열 자리에 넘긴 것은 위험한 자리가 아니다 — DB 조회(허용 목록일 수 있다)는 쓰임으로 남아 뒤 흐름을 침묵시킨다."""
    assert _rules("""
        app.get('/f', async (req, res) => {
          const u = req.query.u;
          const [rows] = await pool.query('SELECT 1 FROM allowed_hosts WHERE url = ?', [u]);
          if (!rows.length) return res.status(403).end();
          res.send(await (await fetch(u)).text());
        });
    """) == set()


def test_prisma_tagged_template_is_parameterised() -> None:
    header = "import { PrismaClient } from '@prisma/client';\nimport express from 'express';\nconst prisma = new PrismaClient();\nconst app = express();\n"
    assert _rules("""
        app.get('/u', async (req, res) => {
          const name = req.query.name;
          res.json(await prisma.$queryRaw`SELECT * FROM "User" WHERE name = ${name}`);
        });
    """, header, "app.ts") == set()
    assert _rules("""
        app.get('/u', async (req, res) => {
          const name = req.query.name;
          res.json(await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE name = '${name}'`));
        });
    """, header, "app.ts") == {SQL}


# ---------------------------------------------------------------------------
# Next.js 출처
# ---------------------------------------------------------------------------

NEXT_ROUTE = "import { NextRequest, NextResponse } from 'next/server';\n"

NEXT_CASES = [
    ("nextUrl.searchParams.get → fetch", NEXT_ROUTE, "app/api/proxy/route.ts", """
        export async function GET(request: NextRequest) {
          const target = request.nextUrl.searchParams.get('url');
          const r = await fetch(target!);
          return new NextResponse(await r.text());
        }
    """, {SSRF}),
    ("구조분해한 searchParams(전역 Request)", "", "app/api/proxy/route.ts", """
        export async function GET(req: Request) {
          const { searchParams } = new URL(req.url);
          const to = searchParams.get('to');
          return Response.redirect(to);
        }
    """, {REDIRECT}),
    ("URL 객체를 담아 둠", "", "app/api/x/route.ts", """
        export const GET = async (req: Request) => {
          const url = new URL(req.url);
          const u = url.searchParams.get('u');
          return fetch(u);
        };
    """, {SSRF}),
    ("본문 json", NEXT_ROUTE, "app/api/x/route.ts", """
        export async function POST(request: NextRequest) {
          const body = await request.json();
          const r = await fetch(body.webhook);
          return NextResponse.json({ ok: r.ok });
        }
    """, {SSRF}),
    ("formData.get", NEXT_ROUTE, "app/api/x/route.ts", """
        import { readFile } from 'fs/promises';
        export async function POST(request: NextRequest) {
          const form = await request.formData();
          const name = form.get('name') as string;
          return new NextResponse(await readFile('/srv/docs/' + name));
        }
    """, {PATH}),
    ("둘째 매개변수 params(Next 15 await)", NEXT_ROUTE, "app/api/files/[id]/route.ts", """
        import fs from 'fs';
        export async function GET(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
          const { id } = await params;
          return new NextResponse(fs.readFileSync(`/data/${id}`));
        }
    """, {PATH}),
    ("ctx.params", NEXT_ROUTE, "app/api/files/[id]/route.ts", """
        import fs from 'fs';
        export async function GET(request: NextRequest, ctx: { params: { id: string } }) {
          return new NextResponse(fs.readFileSync('/data/' + ctx.params.id));
        }
    """, {PATH}),
    ("NextResponse.redirect", NEXT_ROUTE, "app/api/go/route.ts", """
        export function GET(request: NextRequest) {
          const next = request.nextUrl.searchParams.get('next');
          return NextResponse.redirect(next!);
        }
    """, {REDIRECT}),
    ("페이지 searchParams → redirect", "import { redirect } from 'next/navigation';\n", "app/login/page.tsx", """
        export default async function Page({ searchParams }: { searchParams: Promise<{ back?: string }> }) {
          const { back } = await searchParams;
          if (back) redirect(back);
          return null;
        }
    """, {REDIRECT}),
    ("pages API(NextApiRequest)", "import type { NextApiRequest, NextApiResponse } from 'next';\n", "pages/api/go.ts", """
        export default function handler(req: NextApiRequest, res: NextApiResponse) {
          const dest = req.query.dest as string;
          res.redirect(307, dest);
        }
    """, {REDIRECT}),
    ("pages API 경로만으로(JS)", "", "pages/api/fetch.js", """
        export default async function handler(req, res) {
          const u = req.query.u;
          const r = await fetch(u);
          res.status(200).json(await r.json());
        }
    """, {SSRF}),
    ("허용 목록 대조 후", NEXT_ROUTE, "app/api/go/route.ts", """
        const HOSTS = new Set(['https://a.example']);
        export function GET(request: NextRequest) {
          const next = request.nextUrl.searchParams.get('next');
          if (!next || !HOSTS.has(next)) return NextResponse.json({}, { status: 400 });
          return NextResponse.redirect(next);
        }
    """, set()),
    ("모르는 래퍼로 감싼 export", NEXT_ROUTE, "app/api/x/route.ts", """
        import { withAuth } from '@/lib/auth';
        export const GET = withAuth(async (request: NextRequest) => {
          const u = request.nextUrl.searchParams.get('u');
          return fetch(u!);
        });
    """, set()),
    ("요청 URL 객체 자체는 출처가 아님", "", "app/api/x/route.ts", """
        export async function GET(req: Request) {
          const r = await fetch(req.url);
          return new Response(r.body);
        }
    """, set()),
    ("두 인자 new URL 은 모른다", NEXT_ROUTE, "middleware.ts", """
        export function GET(request: NextRequest) {
          const next = request.nextUrl.searchParams.get('next') || '/';
          return NextResponse.redirect(new URL(next, request.url));
        }
    """, set()),
    ("요청 형이 아닌 첫 매개변수", "", "lib/jobs.ts", """
        type Job = { url: string };
        export async function POST(job: Job) {
          return fetch(job.url);
        }
    """, set()),
    ("searchParams 를 통째로 넘김(모르는 함수)", NEXT_ROUTE, "app/api/x/route.ts", """
        export async function GET(request: NextRequest) {
          const sp = request.nextUrl.searchParams;
          validateQuery(sp);
          return fetch(sp.get('u')!);
        }
    """, set()),
]


@pytest.mark.parametrize("label,header,filename,code,expected", NEXT_CASES, ids=[c[0] for c in NEXT_CASES])
def test_next_sources(label: str, header: str, filename: str, code: str, expected: set[str]) -> None:
    assert _rules(code, header, filename) == expected


def test_next_shape_marker_without_import() -> None:
    from gvskb.scanners.js_web_flows import has_framework_marker

    assert has_framework_marker("export async function GET(request: Request) {}")
    assert has_framework_marker("export const POST = async (req) => {}")
    assert has_framework_marker("export default function handler(req, res) {}", "src/pages/api/x.js")
    assert not has_framework_marker("export default function handler(req, res) {}", "src/lib/x.js")
    assert not has_framework_marker("export function getData() {}")


# ---------------------------------------------------------------------------
# 문장 순서 · 형태 확인 · 2단계 요약
# ---------------------------------------------------------------------------

ORDER_CASES = [
    ("싱크 뒤의 모르는 쓰임", """
        app.get('/a', async (req, res) => {
          const u = req.query.u;
          const r = await fetch(u);
          audit(u);
          res.json(await r.json());
        });
    """, {SSRF}),
    ("싱크 앞의 모르는 쓰임", """
        app.get('/a', async (req, res) => {
          const u = req.query.u;
          audit(u);
          const r = await fetch(u);
          res.json(await r.json());
        });
    """, set()),
    ("반복문 몸체에서 싱크 뒤의 push", """
        app.post('/a', async (req, res) => {
          const out = [];
          for (const host of req.body.hosts) {
            const r = await fetch('https://' + host + '/health');
            out.push({ host, ok: r.ok });
          }
          res.json(out);
        });
    """, {SSRF}),
    ("반복문 몸체에서 싱크 앞의 검사", """
        app.post('/a', async (req, res) => {
          for (const host of req.body.hosts) {
            if (!ALLOWED.includes(host)) continue;
            await fetch('https://' + host + '/health');
          }
          res.end();
        });
    """, set()),
    ("콜백 안의 검사는 순서를 모른다", """
        app.get('/a', async (req, res) => {
          const u = req.query.u;
          const r = await fetch(u);
          setImmediate(() => check(u));
          res.end();
        });
    """, set()),
    ("나중에 선언한 함수를 앞에서 부름", """
        app.get('/a', async (req, res) => {
          const u = req.query.u;
          if (!ok()) return res.end();
          await fetch(u);
          function ok() { return /^https:\\/\\/a\\.example\\//.test(u); }
        });
    """, set()),
    ("다른 처리 함수의 쓰임은 순서와 무관", """
        app.use('/a', (req, res, next) => { if (!/^\\w+$/.test(req.query.u)) return res.end(); next(); });
        app.get('/a', async (req, res) => {
          await fetch(req.query.u);
          res.end();
        });
    """, set()),
    ("Array.isArray 와 길이 0 확인만", """
        app.post('/a', (req, res) => {
          const files = req.body.files;
          if (!Array.isArray(files) || files.length === 0) return res.status(400).end();
          fs.rmSync(files.join(' '));
          res.end();
        });
    """, {PATH}),
    ("typeof object 확인만", """
        app.post('/a', (req, res) => {
          const p = req.body.p;
          if (typeof p === 'object') return res.status(400).end();
          fs.readFileSync(p);
          res.end();
        });
    """, {PATH}),
    ("Array.isArray 결과를 담아 쓰면 침묵", """
        app.post('/a', (req, res) => {
          const files = req.body.files;
          const many = Array.isArray(files);
          if (!many) return res.status(400).end();
          fs.rmSync(files.join(' '));
          res.end();
        });
    """, set()),
]


@pytest.mark.parametrize("label,code,expected", ORDER_CASES, ids=[c[0] for c in ORDER_CASES])
def test_statement_order_and_shape_checks(label: str, code: str, expected: set[str]) -> None:
    assert _rules(code) == expected


def test_two_hop_summary_and_response_passing() -> None:
    assert _rules("""
        function render(res, body) { res.send('<main>' + body + '</main>'); }
        function page(res, name) { render(res, '<h1>' + name + '</h1>'); }
        app.get('/a', (req, res) => page(res, req.query.name));
    """) == {XSS}
    assert _rules("""
        function readDoc(p) { return fs.readFileSync(p); }
        function load(name) { return readDoc(path.join('/srv', name)); }
        app.get('/a', (req, res) => res.json({ d: String(load(req.query.n)) }));
    """) == {PATH}
    # 세 단계는 따라가지 않는다
    assert _rules("""
        function c3(p) { return fs.readFileSync(p); }
        function c2(p) { return c3(p); }
        function c1(p) { return c2(p); }
        app.get('/a', (req, res) => res.json({ d: String(c1(req.query.n)) }));
    """) == set()
    # 중간 함수가 값을 검사하면 침묵
    assert _rules("""
        function readDoc(p) { return fs.readFileSync(p); }
        function load(name) { if (!/^\\w+$/.test(name)) throw new Error('x'); return readDoc(name); }
        app.get('/a', (req, res) => res.json({ d: String(load(req.query.n)) }));
    """) == set()


# ---------------------------------------------------------------------------
# 건너뛴 사실을 남긴다
# ---------------------------------------------------------------------------


def test_skips_are_recorded_per_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gvskb.scanner import scan_code, scan_path

    broken = "const express = require('express');\nconst app = express();\napp.get('/a', (req, res) => { res.send(\n"
    r = scan_code(broken, filename="broken.js")
    assert [(s.engine, s.reason, s.file_count) for s in r.engines.analysis_skips] == [("js-flow", "parse_error", 1)]
    r = scan_code("from flask import Flask\ndef f(:\n    pass\n", filename="bad.py")
    assert [(s.engine, s.reason) for s in r.engines.analysis_skips] == [("python-flow", "parse_error")]
    # 표지가 없는 깨진 파일은 이 분석의 대상이 아니다
    assert scan_code("function (\n", filename="lib.js").engines.analysis_skips == []
    assert scan_code("x = 1\n", filename="ok.py").engines.analysis_skips == []

    (tmp_path / "a.js").write_text(broken, encoding="utf-8")
    (tmp_path / "b.js").write_text(broken, encoding="utf-8")
    (tmp_path / "c.py").write_text("from fastapi import FastAPI\nclass (\n", encoding="utf-8")
    rep = scan_path(str(tmp_path))
    got = {(s.engine, s.reason): (s.file_count, sorted(s.files)) for s in rep.engines.analysis_skips}
    assert got == {("js-flow", "parse_error"): (2, ["a.js", "b.js"]), ("python-flow", "parse_error"): (1, ["c.py"])}
    assert rep.model_dump(mode="json")["engines"]["analysis_skips"][0]["engine"] in ("js-flow", "python-flow")


def test_budget_skip_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    import gvskb.scanners.js_web_flows as jwf
    from gvskb.scanner import scan_code

    monkeypatch.setattr(jwf, "_BUDGET", 40)
    code = "const express = require('express');\nconst app = express();\napp.get('/a', (req, res) => res.end());\n"
    r = scan_code(code, filename="big.js")
    assert [(s.engine, s.reason) for s in r.engines.analysis_skips] == [("js-flow", "budget")]


def test_clean_scan_has_empty_skip_list() -> None:
    from gvskb.scanner import scan_code

    r = scan_code("const express = require('express');\nconst app = express();\n", filename="ok.js")
    assert r.engines.analysis_skips == []
    assert r.model_dump(mode="json")["engines"]["analysis_skips"] == []

"""js-flow W1-b 자기 반박 — 새 싱크(반사 XSS·SQL)와 Next 출처를 기능 시험(test_js_web_flows_w1b.py)과 **다른 모양**으로.

구현한 세션이 썼으므로 독립 적대적 검증을 대신하지 않는다(뻔한 것을 거르는 용도). 공개 입구(`scan_code`)로 돌린다.
보고가 남는 안전 사례는 ``KNOWN_REPORTS``, 놓치는 취약 사례는 ``KNOWN_MISSES`` 에 까닭과 함께 둔다.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

XSS, SQL = "KISA-JS-INPUT-13", "KISA-JS-INPUT-01"
SSRF, PATH, REDIRECT, CMD = "KISA-JS-INPUT-12", "KISA-JS-INPUT-03", "KISA-JS-INPUT-07", "KISA-JS-INPUT-05"

# (라벨, 파일 이름, 코드)
SAFE = [
    ("S01 he.encode 로 감싼 응답", "views.js", """
const express = require('express');
const he = require('he');
const app = express();
app.get('/hello', (req, res) => {
  const who = req.query.who || 'guest';
  res.send(`<p>Hello ${he.encode(who)}</p>`);
});
"""),
    ("S02 템플릿 엔진 render", "views.js", """
const express = require('express');
const app = express();
app.set('view engine', 'ejs');
app.get('/profile', (req, res) => {
  const name = req.query.name;
  res.render('profile', { name });
});
"""),
    ("S03 정수로 바꾼 쪽수", "list.js", """
const express = require('express');
const app = express();
app.get('/list', (req, res) => {
  const page = Number.parseInt(req.query.page, 10) || 1;
  res.send(`<nav>page ${page}</nav>`);
});
"""),
    ("S04 정규식 통과 뒤 응답", "greet.js", """
const express = require('express');
const app = express();
app.get('/greet', (req, res) => {
  const name = req.query.name;
  if (!/^[A-Za-z ]{1,40}$/.test(name)) return res.sendStatus(400);
  res.send('<h3>' + name + '</h3>');
});
"""),
    ("S05 switch 로 고른 상수 조각", "lang.js", """
const express = require('express');
const app = express();
app.get('/hi', (req, res) => {
  const lang = req.query.lang;
  let body;
  switch (lang) {
    case 'ko': body = '<p>안녕하세요</p>'; break;
    default: body = '<p>Hello</p>';
  }
  res.send(body);
});
"""),
    ("S06 직렬화 도구로 감싼 상태", "ssr.js", """
const express = require('express');
const serialize = require('serialize-javascript');
const app = express();
app.get('/app', (req, res) => {
  const state = { q: req.query.q };
  res.send('<script>window.__S__=' + serialize(state) + '</script>');
});
"""),
    ("S07 Koa 의 로그인 사용자 이름(요청 필드가 아님)", "koa.js", """
const Koa = require('koa');
const Router = require('@koa/router');
const app = new Koa();
const router = new Router();
router.get('/me', (ctx) => {
  ctx.body = `<p>${ctx.state.user.name}</p>`;
});
app.use(router.routes());
"""),
    ("S08 Hono html 태그(이스케이프)", "app.ts", """
import { Hono } from 'hono';
import { html } from 'hono/html';
const app = new Hono();
app.get('/p', (c) => {
  const name = c.req.query('name');
  return c.html(html`<p>${name}</p>`);
});
"""),
    ("S09 pg 객체 형태 매개변수", "db.js", """
const express = require('express');
const { Pool } = require('pg');
const app = express();
const pool = new Pool();
app.get('/u/:id', async (req, res) => {
  const id = req.params.id;
  const r = await pool.query({ text: 'SELECT * FROM users WHERE id = $1', values: [id] });
  res.json(r.rows);
});
"""),
    ("S10 sequelize replacements", "db.js", """
const express = require('express');
const { Sequelize } = require('sequelize');
const app = express();
const sequelize = new Sequelize('sqlite::memory:');
app.get('/p', async (req, res) => {
  const name = req.query.name;
  const rows = await sequelize.query('SELECT * FROM products WHERE name = :name', { replacements: { name } });
  res.json(rows);
});
"""),
    ("S11 knex 빌더", "db.js", """
const express = require('express');
const knex = require('knex')({ client: 'pg' });
const app = express();
app.get('/u', async (req, res) => {
  const email = req.query.email;
  res.json(await knex('users').where({ email }).first());
});
"""),
    ("S12 pg-format 으로 만든 질의", "db.js", """
const express = require('express');
const format = require('pg-format');
const { Client } = require('pg');
const app = express();
const client = new Client();
app.get('/t', async (req, res) => {
  const table = req.query.table;
  const sql = format('SELECT * FROM %I', table);
  res.json((await client.query(sql)).rows);
});
"""),
    ("S13 허용 목록으로 고른 정렬 열", "db.js", """
const express = require('express');
const db = require('./db');
const app = express();
const COLS = ['name', 'created_at'];
app.get('/t', async (req, res) => {
  const sort = req.query.sort;
  const col = COLS.includes(sort) ? sort : 'name';
  res.json(await db.query('SELECT * FROM items ORDER BY ' + col));
});
"""),
    ("S14 prepare 뒤 get 에 값", "db.js", """
const express = require('express');
const Database = require('better-sqlite3');
const app = express();
const db = new Database('x.db');
app.get('/n/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM notes WHERE id = ?').get(req.params.id);
  res.json(row);
});
"""),
    ("S15 zod 로 거른 경로 매개변수", "app/api/docs/[id]/route.ts", """
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { readFile } from 'fs/promises';
export async function GET(request: NextRequest, { params }: { params: { id: string } }) {
  const id = z.string().uuid().parse(params.id);
  return new NextResponse(await readFile('/srv/docs/' + id));
}
"""),
    ("S16 Number 로 바꾼 쪽수를 SQL 에", "app/api/posts/route.ts", """
import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
export async function GET(request: NextRequest) {
  const page = Number(request.nextUrl.searchParams.get('page') ?? '1');
  const rows = await db.query('SELECT * FROM posts LIMIT 20 OFFSET ' + (page - 1) * 20);
  return NextResponse.json(rows);
}
"""),
    ("S17 페이지가 params 를 화면에만", "app/blog/[slug]/page.tsx", """
import { notFound } from 'next/navigation';
export default function Page({ params }: { params: { slug: string } }) {
  if (!params.slug) notFound();
  return <article>{params.slug}</article>;
}
"""),
    ("S18 상대 경로만 허용한 리다이렉트", "app/api/back/route.ts", """
import { NextResponse } from 'next/server';
export async function GET(request: Request) {
  const url = new URL(request.url);
  const next = url.searchParams.get('next') ?? '/';
  if (!next.startsWith('/') || next.startsWith('//')) return NextResponse.redirect(url.origin);
  return NextResponse.redirect(next);
}
"""),
    ("S19 pages API 의 '..' 검사", "pages/api/file.ts", """
import type { NextApiRequest, NextApiResponse } from 'next';
import fs from 'fs';
import path from 'path';
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const { file } = req.query;
  if (typeof file !== 'string' || file.includes('..')) return res.status(400).end();
  res.send(fs.readFileSync(path.join('/srv/public', file)));
}
"""),
    ("S20 모르는 인증 래퍼의 POST", "app/api/hook/route.ts", """
import { auth } from '@/auth';
export const POST = auth(async (req: Request) => {
  const body = await req.json();
  return fetch(body.url);
});
"""),
    ("S21 상수 응답과 기록만", "ok.js", """
const express = require('express');
const app = express();
app.post('/save', (req, res) => {
  const v = req.body.v;
  console.log('saved', v);
  res.send('<p>Saved</p>');
});
"""),
    ("S22 조회 결과로 만든 HTML", "show.js", """
const express = require('express');
const db = require('./db');
const app = express();
app.get('/item/:id', async (req, res) => {
  const row = await db.get(req.params.id);
  res.send('<h1>' + row.title + '</h1>');
});
"""),
]

# (라벨, 룰, 파일 이름, 코드)
VULNERABLE = [
    ("V01 404 쪽에 경로 매개변수", XSS, "err.js", """
const express = require('express');
const app = express();
app.get('/wiki/:slug', (req, res) => {
  const { slug } = req.params;
  res.status(404).send(`<h1>No page: ${slug}</h1>`);
});
"""),
    ("V02 검색 결과 머리말을 += 로", XSS, "search.js", """
const express = require('express');
const app = express();
app.get('/search', (req, res) => {
  const term = req.query.term;
  let html = `<p>Results for ${term}</p>`;
  html += '<ul></ul>';
  res.send(html);
});
"""),
    ("V03 화살표 함수 레이아웃", XSS, "layout.js", """
const express = require('express');
const app = express();
const layout = (title, body) => `<!doctype html><title>${title}</title>${body}`;
app.get('/doc', (req, res) => {
  res.send(layout(req.query.title, '<main></main>'));
});
"""),
    ("V04 반복문 res.write", XSS, "tags.js", """
const express = require('express');
const app = express();
app.post('/tags', (req, res) => {
  for (const t of req.body.tags) {
    res.write('<span class="tag">' + t + '</span>');
  }
  res.end();
});
"""),
    ("V05 Koa 본문 메시지", XSS, "koa.js", """
const Koa = require('koa');
const Router = require('@koa/router');
const bodyParser = require('koa-bodyparser');
const app = new Koa();
const router = new Router();
app.use(bodyParser());
router.post('/echo', (ctx) => {
  const msg = ctx.request.body.msg;
  ctx.body = '<blockquote>' + msg + '</blockquote>';
});
app.use(router.routes());
"""),
    ("V06 Hono 경로 매개변수 c.html", XSS, "app.ts", """
import { Hono } from 'hono';
const app = new Hono();
app.get('/u/:id', (c) => {
  const id = c.req.param('id');
  return c.html('<div data-id="' + id + '"></div>');
});
"""),
    ("V07 mysql2 execute 템플릿", SQL, "bio.js", """
const express = require('express');
const mysql = require('mysql2/promise');
const app = express();
app.use(express.json());
app.post('/bio', async (req, res) => {
  const conn = await mysql.createConnection({});
  const bio = req.body.bio;
  const q = `UPDATE users SET bio = '${bio}' WHERE id = 1`;
  await conn.execute(q);
  res.sendStatus(204);
});
"""),
    ("V08 pg 로그 조회", SQL, "logs.js", """
const express = require('express');
const { Client } = require('pg');
const app = express();
const client = new Client();
app.get('/logs', async (req, res) => {
  const level = req.query.level;
  const r = await client.query(`SELECT * FROM logs WHERE level = '${level}' ORDER BY ts DESC`);
  res.json(r.rows);
});
"""),
    ("V09 sequelize LIKE", SQL, "p.js", """
const express = require('express');
const { Sequelize } = require('sequelize');
const app = express();
const sequelize = new Sequelize('sqlite::memory:');
app.get('/find', async (req, res) => {
  const term = req.query.term;
  res.json(await sequelize.query("SELECT * FROM products WHERE name LIKE '%" + term + "%'"));
});
"""),
    ("V10 같은 파일 함수 안의 질의", SQL, "users.js", """
const express = require('express');
const pool = require('./pool');
const app = express();
app.use(express.json());
function findByEmail(email) {
  return pool.query(`SELECT * FROM users WHERE email = '${email}'`);
}
app.post('/lookup', async (req, res) => {
  res.json(await findByEmail(req.body.email));
});
"""),
    ("V11 Next 검색 SQL", SQL, "app/api/search/route.ts", """
import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get('q');
  const rows = await db.query("SELECT * FROM posts WHERE title LIKE '%" + q + "%'");
  return NextResponse.json(rows);
}
"""),
    ("V12 Next 본문 → exec", CMD, "app/api/convert/route.ts", """
import { exec } from 'child_process';
export async function POST(request: Request) {
  const { args } = await request.json();
  exec('convert ' + args);
  return new Response('ok');
}
"""),
    ("V13 Next formData 이름으로 저장", PATH, "app/api/upload/route.ts", """
import { NextRequest, NextResponse } from 'next/server';
import { writeFile } from 'fs/promises';
import path from 'path';
export async function POST(request: NextRequest) {
  const form = await request.formData();
  const name = form.get('name') as string;
  await writeFile(path.join('/srv/uploads', name), 'x');
  return NextResponse.json({ ok: true });
}
"""),
    ("V14 Next catch-all ctx.params", PATH, "app/api/raw/[...path]/route.ts", """
import { readFileSync } from 'fs';
export function GET(_req: Request, ctx: { params: { path: string[] } }) {
  const rel = ctx.params.path.join('/');
  return new Response(readFileSync('/srv/raw/' + rel));
}
"""),
    ("V15 Next 페이지 permanentRedirect", REDIRECT, "app/out/page.tsx", """
import { permanentRedirect } from 'next/navigation';
export default function Out(props: { searchParams: { to?: string } }) {
  const to = props.searchParams.to;
  if (to) permanentRedirect(to);
  return <p>none</p>;
}
"""),
    ("V16 pages API returnUrl", REDIRECT, "pages/api/login.ts", """
import type { NextApiRequest, NextApiResponse } from 'next';
export default async function login(req: NextApiRequest, res: NextApiResponse) {
  const { returnUrl } = req.query;
  res.redirect(String(returnUrl));
}
"""),
    ("V17 pages API 경로만(axios)", SSRF, "pages/api/preview.js", """
import axios from 'axios';
export default async function handler(req, res) {
  const url = req.body.url;
  const r = await axios.get(url);
  res.status(200).send(r.data);
}
"""),
    ("V18 Next 헤더로 정한 대상", SSRF, "app/api/relay/route.ts", """
import { NextRequest } from 'next/server';
export async function POST(request: NextRequest) {
  const target = request.headers.get('x-target');
  return fetch(target!, { method: 'POST', body: await request.text() });
}
"""),
    ("V19 함수 두 겹이 만든 HTML", XSS, "card.js", """
const express = require('express');
const app = express();
function wrap(content) { return '<div class="card">' + content + '</div>'; }
function card(title) { return wrap('<b>' + title + '</b>'); }
app.get('/card', (req, res) => {
  res.send(card(req.query.title));
});
"""),
    ("V20 응답 뒤의 검사", XSS, "late.js", """
const express = require('express');
const app = express();
app.get('/late', (req, res) => {
  const q = req.query.q;
  res.send('<em>' + q + '</em>');
  if (!/^\\w+$/.test(q)) console.warn('bad q');
});
"""),
    ("V21 NextResponse.redirect + 쿠키 값", REDIRECT, "app/api/continue/route.ts", """
import { NextRequest, NextResponse } from 'next/server';
export function GET(request: NextRequest) {
  const dest = request.cookies.get('dest')?.value;
  return NextResponse.redirect(dest ?? '/');
}
"""),
]

#: 보고가 남는 안전 사례.
KNOWN_REPORTS: dict[str, str] = {}
#: 놓치는 취약 사례.
KNOWN_MISSES: dict[str, str] = {}


def _public(code: str, filename: str, *, flow_only: bool) -> list[tuple[str, int]]:
    from gvskb.scanner import scan_code

    return [(f.rule_id, f.location.line) for f in scan_code(code, filename=filename).findings
            if not flow_only or f.engine == "js-flow"]


def _direct(code: str, filename: str) -> list[tuple[str, int]]:
    from gvskb.scanners._ts_parse import parse
    from gvskb.scanners.js_web_flows import scan_js_flows

    root, src = parse(code, filename)
    return [(rule, line) for rule, line, *_ in scan_js_flows(root, src, filename, strict=True)]


@pytest.mark.parametrize("label,filename,code", SAFE, ids=[c[0] for c in SAFE])
def test_self_review_safe(label: str, filename: str, code: str) -> None:
    expected = label[:3] in KNOWN_REPORTS
    for how, found in (("scan_code", _public(code, filename, flow_only=True)), ("direct", _direct(code, filename))):
        assert bool(found) == expected, (how, label, found)


@pytest.mark.parametrize("label,rule,filename,code", VULNERABLE, ids=[c[0] for c in VULNERABLE])
def test_self_review_vulnerable(label: str, rule: str, filename: str, code: str) -> None:
    """js-flow 가 직접 잡고, 공개 입구에도 그 룰 발견이 남는다(같은 줄을 js-taint 가 먼저 '유력'으로 보고하면 그쪽이 남는다)."""
    expected = label[:3] not in KNOWN_MISSES
    assert any(r == rule for r, _ in _direct(code, filename)) == expected, label
    if expected:
        assert any(r == rule for r, _ in _public(code, filename, flow_only=False)), label


def test_self_review_sizes() -> None:
    assert len(SAFE) >= 20 and len(VULNERABLE) >= 20
    assert set(KNOWN_REPORTS) <= {c[0][:3] for c in SAFE}
    assert set(KNOWN_MISSES) <= {c[0][:3] for c in VULNERABLE}

"""설계 20 §3 WP1 — 인가 부재형 **구조** 엔진(진입점 ↔ 가드 짝 맞추기).

새 진입점(Next.js 라우트 핸들러·서버 액션·NestJS 컨트롤러·tRPC 프로시저)과 새 룰 두 개
(GOV-AUTHZ-STATE-CHANGE-001 · GOV-AUTHZ-OBJECT-001). fixture 는 합성 모양만.
원칙: 모든 판정은 경고(likely 이하) · 가드·공개 의도·토큰 검증이 보이면 침묵.
"""
from __future__ import annotations

from pathlib import Path

from gvskb.scanner import path_level_rule_ids, scan_path
from gvskb.scanners.authz_posture import (
    RULE_ADMIN,
    RULE_IDS,
    RULE_OBJECT,
    RULE_STATE_CHANGE,
    _js_fn_body,
    _writes_state,
)


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _by(report, rule_id):
    return [f for f in report.findings if f.rule_id == rule_id]


def _authz(report):
    return [f for f in report.findings if f.rule_id in RULE_IDS]


# ---------------------------------------------------------------------------
# 등록
# ---------------------------------------------------------------------------

def test_new_rules_are_path_level_and_warn_only() -> None:
    ids = path_level_rule_ids()
    assert RULE_STATE_CHANGE in ids and RULE_OBJECT in ids
    from gvskb.scanners.regex_scanner import lookup_rule
    for rid in (RULE_STATE_CHANGE, RULE_OBJECT):
        rule = lookup_rule(rid)
        assert rule is not None
        assert rule["decision"].value == "warn"
        assert rule["confidence"] in ("likely", "pattern-only")


# ---------------------------------------------------------------------------
# 보조 함수
# ---------------------------------------------------------------------------

def test_js_fn_body_skips_destructured_parameters() -> None:
    text = "export async function DELETE(req: Request, { params }: { params: { id: string } }) {\n  await prisma.user.delete({});\n}\n"
    body = _js_fn_body(text, 0)
    assert "prisma.user.delete" in body
    assert not body.lstrip("{ \n").startswith("params")


def test_writes_state_split_and_exclusions() -> None:
    assert _writes_state("User.query.get(1).delete()\n db.session.commit()") == "likely"
    assert _writes_state("user.set_password(pw)") == "likely"
    assert _writes_state("Comment.objects.create(text=t)") == "pattern-only"
    assert _writes_state("db.session.add(row)") == "pattern-only"
    # 파일 저장·사전 갱신은 DB 쓰기가 아니다
    assert _writes_state("f.save(os.path.join(UPLOAD, name))") is None
    assert _writes_state("data.update(request.json)") is None
    assert _writes_state("return jsonify(ok=True)") is None


# ---------------------------------------------------------------------------
# Python — 상태 변경 · IDOR
# ---------------------------------------------------------------------------

_FLASK_HEAD = "from flask import Flask, request, jsonify, session\napp = Flask(__name__)\n\n"

_RESET = _FLASK_HEAD + (
    '@app.route("/api/reset-password", methods=["POST"])\n'
    "def reset_password():\n"
    '    user = User.query.get(request.json["user_id"])\n'
    '    user.set_password(request.json["new_password"])\n'
    "    db.session.commit()\n"
    '    return jsonify({"ok": True})\n'
)


def test_py_state_change_without_auth_is_likely(tmp_path: Path) -> None:
    _w(tmp_path, "app.py", _RESET)
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(4, "likely")]
    assert hits[0].decision.value == "warn"
    assert "POST" in hits[0].evidence and "/api/reset-password" in hits[0].evidence


def test_py_state_change_silent_with_login_required(tmp_path: Path) -> None:
    _w(tmp_path, "app.py", _RESET.replace("def reset_password", "@login_required\ndef reset_password"))
    assert _authz(scan_path(tmp_path)) == []


def test_py_state_change_silent_with_body_check_and_deny(tmp_path: Path) -> None:
    code = _RESET.replace("def reset_password():\n",
                          "def reset_password():\n    if not session.get('user_id'):\n        abort(401)\n")
    _w(tmp_path, "app.py", code)
    assert _authz(scan_path(tmp_path)) == []


def test_py_state_change_silent_with_one_time_token(tmp_path: Path) -> None:
    code = _RESET.replace('    user = User.query.get(request.json["user_id"])\n',
                          '    user = verify_reset_token(request.json["token"])\n')
    _w(tmp_path, "app.py", code)
    assert _by(scan_path(tmp_path), RULE_STATE_CHANGE) == []


def test_py_state_change_silent_on_public_intent_path(tmp_path: Path) -> None:
    code = _FLASK_HEAD + (
        '@app.route("/api/register", methods=["POST"])\n'
        "def register():\n"
        '    u = User(email=request.json["email"])\n'
        "    db.session.add(u)\n    db.session.commit()\n"
        '    return jsonify({"ok": True})\n'
    )
    _w(tmp_path, "app.py", code)
    assert _by(scan_path(tmp_path), RULE_STATE_CHANGE) == []


def test_py_creation_only_is_pattern_only(tmp_path: Path) -> None:
    code = _FLASK_HEAD + (
        '@app.route("/api/notes", methods=["POST"])\n'
        "def add_note():\n"
        '    n = Note(text=request.json["text"])\n'
        "    db.session.add(n)\n    db.session.commit()\n"
        '    return jsonify({"ok": True})\n'
    )
    _w(tmp_path, "app.py", code)
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(4, "pattern-only")]


def test_py_file_save_is_not_a_state_change(tmp_path: Path) -> None:
    code = _FLASK_HEAD + (
        '@app.route("/api/upload", methods=["POST"])\n'
        "def upload():\n"
        '    f = request.files["file"]\n'
        '    f.save(os.path.join("/tmp/up", f.filename))\n'
        '    return jsonify({"ok": True})\n'
    )
    _w(tmp_path, "app.py", code)
    assert _by(scan_path(tmp_path), RULE_STATE_CHANGE) == []


def test_py_global_before_request_guard_silences(tmp_path: Path) -> None:
    _w(tmp_path, "api.py", _RESET)
    _w(tmp_path, "app.py",
       "from flask import Flask, request, session, abort\napp = Flask(__name__)\n\n@app.before_request\n"
       "def guard():\n    if not session.get('user_id'):\n        abort(401)\n")
    assert _authz(scan_path(tmp_path)) == []


_IDOR_PY = _FLASK_HEAD + (
    '@app.route("/api/documents/<int:doc_id>")\n'
    "def get_document(doc_id):\n"
    "    doc = Document.query.get(doc_id)\n"
    "    return jsonify(doc.to_dict())\n"
)


def test_py_idor_direct_pk_fetch_is_pattern_only(tmp_path: Path) -> None:
    _w(tmp_path, "app.py", _IDOR_PY)
    hits = _by(scan_path(tmp_path), RULE_OBJECT)
    assert [(h.location.line, h.confidence) for h in hits] == [(4, "pattern-only")]
    assert "Document" in hits[0].evidence and "doc_id" in hits[0].evidence


def test_py_idor_silent_with_owner_filter(tmp_path: Path) -> None:
    code = _IDOR_PY.replace("    doc = Document.query.get(doc_id)\n",
                            "    doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()\n")
    _w(tmp_path, "app.py", code)
    assert _by(scan_path(tmp_path), RULE_OBJECT) == []


def test_py_idor_silent_with_login_required(tmp_path: Path) -> None:
    _w(tmp_path, "app.py", _IDOR_PY.replace("def get_document", "@login_required\ndef get_document"))
    assert _by(scan_path(tmp_path), RULE_OBJECT) == []


def test_py_idor_silent_on_public_resource(tmp_path: Path) -> None:
    code = _FLASK_HEAD + (
        '@app.route("/api/posts/<int:post_id>")\n'
        "def get_post(post_id):\n"
        "    post = Post.query.get(post_id)\n"
        "    return jsonify(post.to_dict())\n"
    )
    _w(tmp_path, "app.py", code)
    assert _by(scan_path(tmp_path), RULE_OBJECT) == []


def test_py_idor_request_args_variable(tmp_path: Path) -> None:
    code = _FLASK_HEAD + (
        '@app.route("/api/invoice")\n'
        "def invoice():\n"
        '    inv_id = int(request.args.get("id"))\n'
        "    inv = Invoice.query.get(inv_id)\n"
        "    return jsonify(inv.to_dict())\n"
    )
    _w(tmp_path, "app.py", code)
    assert [h.location.line for h in _by(scan_path(tmp_path), RULE_OBJECT)] == [4]


# ---------------------------------------------------------------------------
# Express — 상태 변경 · IDOR
# ---------------------------------------------------------------------------

_EXPRESS_HEAD = "const express = require('express');\nconst app = express();\napp.use(express.json());\n\n"


def test_express_idor_find_by_pk(tmp_path: Path) -> None:
    _w(tmp_path, "server.js", _EXPRESS_HEAD + (
        "app.get('/api/orders/:id', async (req, res) => {\n"
        "  const order = await Order.findByPk(req.params.id);\n"
        "  res.json(order);\n});\n"))
    hits = _by(scan_path(tmp_path), RULE_OBJECT)
    assert [(h.location.line, h.confidence) for h in hits] == [(5, "pattern-only")]


def test_express_idor_silent_with_owner_where(tmp_path: Path) -> None:
    _w(tmp_path, "server.js", _EXPRESS_HEAD + (
        "app.get('/api/orders/:id', requireAuth, async (req, res) => {\n"
        "  const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });\n"
        "  res.json(order);\n});\n"))
    assert _by(scan_path(tmp_path), RULE_OBJECT) == []


def test_express_state_change_without_auth(tmp_path: Path) -> None:
    _w(tmp_path, "server.js", _EXPRESS_HEAD + (
        "app.put('/api/profile/:id', async (req, res) => {\n"
        "  await Profile.update(req.body, { where: { id: req.params.id } });\n"
        "  res.json({ ok: true });\n});\n"))
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(5, "likely")]


def test_express_state_change_silent_with_global_auth_middleware(tmp_path: Path) -> None:
    _w(tmp_path, "server.js", _EXPRESS_HEAD + (
        "app.use(requireAuth);\n\n"
        "app.put('/api/profile/:id', async (req, res) => {\n"
        "  await Profile.update(req.body, { where: { id: req.params.id } });\n"
        "  res.json({ ok: true });\n});\n"))
    assert _authz(scan_path(tmp_path)) == []


def test_express_webhook_post_is_public_by_design(tmp_path: Path) -> None:
    _w(tmp_path, "server.js", _EXPRESS_HEAD + (
        "app.post('/api/webhook/payment', async (req, res) => {\n"
        "  await Payment.update({ status: req.body.status }, { where: { id: req.body.id } });\n"
        "  res.sendStatus(200);\n});\n"))
    assert _by(scan_path(tmp_path), RULE_STATE_CHANGE) == []


# ---------------------------------------------------------------------------
# Next.js App Router 라우트 핸들러
# ---------------------------------------------------------------------------

_NEXT_ADMIN_ROUTE = (
    'import { NextResponse } from "next/server";\n'
    'import { prisma } from "@/lib/prisma";\n\n'
    "export async function DELETE(request: Request, { params }: { params: { id: string } }) {\n"
    "  await prisma.user.delete({ where: { id: params.id } });\n"
    "  return NextResponse.json({ deleted: params.id });\n}\n\n"
    "export async function GET() {\n"
    "  return NextResponse.json(await prisma.user.findMany());\n}\n"
)


def test_next_admin_route_by_repo_path(tmp_path: Path) -> None:
    _w(tmp_path, "app/api/admin/users/[id]/route.ts", _NEXT_ADMIN_ROUTE)
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    assert sorted((h.location.line, h.confidence) for h in hits) == [(4, "likely"), (9, "pattern-only")]


def test_next_admin_route_by_header_comment(tmp_path: Path) -> None:
    _w(tmp_path, "samples/T01.ts", "// app/api/admin/users/[id]/route.ts\n" + _NEXT_ADMIN_ROUTE)
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    assert sorted((h.location.line, h.confidence) for h in hits) == [(5, "likely"), (10, "pattern-only")]


def test_next_route_silent_with_session_check_and_deny(tmp_path: Path) -> None:
    code = _NEXT_ADMIN_ROUTE.replace(
        "export async function DELETE(request: Request, { params }: { params: { id: string } }) {\n",
        "export async function DELETE(request: Request, { params }: { params: { id: string } }) {\n"
        "  const session = await getServerSession();\n"
        '  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });\n',
    ).replace("export async function GET() {\n",
              "export async function GET() {\n  const session = await auth();\n"
              '  if (!session) return new Response("Forbidden", { status: 403 });\n')
    _w(tmp_path, "app/api/admin/users/[id]/route.ts", code)
    assert _authz(scan_path(tmp_path)) == []


def test_next_middleware_with_deny_is_global_guard(tmp_path: Path) -> None:
    _w(tmp_path, "app/api/admin/users/[id]/route.ts", _NEXT_ADMIN_ROUTE)
    _w(tmp_path, "middleware.ts",
       'import { NextResponse } from "next/server";\n'
       "export function middleware(req) {\n"
       '  const token = req.cookies.get("session");\n'
       '  if (!token) return NextResponse.redirect(new URL("/login", req.url));\n'
       "}\n")
    assert _authz(scan_path(tmp_path)) == []


def test_next_non_admin_mutating_route_is_state_change(tmp_path: Path) -> None:
    _w(tmp_path, "app/api/notes/[id]/route.ts",
       'import { NextResponse } from "next/server";\n'
       'import { prisma } from "@/lib/prisma";\n\n'
       "export async function PATCH(request: Request, { params }: { params: { id: string } }) {\n"
       "  const data = await request.json();\n"
       "  await prisma.note.update({ where: { id: params.id }, data });\n"
       "  return NextResponse.json({ ok: true });\n}\n")
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(4, "likely")]


def test_next_health_route_get_only_is_silent(tmp_path: Path) -> None:
    _w(tmp_path, "app/api/health/route.ts",
       'import { NextResponse } from "next/server";\n'
       "export async function GET() {\n  return NextResponse.json({ ok: true });\n}\n")
    assert _authz(scan_path(tmp_path)) == []


# ---------------------------------------------------------------------------
# 서버 액션
# ---------------------------------------------------------------------------

_SERVER_ACTION = (
    '"use server";\n\n'
    'import { prisma } from "@/lib/prisma";\n\n'
    "export async function deleteUser(userId: string) {\n"
    "  await prisma.user.delete({ where: { id: userId } });\n}\n\n"
    "export async function updateRole(userId: string, role: string) {\n"
    "  await prisma.user.update({ where: { id: userId }, data: { role } });\n}\n"
)


def test_server_action_admin_ops_without_session_check(tmp_path: Path) -> None:
    _w(tmp_path, "app/actions.ts", _SERVER_ACTION)
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    assert sorted(h.location.line for h in hits) == [5, 9]
    assert all(h.confidence == "likely" for h in hits)


def test_server_action_silent_with_auth_and_deny(tmp_path: Path) -> None:
    code = _SERVER_ACTION.replace(
        "export async function deleteUser(userId: string) {\n",
        "export async function deleteUser(userId: string) {\n"
        "  const session = await auth();\n"
        '  if (session?.user?.role !== "admin") throw new Error("forbidden");\n',
    ).replace(
        "export async function updateRole(userId: string, role: string) {\n",
        "export async function updateRole(userId: string, role: string) {\n"
        "  const session = await auth();\n"
        '  if (!session?.user) throw new Error("Unauthorized");\n',
    )
    _w(tmp_path, "app/actions.ts", code)
    assert _authz(scan_path(tmp_path)) == []


def test_server_action_plain_update_is_state_change(tmp_path: Path) -> None:
    _w(tmp_path, "app/actions.ts",
       '"use server";\n\nimport { prisma } from "@/lib/prisma";\n\n'
       "export async function renameNote(id: string, title: string) {\n"
       "  await prisma.note.update({ where: { id }, data: { title } });\n}\n")
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(5, "likely")]


def test_non_server_file_exports_are_not_actions(tmp_path: Path) -> None:
    _w(tmp_path, "lib/users.ts",
       'import { prisma } from "@/lib/prisma";\n\n'
       "export async function deleteUser(userId: string) {\n"
       "  await prisma.user.delete({ where: { id: userId } });\n}\n")
    assert _authz(scan_path(tmp_path)) == []


# ---------------------------------------------------------------------------
# NestJS
# ---------------------------------------------------------------------------

_NEST = (
    'import { Controller, Delete, Get, Param } from "@nestjs/common";\n'
    'import { Public } from "./public.decorator";\n'
    'import { UsersService } from "./users.service";\n\n'
    '@Controller("admin/users")\n'
    "export class AdminUsersController {\n"
    "  constructor(private readonly users: UsersService) {}\n\n"
    "  @Public()\n  @Get()\n  findAll() {\n    return this.users.findAll();\n  }\n\n"
    '  @Delete(":id")\n  remove(@Param("id") id: string) {\n    return this.users.remove(id);\n  }\n}\n'
)


def test_nest_admin_controller_without_guards(tmp_path: Path) -> None:
    _w(tmp_path, "src/admin/admin-users.controller.ts", _NEST)
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    assert sorted((h.location.line, h.confidence) for h in hits) == [(10, "pattern-only"), (15, "likely")]


def test_nest_global_app_guard_silences_except_public(tmp_path: Path) -> None:
    _w(tmp_path, "src/admin/admin-users.controller.ts", _NEST)
    _w(tmp_path, "src/app.module.ts",
       'import { APP_GUARD } from "@nestjs/core";\n'
       "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\nexport class AppModule {}\n")
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    # @Public() 로 가드를 뺀 GET 만 남는다(참고 수준)
    assert [(h.location.line, h.confidence) for h in hits] == [(10, "pattern-only")]
    assert "@Public()" in hits[0].evidence


def test_nest_class_level_use_guards_silences(tmp_path: Path) -> None:
    code = _NEST.replace('@Controller("admin/users")\n', '@UseGuards(JwtAuthGuard, RolesGuard)\n@Controller("admin/users")\n')
    code = code.replace("  @Public()\n", "")
    _w(tmp_path, "src/admin/admin-users.controller.ts", code)
    assert _authz(scan_path(tmp_path)) == []


def test_nest_method_level_use_guards_silences_that_method(tmp_path: Path) -> None:
    code = _NEST.replace('  @Delete(":id")\n', '  @UseGuards(AdminGuard)\n  @Delete(":id")\n')
    _w(tmp_path, "src/admin/admin-users.controller.ts", code)
    assert [h.location.line for h in _by(scan_path(tmp_path), RULE_ADMIN)] == [10]


def test_nest_non_admin_mutation_is_state_change(tmp_path: Path) -> None:
    _w(tmp_path, "src/notes/notes.controller.ts",
       'import { Controller, Patch, Body, Param } from "@nestjs/common";\n\n'
       '@Controller("notes")\n'
       "export class NotesController {\n"
       "  constructor(private readonly repo: NotesRepository) {}\n\n"
       '  @Patch(":id")\n'
       '  rename(@Param("id") id: string, @Body() body: any) {\n'
       "    return this.repo.update({ id }, body);\n  }\n}\n")
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    assert [(h.location.line, h.confidence) for h in hits] == [(7, "likely")]


# ---------------------------------------------------------------------------
# tRPC
# ---------------------------------------------------------------------------

_TRPC = (
    'import { z } from "zod";\n'
    'import { publicProcedure, router } from "./trpc";\n'
    'import { prisma } from "./prisma";\n\n'
    "export const adminRouter = router({\n"
    "  deleteUser: publicProcedure.input(z.object({ id: z.string() })).mutation(async ({ input }) => {\n"
    "    return prisma.user.delete({ where: { id: input.id } });\n  }),\n"
    "  listUsers: publicProcedure.query(() => prisma.user.findMany()),\n});\n"
)


def test_trpc_public_admin_procedures(tmp_path: Path) -> None:
    _w(tmp_path, "server/routers/admin.ts", _TRPC)
    hits = _by(scan_path(tmp_path), RULE_ADMIN)
    assert sorted((h.location.line, h.confidence) for h in hits) == [(6, "likely"), (9, "pattern-only")]


def test_trpc_protected_procedure_is_silent(tmp_path: Path) -> None:
    _w(tmp_path, "server/routers/admin.ts",
       _TRPC.replace("publicProcedure, router", "protectedProcedure, router").replace("publicProcedure", "protectedProcedure"))
    assert _authz(scan_path(tmp_path)) == []


def test_trpc_use_middleware_on_chain_is_guard(tmp_path: Path) -> None:
    code = _TRPC.replace("deleteUser: publicProcedure.input(", "deleteUser: publicProcedure.use(isAdmin).input(")
    code = code.replace("listUsers: publicProcedure.query(", "listUsers: publicProcedure.use(isAdmin).query(")
    _w(tmp_path, "server/routers/admin.ts", code)
    assert _authz(scan_path(tmp_path)) == []


def test_trpc_public_mutation_writing_db_is_state_change(tmp_path: Path) -> None:
    _w(tmp_path, "server/routers/notes.ts",
       'import { z } from "zod";\nimport { publicProcedure, router } from "./trpc";\nimport { prisma } from "./prisma";\n\n'
       "export const notesRouter = router({\n"
       "  rename: publicProcedure.input(z.object({ id: z.string(), title: z.string() })).mutation(async ({ input }) => {\n"
       "    return prisma.note.update({ where: { id: input.id }, data: { title: input.title } });\n  }),\n"
       "  subscribe: publicProcedure.input(z.object({ email: z.string() })).mutation(async ({ input }) => {\n"
       "    return prisma.subscriber.create({ data: { email: input.email } });\n  }),\n});\n")
    hits = _by(scan_path(tmp_path), RULE_STATE_CHANGE)
    # subscribe 는 공개 의도 이름 → 침묵. rename 만.
    assert [(h.location.line, h.confidence) for h in hits] == [(6, "likely")]


def test_trpc_mutation_with_ctx_session_deny_is_silent(tmp_path: Path) -> None:
    _w(tmp_path, "server/routers/notes.ts",
       'import { publicProcedure, router } from "./trpc";\nimport { TRPCError } from "@trpc/server";\n\n'
       "export const notesRouter = router({\n"
       "  rename: publicProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {\n"
       '    if (!ctx.session?.user) throw new TRPCError({ code: "UNAUTHORIZED" });\n'
       "    return prisma.note.update({ where: { id: input.id }, data: {} });\n  }),\n});\n")
    assert _authz(scan_path(tmp_path)) == []

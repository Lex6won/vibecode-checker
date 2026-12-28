"""Show direct, local data paths. No inference through branches or arbitrary calls."""

import re

from ._ts_parse import unwrap
from .js_source_review import _args, _field, _local, _name, _param, _text
from .regex_scanner import build_finding, lookup_rule
from ..policy import attenuate


def direct(fn, libs):
    from .request_context import chain
    from .js_transfers import ACTIONS

    body = _field(fn, "body")
    req = _param(fn, 0)
    response = _param(fn, 1)
    if not body or fn.has_error or not req or not response or body.end_byte - body.start_byte > 32768:
        return
    local = {}
    computed = set()

    def trace(n, depth=0):
        n = unwrap(n)
        if not n or depth > 16:
            return None
        if n.type == "identifier":
            return local.get(_name(n))
        if n.type in {"member_expression", "subscript_expression"}:
            origin = chain(n, {})
            prefix = req + "."
            if origin.startswith(prefix) and re.fullmatch(
                r"(?:params|query|body|headers|cookies|url)(?:\.\w+){0,3}", origin[len(prefix) :]
            ):
                return (origin[len(prefix) :].split(".")[0], n.start_point[0] + 1, ())
            parent = trace(_field(n, "object"), depth + 1)
            if parent and _name(n):
                return parent
        if n.type in {"binary_expression", "template_string", "template_substitution"}:
            if n.type == "binary_expression" and _text(_field(n, "operator")) != "+":
                return None
            result = None
            for part in n.named_children:
                if part.type in {"string", "string_fragment", "number", "escape_sequence"}:
                    continue
                val = trace(part, depth + 1)
                if not val:
                    return None
                result = result or val
            return result
        return None

    for stmt in body.named_children if body.type == "statement_block" else [body]:
        if stmt.type == "comment":
            continue
        if stmt.type == "lexical_declaration" and stmt.children[0].type == "const":
            for decl in stmt.named_children:
                left = _field(decl, "name")
                value = _field(decl, "value")
                if not left or not value:
                    return
                item = trace(value)
                if not item:
                    # A different call might have validated, replaced or escaped the input.
                    if any(c.type == "call_expression" for c in _local(value)):
                        break
                    continue
                source, at, hops = item
                if len(hops) >= 8:
                    return
                if left.type == "identifier":
                    names = [_name(left)]
                elif left.type == "object_pattern":
                    names = [_text(_field(x, "value") or x) for x in left.named_children]
                else:
                    return
                for name in names:
                    if name in {req, response} or name in libs or not re.fullmatch(r"[\w$]+", name):
                        return
                    if value.type in {"binary_expression", "template_string"} or _name(value) in computed:
                        computed.add(name)
                    local[name] = (source, at, hops + (decl.start_point[0] + 1,))
            else:
                continue
        elif body.type == "statement_block" and stmt.type not in {"return_statement", "expression_statement"}:
            return
        nodes = list(_local(stmt))
        if any(
            n.type in {"assignment_expression", "ternary_expression", "if_statement", "optional_chain"}
            or n.type == "binary_expression"
            and _text(_field(n, "operator")) in {"&&", "||", "??"}
            for n in nodes
        ):
            return
        for call in nodes:
            if call.type != "call_expression" or not _args(call):
                continue
            func = _field(call, "function")
            full = chain(func, libs)
            args = _args(call)
            method = _name(func)
            if (
                method in {"query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe"}
                and "." in full
                and (
                    re.search(
                        r"(?:^|\.)(?:db|database|pool|sql|sqlite|conn(?:ection)?|knex|prisma|sequelize|client|cursor)\w*\.",
                        full,
                        re.I,
                    )
                    or re.search(r"\b(?:select|insert|delete|update|from|where)\b", _text(args[0]), re.I)
                )
            ):
                rule = "01"
            elif ACTIONS.get(full) == "COMMAND" and _text(func).split(".")[0] in libs:
                rule = "05"
            elif (
                full == response + ".redirect"
                and args[-1].type in {"identifier", "member_expression", "subscript_expression"}
                and _name(args[-1]) not in computed
            ):
                rule = "07"
            elif full in {response + ".sendFile", response + ".download"} and len(args) == 1:
                rule = "03"
            else:
                continue
            item = trace(args[-1] if rule == "07" else args[0])
            if item:
                source, at, hops = item
                yield call, (rule, source, at, hops, method)
        # Do not carry assumptions beyond a call or control transfer.
        return


def finding(path, line, proof):
    rule, source, at, hops, method = proof
    entry = lookup_rule("KISA-JS-INPUT-" + rule)
    if entry:
        parts = [f"요청 {source} {at}행", *(f"대입 {ln}행" for ln in hops), f"{method} 인수 {line}행"]
        row = build_finding(
            entry, filename=path, line_no=line, evidence=" → ".join(parts), engine="js-flow", confidence="confirmed"
        )
        # This proves data movement only. Keep the deployment policy unchanged.
        row = attenuate(
            row,
            step="web_flow",
            reason=(
                "요청값의 전달 경로는 확인했지만 이 경로에서 값을 검사한 흔적을 찾지 못했습니다. "
                "공통 검증 여부를 사람이 확인하도록 검토 대상으로 표시합니다."
            ),
        )
        row.why_it_matters = "입력 전달 경로가 확인됐습니다. 공통 검증과 실행 조건을 확인하세요. " + row.why_it_matters
        return row

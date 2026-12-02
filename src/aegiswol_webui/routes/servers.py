"""AegisWOL Server endpoints, live router nodes, and task history routes."""

from __future__ import annotations

import asyncio
import html
import uuid
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from aegiswol_webui.aegis_client.client import translate_upstream_error
from aegiswol_webui.aegis_client.egress import async_validate_and_normalize_server_url
from aegiswol_webui.aegis_client.validators import validate_client_id, validate_ttl_seconds
from aegiswol_webui.db.repositories import EMPTY_CREDENTIAL, AegisServerRecord, ServerCredential
from aegiswol_webui.errors import (
    EgressBlockedError,
    UpstreamAegisError,
    ValidationError,
    VaultError,
)
from aegiswol_webui.i18n import t
from aegiswol_webui.state import WebUIState, get_webui_state
from aegiswol_webui.web_helpers import (
    TEMPLATES,
    base_ctx,
    decrypt_token,
    is_htmx,
    issued_value_response,
    redirect_with_msg,
    require_auth,
    require_csrf,
    require_managed_server,
    resolve_locale,
    toast_headers,
)

router = APIRouter()


def encrypt_server_credential(
    state: WebUIState, raw: str, user_id: str, server_id: str, *, superadmin: bool = False
) -> ServerCredential:
    if not raw:
        return EMPTY_CREDENTIAL
    if not 8 <= len(raw) <= 512 or any(not 33 <= ord(char) < 127 for char in raw):
        raise ValidationError("Invalid Token format")
    return state.vault.encrypt_token(
        raw,
        user_id=user_id,
        server_id=server_id,
        field_name="superadmin_token" if superadmin else "admin_token",
    )


@router.get("/servers")
async def servers_page(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "servers.title"),
        user=user,
        session=sess,
        active_nav="servers",
    )
    ctx["servers"] = await state.repo.list_user_servers(user.id)
    return TEMPLATES.TemplateResponse(request, "servers.html", ctx)


@router.post("/servers/create")
async def server_create(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    name = (form.get("name") or "").strip()[:64]
    admin_token = form.get("admin_token", "").strip()
    superadmin_token = form.get("superadmin_token", "").strip()
    if not name or not (admin_token or superadmin_token):
        raise ValidationError(t(locale, "servers.credentials_required"))
    norm_url = await async_validate_and_normalize_server_url(
        form.get("base_url") or "", state.config.egress
    )
    sid = str(uuid.uuid4())
    enc, kid, hint = encrypt_server_credential(state, admin_token, user.id, sid)
    superadmin = encrypt_server_credential(state, superadmin_token, user.id, sid, superadmin=True)
    await state.repo.create_server(
        server_id=sid,
        user_id=user.id,
        name=name,
        base_url=norm_url,
        admin_token_enc=enc,
        admin_token_key_id=kid,
        admin_token_hint=hint,
        superadmin_credential=superadmin,
        default_ttl_seconds=validate_ttl_seconds(form.get("default_ttl_seconds"), default=60) or 60,
        tls_verify=form.get("tls_verify") == "1",
        is_default=form.get("is_default") == "1",
    )
    return redirect_with_msg("/servers", msg=t(locale, "msg.server_added", name=name))


@router.post("/servers/{server_id}/update")
async def server_update(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    existing = await state.repo.get_user_server(user.id, server_id)
    if not existing:
        raise ValidationError("Server not found")
    name = (form.get("name") or existing.name).strip()[:64]
    norm_url = await async_validate_and_normalize_server_url(
        form.get("base_url") or existing.base_url,
        state.config.egress,
    )
    ttl = (
        validate_ttl_seconds(form.get("default_ttl_seconds"), default=existing.default_ttl_seconds)
        or 60
    )
    enc, kid, hint = encrypt_server_credential(
        state, form.get("admin_token", "").strip(), user.id, existing.id
    )
    superadmin = encrypt_server_credential(
        state, form.get("superadmin_token", "").strip(), user.id, existing.id, superadmin=True
    )
    await state.repo.update_server(
        user_id=user.id,
        server_id=existing.id,
        name=name,
        base_url=norm_url,
        default_ttl_seconds=ttl,
        tls_verify=form.get("tls_verify") == "1",
        is_default=form.get("is_default") == "1",
        admin_token_enc=enc,
        admin_token_key_id=kid,
        admin_token_hint=hint,
        superadmin_credential=superadmin if superadmin[0] is not None else None,
        remove_admin_token=form.get("remove_admin_token") == "1",
        remove_superadmin_token=form.get("remove_superadmin_token") == "1",
    )
    return redirect_with_msg("/servers", msg=t(locale, "msg.server_updated", name=name))


@router.post("/servers/{server_id}/test")
async def server_test(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    srv = await state.repo.get_user_server(user.id, server_id)
    if not srv:
        raise ValidationError("Server not found")

    async def test(label: str, *, superadmin: bool) -> tuple[bool, str]:
        try:
            res = await state.aegis_client.test_connection(
                srv.base_url,
                decrypt_token(state, user, srv, superadmin=superadmin),
                tls_verify=srv.tls_verify,
                locale=locale,
                superadmin=superadmin,
            )
        except VaultError:
            return False, f"{label} · {t(locale, 'routers.token_unavailable')}"
        return res.ok, f"{label} · {res.message}"

    probes = []
    if srv.admin_token_enc is not None:
        probes.append(test("Admin Token", superadmin=False))
    if srv.superadmin_token_enc is not None:
        probes.append(test("Superadmin Token", superadmin=True))
    results = await asyncio.gather(*probes)
    message = " | ".join(msg for _, msg in results)
    await state.repo.update_server_health(user.id, srv.id, message)
    if is_htmx(request):
        badges = [
            f'<div class="aw-badge {"aw-badge-ok" if ok else "aw-badge-err"} aw-badge-block">'
            f"{html.escape(msg)}</div>"
            for ok, msg in results
        ]
        return HTMLResponse("".join(badges), headers=toast_headers(message))
    return redirect_with_msg("/servers", msg=message)


@router.delete("/servers/{server_id}")
async def server_delete(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    await state.repo.delete_server(user.id, server_id)
    if is_htmx(request):
        return HTMLResponse("", headers=toast_headers(t(locale, "msg.server_deleted")))
    return redirect_with_msg("/servers", msg=t(locale, "msg.server_deleted"))


@router.get("/api/ui/servers/{server_id}/routers-json")
async def server_routers_json(server_id: str, request: Request) -> JSONResponse:
    state = get_webui_state(request)
    _, user = await require_auth(request, state)
    srv = await state.repo.get_user_server(user.id, server_id)
    if not srv or srv.admin_token_enc is None:
        return JSONResponse({"clients": []}, status_code=404)
    try:
        clients = await state.aegis_client.list_clients(
            srv.base_url, decrypt_token(state, user, srv), tls_verify=srv.tls_verify
        )
    except (UpstreamAegisError, EgressBlockedError, VaultError) as exc:
        # Distinguish "no routers" from "endpoint is broken"; the front-end can
        # surface the error instead of silently showing an empty datalist.
        return JSONResponse(
            {
                "clients": [],
                "error": {"code": getattr(exc, "code", "upstream_error"), "message": str(exc)},
            },
            status_code=200,
        )
    for client in clients:
        client.pop("etag", None)
    return JSONResponse({"clients": clients})


@router.get("/routers")
async def routers_page(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    servers = await state.repo.list_user_servers(user.id)
    r_map: dict[str, list[dict[str, Any]]] = {}
    e_map: dict[str, str] = {}

    async def _fetch_one(srv: AegisServerRecord) -> None:
        for superadmin, encrypted in (
            (True, srv.superadmin_token_enc),
            (False, srv.admin_token_enc),
        ):
            if encrypted is None:
                continue
            try:
                r_map[srv.id] = await state.aegis_client.list_clients(
                    srv.base_url,
                    decrypt_token(state, user, srv, superadmin=superadmin),
                    tls_verify=srv.tls_verify,
                    locale=locale,
                    superadmin=superadmin,
                )
                return
            except (UpstreamAegisError, EgressBlockedError, VaultError) as exc:
                e_map.setdefault(srv.id, str(exc))

    if servers:
        await asyncio.gather(*(_fetch_one(s) for s in servers))

    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "routers.title"),
        user=user,
        session=sess,
        active_nav="routers",
    )
    ctx.update(servers=servers, routers_by_server=r_map, errors_by_server=e_map)
    return TEMPLATES.TemplateResponse(request, "routers.html", ctx)


def router_mutation_error(
    request: Request,
    locale: str,
    exc: UpstreamAegisError | EgressBlockedError | ValidationError | VaultError,
) -> Response:
    if isinstance(exc, UpstreamAegisError):
        code = exc.upstream_code
        if code in {
            "client_already_exists",
            "client_has_active_tasks",
            "client_not_found",
            "client_changed",
            "client_etag_required",
            "server_changed",
        }:
            message = t(locale, f"routers.{code}")
        elif exc.status_code in {401, 403, 429, 503}:
            message = translate_upstream_error(
                exc.status_code,
                "unavailable",
                "",
                retry_after=exc.retry_after,
                locale=locale,
            )
        elif code == "invalid_request":
            message = t(locale, "routers.invalid_request")
        else:
            message = t(locale, "routers.mutation_failed")
    elif isinstance(exc, ValidationError):
        message = t(locale, "routers.invalid_request")
    elif isinstance(exc, VaultError):
        message = t(locale, "routers.token_unavailable")
    else:
        message = exc.message
    if is_htmx(request):
        status = exc.status_code if isinstance(exc, (UpstreamAegisError, ValidationError)) else 502
        return Response(status_code=status, headers=toast_headers(message))
    return redirect_with_msg("/routers", msg=message)


@router.post("/routers/{server_id}/create")
async def router_create(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    srv = await require_managed_server(state, user, server_id)
    locale = resolve_locale(request, state.config, user)
    try:
        if form.get("server_url") != srv.base_url:
            raise UpstreamAegisError(412, "server_changed", "Server URL has changed")
        cid = validate_client_id(form.get("client_id"))
        description = form.get("description", "")
        if len(description) > 256:
            raise ValidationError()
        psk = await state.aegis_client.create_client(
            srv.base_url,
            decrypt_token(state, user, srv, superadmin=True),
            client_id=cid,
            description=description,
            tls_verify=srv.tls_verify,
            locale=locale,
        )
    except (UpstreamAegisError, EgressBlockedError, ValidationError, VaultError) as exc:
        return router_mutation_error(request, locale, exc)
    return issued_value_response(
        request,
        locale=locale,
        title=f"{t(locale, 'routers.credentials')} · {srv.name}",
        value=f"server_url = {srv.base_url}\nclient_id = {cid}\npsk = {psk}",
        hint=t(locale, "routers.credentials_hint"),
        copy_label=t(locale, "routers.copy_configuration"),
        rows=6,
        refresh="routersChanged",
    )


@router.delete("/routers/{server_id}/{client_id}")
async def router_delete(server_id: str, client_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    srv = await require_managed_server(state, user, server_id)
    locale = resolve_locale(request, state.config, user)
    try:
        tags = request.headers.getlist("if-match")
        if len(tags) != 1:
            raise UpstreamAegisError(428, "client_etag_required", "Refresh the client list")
        await state.aegis_client.delete_client(
            srv.base_url,
            decrypt_token(state, user, srv, superadmin=True),
            client_id=client_id,
            etag=tags[0],
            tls_verify=srv.tls_verify,
            locale=locale,
        )
    except (UpstreamAegisError, EgressBlockedError, ValidationError, VaultError) as exc:
        return router_mutation_error(request, locale, exc)
    msg = t(locale, "routers.deleted", client_id=client_id)
    if is_htmx(request):
        return Response(status_code=204, headers=toast_headers(msg, refresh="routersChanged"))
    return redirect_with_msg("/routers", msg=msg)


@router.get("/tasks")
async def tasks_page(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    servers = [
        srv
        for srv in await state.repo.list_user_servers(user.id)
        if srv.admin_token_enc is not None
    ]
    sid = request.query_params.get("server_id")
    sel = (
        next((srv for srv in servers if srv.id == sid), None) if sid else next(iter(servers), None)
    )
    tasks_list: list[dict[str, Any]] = []
    next_cur: str | None = None
    err: str | None = None
    if sel:
        try:
            tasks_list, next_cur = await state.aegis_client.list_tasks(
                sel.base_url,
                decrypt_token(state, user, sel),
                client_id=request.query_params.get("client_id"),
                status=request.query_params.get("status"),
                cursor=request.query_params.get("cursor"),
                tls_verify=sel.tls_verify,
                locale=locale,
            )
        except (UpstreamAegisError, EgressBlockedError, VaultError) as exc:
            err = str(exc)
    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "tasks.title"),
        user=user,
        session=sess,
        active_nav="tasks",
    )
    ctx.update(
        servers=servers,
        selected_server=sel,
        upstream_tasks=tasks_list,
        next_cursor=next_cur,
        local_history=await state.repo.list_wake_history(user.id),
        upstream_error=err,
    )
    return TEMPLATES.TemplateResponse(request, "tasks.html", ctx)

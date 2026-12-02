"""Manage a Server's Admin Tokens using the connection owner's Superadmin Token."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from starlette.datastructures import FormData
from starlette.responses import Response

from aegiswol_webui.aegis_client.client import CLIENT_ETAG
from aegiswol_webui.aegis_client.validators import validate_client_id
from aegiswol_webui.db.repositories import AegisServerRecord, UserRecord
from aegiswol_webui.errors import ValidationError, VaultError, WebUIError
from aegiswol_webui.i18n import t
from aegiswol_webui.state import WebUIState, get_webui_state
from aegiswol_webui.web_helpers import (
    TEMPLATES,
    base_ctx,
    decrypt_token,
    is_htmx,
    issued_value_response,
    partial_ctx,
    redirect_with_msg,
    require_auth,
    require_csrf_form,
    require_managed_server,
    resolve_locale,
    toast_headers,
)

router = APIRouter(prefix="/servers/{server_id}/admin-tokens")


def mutation_result(
    request: Request, location: str, message: str, *, error: bool = False, refresh: bool = False
) -> Response:
    if not is_htmx(request):
        return redirect_with_msg(location, msg=message)
    headers = toast_headers(message)
    if refresh:
        headers["HX-Trigger-After-Swap"] = "adminTokensChanged"
    return Response(status_code=204 if error else 200, headers=headers)


async def require_token_form(
    request: Request, state: WebUIState, server_id: str
) -> tuple[UserRecord, AegisServerRecord, FormData]:
    _, user, form = await require_csrf_form(request, state)
    srv = await require_managed_server(state, user, server_id)
    if form.get("server_url") != srv.base_url:
        raise WebUIError(412, "server_changed", "Server URL has changed")
    return user, srv, form


def superadmin_token(
    state: WebUIState, user: UserRecord, srv: AegisServerRecord, locale: str
) -> str:
    try:
        return decrypt_token(state, user, srv, superadmin=True)
    except VaultError as exc:
        raise WebUIError(502, "token_unavailable", t(locale, "routers.token_unavailable")) from exc


def selected_clients(form: FormData) -> dict[str, str]:
    if form.get("selection") != "gateway-etags":
        raise ValidationError("Reload the gateway selection and try again")
    tags: dict[str, str] = {}
    for value in form.getlist("client_registration"):
        cid, _, tag = str(value).partition(":")
        cid = validate_client_id(cid)
        if not CLIENT_ETAG.fullmatch(tag) or cid in tags:
            raise ValidationError("Invalid gateway registration selection")
        tags[cid] = tag
    return tags


@router.get("")
async def admin_tokens_page(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    srv = await require_managed_server(state, user, server_id)
    locale = resolve_locale(request, state.config, user)
    tokens = await state.aegis_client.list_admin_tokens(
        srv.base_url, superadmin_token(state, user, srv, locale), tls_verify=srv.tls_verify, locale=locale
    )
    if is_htmx(request) and request.headers.get("HX-Target") == "token-list":
        ctx = partial_ctx(request, locale, session=sess)
        template = "partials/admin_token_list.html"
    else:
        ctx = await base_ctx(
            request, state, page_title=t(locale, "server_tokens.title"),
            user=user, session=sess, active_nav="servers",
        )
        template = "server_tokens.html"
    ctx.update(srv=srv, tokens=tokens, token_url=f"/servers/{srv.id}/admin-tokens")
    return TEMPLATES.TemplateResponse(request, template, ctx)


@router.get("/create")
@router.get("/{token_id}/clients")
async def admin_token_form(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    srv = await require_managed_server(state, user, server_id)
    locale = resolve_locale(request, state.config, user)
    token_url = f"/servers/{srv.id}/admin-tokens"
    token_id = request.path_params.get("token_id")
    credential = superadmin_token(state, user, srv, locale)
    editing = None
    if token_id:
        tokens = await state.aegis_client.list_admin_tokens(
            srv.base_url, credential, tls_verify=srv.tls_verify, locale=locale
        )
        editing = next((token for token in tokens if token["id"] == token_id), None)
        if editing is None:
            raise HTTPException(status_code=404)
    clients = await state.aegis_client.list_clients(
        srv.base_url, credential, tls_verify=srv.tls_verify, locale=locale, superadmin=True
    )
    submit_label = t(locale, "devices.save_btn" if editing else "server_tokens.create")
    title = f"{t(locale, 'server_tokens.edit')} · {editing['name']}" if editing else submit_label
    ctx = partial_ctx(request, locale, session=sess)
    ctx.update(
        srv=srv,
        clients=clients,
        editing=editing,
        title=title,
        action=f"{token_url}/{token_id}/clients" if editing else f"{token_url}/create",
        submit_label=submit_label,
    )
    return TEMPLATES.TemplateResponse(request, "partials/admin_token_form.html", ctx)


@router.post("/create")
@router.post("/{token_id}/rotate")
async def issue_admin_token(server_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    user, srv, form = await require_token_form(request, state, server_id)
    locale = resolve_locale(request, state.config, user)
    token_id = request.path_params.get("token_id")
    name = str(form.get("name", "")).strip()
    url = f"/servers/{srv.id}/admin-tokens"
    if token_id is None and not 1 <= len(name) <= 64:
        return mutation_result(request, url, t(locale, "server_tokens.name_required"), error=True)
    try:
        token = await state.aegis_client.issue_admin_token(
            srv.base_url,
            superadmin_token(state, user, srv, locale),
            tls_verify=srv.tls_verify,
            locale=locale,
            name=name,
            client_etags=selected_clients(form) if token_id is None else None,
            rotate_id=token_id,
        )
    except WebUIError as exc:
        return mutation_result(request, url, exc.message, error=True)
    return issued_value_response(
        request,
        locale=locale,
        title=t(locale, "server_tokens.issued"),
        value=token,
        hint=t(locale, "server_tokens.issued_hint"),
        copy_label=t(locale, "server_tokens.copy"),
        rows=3,
        refresh="adminTokensChanged",
    )


@router.post("/{token_id}/clients")
@router.post("/{token_id}/revoke")
async def update_admin_token(server_id: str, token_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    user, srv, form = await require_token_form(request, state, server_id)
    locale = resolve_locale(request, state.config, user)
    revoke = request.url.path.endswith("/revoke")
    url = f"/servers/{srv.id}/admin-tokens"
    try:
        await state.aegis_client.update_admin_token(
            srv.base_url,
            superadmin_token(state, user, srv, locale),
            token_id,
            tls_verify=srv.tls_verify,
            locale=locale,
            client_etags=None if revoke else selected_clients(form),
        )
    except WebUIError as exc:
        return mutation_result(request, url, exc.message, error=True)
    msg = t(locale, "server_tokens.revoked" if revoke else "server_tokens.updated")
    return mutation_result(request, url, msg, refresh=True)



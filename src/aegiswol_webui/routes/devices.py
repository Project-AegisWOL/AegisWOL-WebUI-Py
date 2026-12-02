"""Devices dashboard, wake dispatch, live task polling, and JSON import/export routes."""

from __future__ import annotations

import asyncio
import html
import json
import logging
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from aegiswol_webui.aegis_client.diagnostics import diagnose_task
from aegiswol_webui.aegis_client.validators import (
    ALLOWED_DEVICE_ICONS,
    normalize_mac,
    validate_broadcast_ipv4,
    validate_client_id,
    validate_port,
    validate_ttl_seconds,
)
from aegiswol_webui.db.connection import now_utc_ms
from aegiswol_webui.db.repositories import AegisServerRecord, UserRecord
from aegiswol_webui.errors import (
    EgressBlockedError,
    UpstreamAegisError,
    ValidationError,
    VaultError,
    WebUIError,
)
from aegiswol_webui.i18n import fmt_time, t
from aegiswol_webui.state import WebUIState, get_webui_state
from aegiswol_webui.web_helpers import (
    TEMPLATES,
    base_ctx,
    decrypt_token,
    dispatch_device_wake,
    is_htmx,
    partial_ctx,
    redirect_with_msg,
    require_auth,
    require_csrf,
    resolve_locale,
    toast_headers,
)

router = APIRouter()
logger = logging.getLogger(__name__)
ROUTER_PILL_TIMEOUT_SECONDS = 3.5


async def _fetch_router_pills(
    state: WebUIState,
    user: UserRecord,
    servers: list[AegisServerRecord],
    *,
    locale: str,
) -> list[dict[str, Any]]:
    """Fetch router online status pills concurrently with a tight timeout so slow endpoints never stall UI."""
    if not servers:
        return []
    pill_timeout = min(
        ROUTER_PILL_TIMEOUT_SECONDS, float(state.config.egress.request_timeout_seconds)
    )

    async def _one(srv: AegisServerRecord) -> list[dict[str, Any]]:
        try:
            clients = await state.aegis_client.list_clients(
                srv.base_url,
                decrypt_token(state, user, srv),
                tls_verify=srv.tls_verify,
                locale=locale,
                timeout_seconds=pill_timeout,
            )
            return [
                {
                    "server_id": srv.id,
                    "server_name": srv.name,
                    "client_id": c.get("client_id", ""),
                    "online": bool(c.get("online")),
                }
                for c in clients
            ]
        except (UpstreamAegisError, EgressBlockedError, VaultError):
            return []

    batches = await asyncio.gather(*(_one(s) for s in servers if s.admin_token_enc is not None))
    return [pill for batch in batches for pill in batch]


def _flag(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "on", "yes"}


def _device_form_fields(form: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise and validate the fields shared by device create, update, and import."""
    name = str(form.get("name") or "").strip()[:80]
    if not name:
        raise ValidationError("Device name required")
    icon = str(form.get("icon") or "computer").strip()
    return {
        "client_id": validate_client_id(str(form.get("client_id") or "")),
        "name": name,
        "icon": icon if icon in ALLOWED_DEVICE_ICONS else "computer",
        "mac": normalize_mac(str(form.get("mac") or "")),
        "broadcast_ipv4": validate_broadcast_ipv4(
            str(form.get("broadcast_ipv4") or "255.255.255.255")
        ),
        "port": validate_port(form.get("port", "9")),
        "ttl_seconds": validate_ttl_seconds(form.get("ttl_seconds"), default=None),
        "group_name": str(form.get("group_name") or "").strip()[:48],
        "notes": str(form.get("notes") or "").strip()[:200],
        "is_favorite": _flag(form.get("is_favorite")),
    }


async def _load_devices_grid_data(
    state: WebUIState,
    user: UserRecord,
    *,
    server_id: str | None,
    group_name: str | None,
    favorites_only: bool,
    search_query: str,
) -> dict[str, Any]:
    servers = await state.repo.list_user_servers(user.id)
    devices = await state.repo.list_user_devices(
        user.id,
        server_id=server_id,
        group_name=group_name,
        favorites_only=favorites_only,
        search_query=search_query,
    )
    return {
        "devices": devices,
        "devices_json": {d.id: asdict(d) for d in devices},
        "server_map": {s.id: s for s in servers},
        "servers": [srv for srv in servers if srv.admin_token_enc is not None],
        "selected_server_id": server_id,
        "selected_group": group_name,
        "favorites_only": favorites_only,
        "search_query": search_query,
    }


async def _render_devices_grid(
    request: Request,
    state: WebUIState,
    user: UserRecord,
    *,
    server_id: str | None,
    group_name: str | None,
    favorites_only: bool,
    search_query: str,
) -> Response:
    locale = resolve_locale(request, state.config, user)
    ctx = partial_ctx(request, locale)
    ctx.update(
        await _load_devices_grid_data(
            state,
            user,
            server_id=server_id,
            group_name=group_name,
            favorites_only=favorites_only,
            search_query=search_query,
        )
    )
    return TEMPLATES.TemplateResponse(request, "partials/devices_grid.html", ctx)


@router.get("/")
async def devices_page(request: Request) -> Response:
    state = get_webui_state(request)
    if await state.repo.count_users() == 0:
        return redirect_with_msg("/setup")
    sess, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    sid = request.query_params.get("server_id") or None
    grp = request.query_params.get("group") or None
    fav = request.query_params.get("favorites") == "1"
    q = request.query_params.get("q") or ""

    grid_data = await _load_devices_grid_data(
        state, user, server_id=sid, group_name=grp, favorites_only=fav, search_query=q
    )
    groups = await state.repo.list_user_device_groups(user.id)

    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "devices.title"),
        user=user,
        session=sess,
        active_nav="devices",
    )
    ctx.update(grid_data, groups=groups, allowed_icons=sorted(ALLOWED_DEVICE_ICONS))
    return TEMPLATES.TemplateResponse(request, "devices.html", ctx)


@router.get("/ui/router-pills")
async def router_pills_partial(request: Request) -> Response:
    state = get_webui_state(request)
    _, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    servers = await state.repo.list_user_servers(user.id)
    pills = await _fetch_router_pills(state, user, servers, locale=locale)
    ctx = partial_ctx(request, locale)
    ctx["router_pills"] = pills
    return TEMPLATES.TemplateResponse(request, "partials/router_pills.html", ctx)


@router.get("/ui/devices-grid")
async def devices_grid_partial(request: Request) -> Response:
    state = get_webui_state(request)
    _, user = await require_auth(request, state)
    return await _render_devices_grid(
        request,
        state,
        user,
        server_id=request.query_params.get("server_id") or None,
        group_name=request.query_params.get("group") or None,
        favorites_only=request.query_params.get("favorites") == "1",
        search_query=request.query_params.get("q") or "",
    )


async def _devices_mutation_response(
    request: Request,
    state: WebUIState,
    user: UserRecord,
    form: Mapping[str, str],
    msg: str,
) -> Response:
    if is_htmx(request):
        resp = await _render_devices_grid(
            request,
            state,
            user,
            server_id=form.get("filter_server") or None,
            group_name=form.get("filter_group") or None,
            favorites_only=form.get("filter_favorites") == "1",
            search_query=form.get("filter_q") or "",
        )
        resp.headers.update(toast_headers(msg))
        return resp
    return redirect_with_msg("/", msg=msg)


@router.post("/devices/create")
async def device_create(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    srv = await state.repo.get_user_server(user.id, (form.get("server_id") or "").strip())
    if srv is None or srv.admin_token_enc is None:
        raise ValidationError("Server with Admin Token required")
    dev = await state.repo.create_device(
        user_id=user.id, server_id=srv.id, **_device_form_fields(form)
    )
    return await _devices_mutation_response(
        request, state, user, form, t(locale, "msg.device_saved", name=dev.name, mac=dev.mac)
    )


@router.post("/devices/update")
async def device_update(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    dev = await state.repo.get_user_device(user.id, (form.get("device_id") or "").strip())
    srv = await state.repo.get_user_server(user.id, (form.get("server_id") or "").strip())
    if dev is None or srv is None or srv.admin_token_enc is None:
        raise ValidationError("Device and Server with Admin Token required")

    fields = _device_form_fields(form)
    wake_changed = any(
        getattr(dev, key) != value
        for key, value in {
            **fields,
            "server_id": srv.id,
        }.items()
        if key in {"server_id", "client_id", "mac", "broadcast_ipv4", "port", "ttl_seconds"}
    )
    updated = await state.repo.update_device(
        user.id, dev.id, server_id=srv.id, **fields, clear_task=wake_changed
    )
    assert updated is not None
    return await _devices_mutation_response(
        request,
        state,
        user,
        form,
        t(locale, "msg.device_updated", name=updated.name, mac=updated.mac),
    )


@router.post("/devices/{device_id}/favorite")
async def device_favorite(device_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    dev = await state.repo.toggle_device_favorite(user.id, device_id)
    if is_htmx(request) and dev is not None:
        srv = await state.repo.get_user_server(user.id, dev.server_id)
        ctx = partial_ctx(request, resolve_locale(request, state.config, user))
        ctx.update(
            d=dev,
            devices_json={dev.id: asdict(dev)},
            server_name=srv.name if srv else dev.server_id,
        )
        return TEMPLATES.TemplateResponse(request, "partials/device_card.html", ctx)
    return redirect_with_msg("/")


@router.delete("/devices/{device_id}")
async def device_delete(device_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    await state.repo.delete_device(user.id, device_id)
    if is_htmx(request):
        return HTMLResponse("", headers=toast_headers(t(locale, "msg.device_deleted")))
    return redirect_with_msg("/", msg=t(locale, "msg.device_deleted"))


@router.post("/devices/{device_id}/wake")
async def device_wake(device_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    dev = await state.repo.get_user_device(user.id, device_id)
    srv = await state.repo.get_user_server(user.id, dev.server_id) if dev else None
    if not dev or not srv or srv.admin_token_enc is None:
        raise ValidationError("Device and Server with Admin Token required")
    try:
        task = await dispatch_device_wake(state, user, dev, srv, locale=locale)
    except (VaultError, UpstreamAegisError, EgressBlockedError) as exc:
        logger.warning("Wake dispatch failed for device %s: %s", dev.id, exc)
        raise WebUIError(502, "wake_failed", str(exc) or "Wake request failed") from exc
    msg = t(locale, "msg.wake_sent", name=dev.name, mac=dev.mac)
    if is_htmx(request):
        ctx = partial_ctx(request, locale)
        ctx.update(server_id=srv.id, task=task, diag=diagnose_task(task, locale=locale))
        body = TEMPLATES.get_template("partials/task_status.html").render(ctx)
        woken_ts = html.escape(fmt_time(now_utc_ms()))
        oob = f'<span id="last-woken-{html.escape(dev.id)}" class="mono" hx-swap-oob="outerHTML">{woken_ts}</span>'
        return HTMLResponse(body + oob, headers=toast_headers(msg))
    return redirect_with_msg("/", msg=msg)


@router.post("/devices/batch-wake")
async def devices_batch_wake(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    grp = (form.get("group_name") or "").strip()
    devices = await state.repo.list_user_devices(user.id, group_name=grp) if grp else []
    smap = {s.id: s for s in await state.repo.list_user_servers(user.id)}

    async def _wake_one(d: Any) -> bool:
        srv = smap.get(d.server_id)
        if not srv:
            logger.warning("Batch wake: device %s references missing server %s", d.id, d.server_id)
            return False
        try:
            await dispatch_device_wake(state, user, d, srv, locale=locale)
            return True
        except Exception as exc:
            # Keep the user-facing message compact, but never lose the reason.
            logger.warning("Batch wake failed for device %s: %s", d.id, exc)
            return False

    res = await asyncio.gather(*(_wake_one(d) for d in devices))
    ok_cnt = sum(1 for r in res if r)
    msg = t(locale, "msg.batch_wake_result", group=grp, ok=ok_cnt, fail=len(res) - ok_cnt)
    if is_htmx(request):
        return Response(status_code=204, headers=toast_headers(msg))
    return redirect_with_msg("/", msg=msg)


@router.post("/devices/quick-wake")
async def devices_quick_wake(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    srv = await state.repo.get_user_server(user.id, (form.get("server_id") or "").strip())
    if not srv or srv.admin_token_enc is None:
        raise ValidationError("Server with Admin Token required")
    cid, mac = validate_client_id(form.get("client_id", "")), normalize_mac(form.get("mac", ""))
    bcast, port = (
        validate_broadcast_ipv4(form.get("broadcast_ipv4", "255.255.255.255")),
        validate_port(form.get("port", "9")),
    )
    try:
        task, _, idem = await state.aegis_client.create_wake_task(
            srv.base_url,
            decrypt_token(state, user, srv),
            client_id=cid,
            mac=mac,
            broadcast_ipv4=bcast,
            port=port,
            ttl_seconds=srv.default_ttl_seconds,
            tls_verify=srv.tls_verify,
            locale=locale,
        )
    except (VaultError, UpstreamAegisError, EgressBlockedError) as exc:
        logger.warning("Quick wake failed for server %s: %s", srv.id, exc)
        raise WebUIError(502, "wake_failed", str(exc) or "Wake request failed") from exc
    await state.repo.record_wake_history(
        user_id=user.id,
        server_id=srv.id,
        device_id=None,
        device_name=f"{t(locale, 'tasks.adhoc')} ({mac})",
        task_id=str(task.get("task_id") or ""),
        idempotency_key=idem,
        client_id=cid,
        mac=mac,
        broadcast_ipv4=bcast,
        port=port,
        ttl_seconds=srv.default_ttl_seconds,
        status=str(task.get("status") or "PENDING"),
    )
    msg = t(locale, "msg.quick_wake_sent", mac=mac)
    if is_htmx(request):
        return Response(status_code=204, headers=toast_headers(msg))
    return redirect_with_msg("/tasks", msg=msg)


@router.get("/ui/tasks/{server_id}/{task_id}/poll")
async def poll_task_widget(server_id: str, task_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    srv = await state.repo.get_user_server(user.id, server_id)
    if not srv or srv.admin_token_enc is None:
        return Response(status_code=404)
    ctx = partial_ctx(request, locale)
    try:
        task = await state.aegis_client.get_task(
            srv.base_url,
            decrypt_token(state, user, srv),
            task_id,
            tls_verify=srv.tls_verify,
            locale=locale,
        )
    except (UpstreamAegisError, EgressBlockedError, VaultError) as exc:
        # Return a non-polling status widget so htmx stops polling; keep the real
        # error visible and never masquerade it as a task-expiry situation.
        error_msg = str(exc)
        stopped_task = {
            "task_id": task_id,
            "status": "UNKNOWN",
            "attempt_count": 0,
            "poll_error": error_msg,
        }
        ctx.update(
            server_id=srv.id,
            task=stopped_task,
            diag=diagnose_task(stopped_task, locale=locale),
            poll_error=error_msg,
        )
        return TEMPLATES.TemplateResponse(request, "partials/task_status.html", ctx)

    st = str(task.get("status") or "PENDING")
    await state.repo.update_device_task_status(user.id, task_id, st)
    await state.repo.update_wake_history_status(
        user.id, srv.id, task_id, st, task.get("last_failure_code")
    )
    ctx.update(server_id=srv.id, task=task, diag=diagnose_task(task, locale=locale))
    return TEMPLATES.TemplateResponse(request, "partials/task_status.html", ctx)


@router.get("/devices/export.json")
async def devices_export(request: Request) -> JSONResponse:
    state = get_webui_state(request)
    _, user = await require_auth(request, state)
    devs = await state.repo.list_user_devices(user.id)
    return JSONResponse(
        {
            "schema": "aegiswol-webui-devices-v1",
            "devices": [
                {
                    k: getattr(d, k)
                    for k in (
                        "name",
                        "client_id",
                        "mac",
                        "broadcast_ipv4",
                        "port",
                        "ttl_seconds",
                        "group_name",
                        "icon",
                        "notes",
                        "is_favorite",
                    )
                }
                for d in devs
            ],
        },
        headers={"Content-Disposition": 'attachment; filename="aegiswol-devices.json"'},
    )


@router.post("/devices/import")
async def devices_import(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    srv = await state.repo.get_user_server(user.id, (form.get("server_id") or "").strip())
    if not srv or srv.admin_token_enc is None:
        raise ValidationError("Server with Admin Token required")
    try:
        parsed = json.loads(form.get("json_payload") or "{}")
    except json.JSONDecodeError as exc:
        raise ValidationError(t(locale, "msg.invalid_json")) from exc
    items = parsed.get("devices") if isinstance(parsed, dict) else parsed
    if not isinstance(items, list) or len(items) > 200:
        raise ValidationError("Invalid devices array")

    # Validate every entry upfront so malformed input never leaves a half-imported set
    validated: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or not str(item.get("name") or "").strip():
            continue
        validated.append(_device_form_fields(item))

    for rec in validated:
        await state.repo.create_device(user_id=user.id, server_id=srv.id, **rec)
    return redirect_with_msg("/", msg=t(locale, "msg.devices_imported", count=len(validated)))

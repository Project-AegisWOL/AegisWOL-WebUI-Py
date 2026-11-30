"""Administrator panel routes: palette, registration policy, invites, users, and CAPTCHA."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request, Response

from aegiswol_webui.auth.captcha import (
    reset_captcha_config_in_db,
    save_captcha_config_to_db,
)
from aegiswol_webui.auth.captcha_presets import CAPTCHA_PRESETS
from aegiswol_webui.config import VALID_PALETTES, VALID_REG_MODES, validate_footer_url
from aegiswol_webui.errors import ConfigError, ValidationError
from aegiswol_webui.i18n import t
from aegiswol_webui.state import get_webui_state
from aegiswol_webui.web_helpers import (
    FOOTER_SETTING_KEY,
    PALETTE_SWATCHES,
    TEMPLATES,
    base_ctx,
    invalidate_cached_captcha,
    is_htmx,
    issued_value_response,
    load_effective_footer,
    redirect_with_msg,
    require_admin_auth,
    require_admin_csrf,
    require_admin_csrf_form,
    resolve_locale,
    toast_headers,
)

router = APIRouter()


@router.get("/admin")
async def admin_page(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_admin_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "admin.title"),
        user=user,
        session=sess,
        active_nav="admin",
    )
    _, footer_links, footer_source = await load_effective_footer(state)
    ctx.update(
        registration_mode=await state.repo.get_setting(
            "registration_mode", state.config.auth.registration_mode
        ),
        invites=await state.repo.list_invite_codes(),
        all_users=await state.repo.list_users(),
        palette_swatches=PALETTE_SWATCHES,
        footer_links_text="\n".join(f"{lnk.label} | {lnk.url}" for lnk in footer_links),
        footer_source=footer_source,
        captcha_presets={
            k: {
                **{
                    name: value
                    for name, value in v.items()
                    if name not in {"required", "diagnostic_codes"}
                },
                "csp_origins": "\n".join(v["csp_origins"]),
                "widget_options": json.dumps(v["widget_options"], ensure_ascii=True),
                "verify_options": json.dumps(v["verify_options"], ensure_ascii=True),
            }
            for k, v in CAPTCHA_PRESETS.items()
        },
        captcha_scope_list=("login", "register", "oauth_login", "setup", "password_change"),
    )
    return TEMPLATES.TemplateResponse(request, "admin.html", ctx)


@router.post("/admin/captcha")
async def admin_captcha_save(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, raw_form = await require_admin_csrf_form(request, state)
    locale = resolve_locale(request, state.config, user)

    def _opt(name: str) -> str | None:
        val = raw_form.get(name)
        return None if val is None else str(val)

    payload: dict[str, Any] = {
        "enabled": _opt("enabled") == "1",
        "provider": _opt("provider") or "custom",
        "scopes": [str(v) for v in raw_form.getlist("scopes")],
        "site_key": _opt("site_key") or "",
        "api_endpoint": _opt("api_endpoint") or "",
        "widget_theme": _opt("widget_theme") or "auto",
        "script_url": _opt("script_url"),
        "widget_html": _opt("widget_html"),
        "widget_options": _opt("widget_options"),
        "token_field": _opt("token_field"),
        "verify_url": _opt("verify_url"),
        "verify_format": _opt("verify_format"),
        "verify_options": _opt("verify_options"),
        "csp_origins": _opt("csp_origins"),
    }
    try:
        # enabled=True with zero scopes silently disables every check.
        if payload["enabled"] and not payload["scopes"]:
            raise ValidationError(t(locale, "msg.captcha_scopes_required"))
        await save_captcha_config_to_db(
            state.repo,
            state.vault,
            state.config.auth.captcha,
            payload,
            new_secret_key=_opt("secret_key") or "",
            clear_db_secret=_opt("clear_secret") == "1",
        )
    except ValidationError as exc:
        if is_htmx(request):
            raise
        return redirect_with_msg("/admin", msg=exc.message)
    invalidate_cached_captcha(request)
    return redirect_with_msg("/admin", msg=t(locale, "msg.captcha_saved"))


@router.post("/admin/captcha/reset")
async def admin_captcha_reset(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_admin_csrf(request, state)
    await reset_captcha_config_in_db(state.repo)
    invalidate_cached_captcha(request)
    return redirect_with_msg(
        "/admin", msg=t(resolve_locale(request, state.config, user), "msg.captcha_reset")
    )


@router.post("/admin/palette")
async def admin_palette(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_admin_csrf(request, state)
    pal = (form.get("ui_palette") or "").strip()
    if pal not in VALID_PALETTES:
        raise ValidationError("Invalid palette")
    await state.repo.set_setting("ui_palette", pal)
    return redirect_with_msg(
        "/admin", msg=t(resolve_locale(request, state.config, user), "msg.palette_updated")
    )


@router.post("/admin/footer")
async def admin_footer_save(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_admin_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    footer_text = (form.get("footer_text") or "").strip()[:240]
    raw_lines = (form.get("footer_links") or "").splitlines()
    links: list[dict[str, str]] = []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if "|" not in stripped:
            raise ValidationError("Each footer link line must use 'Label | URL' format")
        label_part, url_part = stripped.split("|", 1)
        label = label_part.strip()[:64]
        if not label:
            raise ValidationError("Footer link label cannot be empty")
        try:
            url = validate_footer_url(url_part)
        except ConfigError as exc:
            raise ValidationError(str(exc)) from exc
        links.append({"label": label, "url": url})
        if len(links) > 12:
            raise ValidationError("At most 12 footer links are allowed")
    await state.repo.set_setting(
        FOOTER_SETTING_KEY,
        json.dumps({"text": footer_text, "links": links}, ensure_ascii=True),
    )
    return redirect_with_msg("/admin", msg=t(locale, "msg.footer_saved"))


@router.post("/admin/footer/reset")
async def admin_footer_reset(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_admin_csrf(request, state)
    await state.repo.delete_setting(FOOTER_SETTING_KEY)
    return redirect_with_msg(
        "/admin", msg=t(resolve_locale(request, state.config, user), "msg.footer_reset")
    )


@router.post("/admin/registration-mode")
async def admin_reg_mode(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_admin_csrf(request, state)
    mode = (form.get("registration_mode") or "").strip()
    if mode not in VALID_REG_MODES:
        raise ValidationError("Invalid registration_mode")
    await state.repo.set_setting("registration_mode", mode)
    msg = t(resolve_locale(request, state.config, user), "msg.policy_updated")
    if is_htmx(request):
        return Response(status_code=204, headers=toast_headers(msg))
    return redirect_with_msg("/admin", msg=msg)


@router.post("/admin/invites/create")
async def admin_invite_create(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user, form = await require_admin_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    try:
        max_uses = max(1, min(100, int((form.get("max_uses") or "1").strip())))
        ttl_hours = max(1, min(720, int((form.get("ttl_hours") or "72").strip())))
    except ValueError as exc:
        raise ValidationError(t(locale, "msg.invalid_number")) from exc

    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "admin.invite_created"),
        user=user,
        session=sess,
        active_nav="admin",
    )
    # Issuing a code leaves the registration policy under its own form.
    raw_code, _ = await state.repo.create_invite_code(
        created_by_user_id=user.id,
        max_uses=max_uses,
        ttl_hours=ttl_hours,
        note=(form.get("note") or "").strip()[:80],
    )
    return issued_value_response(
        request,
        ctx,
        value=raw_code,
        hint=t(locale, "admin.invite_result_hint"),
        copy_label=t(locale, "admin.copy_invite"),
        rows=2,
        back_url="/admin",
        back_label=t(locale, "admin.back"),
    )


@router.post("/admin/invites/{invite_id}/revoke")
async def admin_invite_revoke(invite_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_admin_csrf(request, state)
    await state.repo.revoke_invite_code(invite_id)
    return redirect_with_msg(
        "/admin", msg=t(resolve_locale(request, state.config, user), "msg.invite_revoked")
    )


@router.post("/admin/users/{target_uid}/toggle-active")
async def admin_toggle_user(target_uid: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_admin_csrf(request, state)
    target = await state.repo.get_user_by_id(target_uid)
    if target and target.id != user.id:
        if target.is_active and target.role == "admin":
            other_admins = [
                u
                for u in await state.repo.list_users()
                if u.role == "admin" and u.is_active and u.id != target.id
            ]
            if not other_admins:
                return redirect_with_msg(
                    "/admin",
                    msg=t(
                        resolve_locale(request, state.config, user),
                        "msg.last_admin_protected",
                    ),
                )
        await state.repo.set_user_active(target.id, not target.is_active)
        return redirect_with_msg(
            "/admin",
            msg=t(
                resolve_locale(request, state.config, user),
                "msg.user_toggled",
                username=target.username,
            ),
        )
    return redirect_with_msg("/admin")

"""User profile, theme, password, and active session management routes."""

from __future__ import annotations

import asyncio
import json
import logging
import re

import aiosqlite
from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse

from aegiswol_webui.auth.sessions import LOCALE_COOKIE_NAME, clear_session_cookie
from aegiswol_webui.config import VALID_LOCALES, VALID_THEMES
from aegiswol_webui.errors import ValidationError
from aegiswol_webui.i18n import t
from aegiswol_webui.state import get_webui_state
from aegiswol_webui.web_helpers import (
    TEMPLATES,
    base_ctx,
    is_htmx,
    redirect_with_msg,
    require_auth,
    require_csrf,
    resolve_locale,
    toast_headers,
    verify_captcha_scope,
)

router = APIRouter()
logger = logging.getLogger(__name__)

THEME_CYCLE = {"system": "dark", "dark": "light", "light": "system"}
THEME_ICONS = {"system": "brightness_6", "dark": "brightness_2", "light": "wb_sunny"}
_BASIC_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _safe_return_to(value: str) -> str:
    safe = (
        value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)
    )
    return value if safe else "/"


@router.get("/settings")
async def settings_page(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user = await require_auth(request, state)
    locale = resolve_locale(request, state.config, user)
    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, "settings.title"),
        user=user,
        session=sess,
        active_nav="settings",
    )
    ctx.update(
        active_locale=locale,
        oauth_identities=await state.repo.list_user_oauth_identities(user.id),
        sessions=await state.repo.list_active_user_sessions(user.id),
        current_session_id=sess.id,
        servers=await state.repo.list_user_servers(user.id),
        github_enabled=state.config.auth.github_oauth.enabled,
        min_pw_len=state.config.auth.min_password_length,
    )
    return TEMPLATES.TemplateResponse(request, "settings.html", ctx)


@router.post("/settings/profile")
async def settings_profile(request: Request) -> Response:
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    raw_theme = form.get("theme_preference") or "system"
    raw_locale = form.get("locale_preference") or "zh-CN"
    safe_theme = raw_theme if raw_theme in VALID_THEMES else "system"
    safe_locale = raw_locale if raw_locale in VALID_LOCALES else "zh-CN"
    raw_email = (form.get("email") or "").strip().lower()
    if raw_email:
        if len(raw_email) > 128 or not _BASIC_EMAIL_RE.match(raw_email):
            return redirect_with_msg("/settings", msg=t(safe_locale, "msg.invalid_email"))
        if await state.repo.is_email_taken(raw_email, exclude_user_id=user.id):
            return redirect_with_msg("/settings", msg=t(safe_locale, "msg.email_taken"))
    clean_email: str | None = raw_email or None
    try:
        await state.repo.update_user_profile(
            user.id,
            display_name=(form.get("display_name") or user.username).strip()[:64],
            email=clean_email,
            theme_preference=safe_theme,
            locale_preference=safe_locale,
        )
    except aiosqlite.IntegrityError as exc:
        logger.warning("Profile update integrity error for user %s: %s", user.id, exc)
        if "users.email" in str(exc):
            return redirect_with_msg("/settings", msg=t(safe_locale, "msg.email_taken"))
        return redirect_with_msg("/settings", msg=t(safe_locale, "msg.profile_save_failed"))

    resp = redirect_with_msg("/settings", msg=t(safe_locale, "msg.profile_saved"))
    resp.set_cookie(
        LOCALE_COOKIE_NAME,
        safe_locale,
        max_age=365 * 86400,
        httponly=True,
        secure=state.config.security.secure_cookies,
        samesite="lax",
    )
    return resp


@router.post("/settings/quick-theme")
async def settings_quick_theme(request: Request) -> Response:
    """Cycle the user's colour mode without overwriting other profile columns."""
    state = get_webui_state(request)
    _, user, form = await require_csrf(request, state)
    current = user.theme_preference if user.theme_preference in VALID_THEMES else "system"
    next_mode = THEME_CYCLE[current]
    await state.repo.update_user_theme(user.id, next_mode)
    if is_htmx(request):
        locale = resolve_locale(request, state.config, user)
        payload = {
            "aw-theme-changed": {
                "mode": next_mode,
                "icon": THEME_ICONS[next_mode],
                "title": t(locale, f"appbar.theme.{next_mode}"),
            }
        }
        return Response(
            status_code=204, headers={"HX-Trigger": json.dumps(payload, ensure_ascii=True)}
        )
    return redirect_with_msg(_safe_return_to(form.get("return_to") or "/"))


@router.post("/settings/password")
async def settings_password(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user, form = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    try:
        await verify_captcha_scope(
            request, state, scope="password_change", params=form, locale=locale
        )
    except ValidationError as exc:
        return redirect_with_msg("/settings", msg=exc.message)
    if user.password_hash and not await asyncio.to_thread(
        state.password_hasher.verify_password,
        form.get("current_password") or "",
        user.password_hash,
    ):
        return redirect_with_msg("/settings", msg=t(locale, "msg.wrong_current_pw"))
    new_pw = form.get("new_password") or ""
    if len(new_pw) < state.config.auth.min_password_length:
        return redirect_with_msg(
            "/settings",
            msg=t(locale, "auth.password_min_hint", min_len=state.config.auth.min_password_length),
        )
    # Both Argon2id operations are CPU-bound; offload them so a password change
    # cannot freeze the single-worker event loop for hundreds of milliseconds.
    new_hash = await asyncio.to_thread(state.password_hasher.hash_password, new_pw)
    await state.repo.update_user_password(user.id, new_hash)
    await state.repo.revoke_all_user_sessions(user.id, except_session_id=sess.id)
    return redirect_with_msg("/settings", msg=t(locale, "msg.password_updated"))


@router.post("/settings/sessions/{target_sid}/revoke")
async def settings_revoke_session(target_sid: str, request: Request) -> Response:
    state = get_webui_state(request)
    sess, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    await state.repo.revoke_session(target_sid, user_id=user.id)
    if target_sid == sess.id:
        resp: Response = (
            Response(status_code=204, headers={"HX-Redirect": "/login"})
            if is_htmx(request)
            else redirect_with_msg("/login", msg=t(locale, "msg.signed_out"))
        )
        clear_session_cookie(resp, secure=state.config.security.secure_cookies)
        return resp
    if is_htmx(request):
        return HTMLResponse("", headers=toast_headers(t(locale, "msg.session_revoked")))
    return redirect_with_msg("/settings", msg=t(locale, "msg.session_revoked"))


@router.post("/settings/sessions/revoke-others")
async def settings_revoke_others(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user, _ = await require_csrf(request, state)
    locale = resolve_locale(request, state.config, user)
    cnt = await state.repo.revoke_all_user_sessions(user.id, except_session_id=sess.id)
    return redirect_with_msg("/settings", msg=t(locale, "msg.other_sessions_revoked", count=cnt))

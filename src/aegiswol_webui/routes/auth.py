"""Authentication, initial setup, registration, logout, and GitHub OAuth2 routes."""

from __future__ import annotations

import asyncio
import os
import re
from typing import Any

import aiosqlite
from fastapi import APIRouter, Request, Response
from fastapi.responses import RedirectResponse

from aegiswol_webui.aegis_client.validators import validate_username
from aegiswol_webui.auth.oauth import (
    build_github_authorize_url,
    exchange_github_code_for_profile,
    generate_pkce_pair,
)
from aegiswol_webui.auth.sessions import (
    ANON_CSRF_COOKIE_NAME,
    ANON_CSRF_FORM_FIELD,
    authenticate_request_cookie,
    clear_session_cookie,
    generate_opaque_token,
    issue_anon_csrf_cookie,
    resolve_client_ip,
    verify_anon_csrf,
    verify_same_origin,
)
from aegiswol_webui.errors import ForbiddenError, RateLimitedError, ValidationError, WebUIError
from aegiswol_webui.i18n import t
from aegiswol_webui.state import WebUIState, get_webui_state
from aegiswol_webui.web_helpers import (
    TEMPLATES,
    base_ctx,
    form_dict,
    is_htmx,
    issue_session_and_redirect,
    redirect_with_msg,
    require_auth,
    require_csrf,
    resolve_locale,
    verify_captcha_scope,
)

router = APIRouter()
_SAFE_GH_USER_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_GITHUB_LOGIN_URL = "/login?via=github"
_GITHUB_REGISTER_URL = "/register?via=github"


async def _render_auth_page(
    request: Request,
    state: WebUIState,
    *,
    mode: str,
    locale: str,
    status_code: int = 200,
    flash_msg: str | None = None,
    reg_mode: str | None = None,
) -> Response:
    title_key = {
        "setup": "auth.setup_title",
        "login": "auth.login_title",
        "register": "auth.register_title",
    }[mode]
    ctx = await base_ctx(
        request,
        state,
        page_title=t(locale, title_key),
        flash_msg=flash_msg,
    )
    extra: dict[str, Any] = {
        "mode": mode,
        "allow_local_password": state.config.auth.allow_local_password,
        "use_github": False,
    }
    if mode == "setup":
        extra["subtitle"] = t(locale, "auth.setup_subtitle")
        extra["min_pw_len"] = state.config.auth.min_password_length
    else:
        eff_reg = reg_mode or await state.repo.get_setting(
            "registration_mode", state.config.auth.registration_mode
        )
        extra["registration_mode"] = eff_reg
        github_enabled = state.config.auth.github_oauth.enabled
        extra["github_enabled"] = github_enabled
        extra["github_auth_url"] = _GITHUB_LOGIN_URL if mode == "login" else _GITHUB_REGISTER_URL
        extra["use_github"] = github_enabled and (
            not state.config.auth.allow_local_password
            or (request.method == "GET" and request.query_params.get("via") == "github")
        )
        if mode == "register":
            extra["min_pw_len"] = state.config.auth.min_password_length
    ctx.update(extra)
    anon_token = request.cookies.get(ANON_CSRF_COOKIE_NAME) or generate_opaque_token(24)
    ctx["anon_csrf_token"] = anon_token
    resp = TEMPLATES.TemplateResponse(request, "auth.html", ctx, status_code=status_code)
    # Only seed the cookie on GET so a validation-error re-render doesn't create a
    # cookie that the client's next POST cannot know about.
    if request.method == "GET":
        issue_anon_csrf_cookie(resp, secure=state.config.security.secure_cookies, token=anon_token)
    return resp


async def _allocate_github_username(
    state: WebUIState, raw_login: str, provider_user_id: str
) -> str:
    cleaned = _SAFE_GH_USER_RE.sub("_", raw_login.strip()).lstrip("_.-")[:32]
    if len(cleaned) < 2:
        cleaned = f"gh_{provider_user_id[-6:]}"
    if not await state.repo.get_user_by_username_or_email(cleaned):
        return cleaned
    suffix = f"_{provider_user_id[-4:]}"
    candidate = f"gh_{cleaned[: 32 - 3 - len(suffix)]}{suffix}"
    if not await state.repo.get_user_by_username_or_email(candidate):
        return candidate
    rand_suffix = f"_{os.urandom(3).hex()}"
    return f"gh_{cleaned[: 32 - 3 - len(rand_suffix)]}{rand_suffix}"


@router.get("/setup")
async def setup_get(request: Request) -> Response:
    state = get_webui_state(request)
    if await state.repo.count_users() > 0:
        return redirect_with_msg("/login")
    locale = resolve_locale(request, state.config)
    return await _render_auth_page(request, state, mode="setup", locale=locale)


@router.post("/setup")
async def setup_post(request: Request) -> Response:
    state = get_webui_state(request)
    if await state.repo.count_users() > 0:
        return redirect_with_msg("/login")
    verify_same_origin(
        request,
        state.config.server.public_base_url,
        allowed_origins=state.config.server.allowed_origins,
        require_header=state.config.security.require_origin_header,
    )
    form = await form_dict(request)
    verify_anon_csrf(request, form.get(ANON_CSRF_FORM_FIELD))
    locale = resolve_locale(request, state.config)
    try:
        await verify_captcha_scope(request, state, scope="setup", params=form, locale=locale)
        username = validate_username(form.get("username", ""))
        display_name = (form.get("display_name") or username).strip()[:64]
        email = (form.get("email") or "").strip() or None
        password = form.get("password") or ""
        if len(password) < state.config.auth.min_password_length:
            raise ValidationError(
                t(locale, "auth.password_min_hint", min_len=state.config.auth.min_password_length)
            )
    except ValidationError as exc:
        return await _render_auth_page(
            request, state, mode="setup", locale=locale, status_code=400, flash_msg=exc.message
        )

    try:
        user = await state.repo.create_user(
            username=username,
            display_name=display_name,
            password_hash=await asyncio.to_thread(state.password_hasher.hash_password, password),
            role="admin",
            email=email,
            locale_preference=locale,
            theme_preference="system",
        )
    except aiosqlite.IntegrityError:
        return await _render_auth_page(
            request,
            state,
            mode="setup",
            locale=locale,
            status_code=400,
            flash_msg="Username or email already exists",
        )

    await state.repo.set_setting("registration_mode", "closed")
    return await issue_session_and_redirect(
        request, state, user_id=user.id, redirect_to="/servers", msg=t(locale, "msg.setup_done")
    )


@router.get("/login")
async def login_get(request: Request) -> Response:
    state = get_webui_state(request)
    if await state.repo.count_users() == 0:
        return redirect_with_msg("/setup")
    if await authenticate_request_cookie(request, state.repo) is not None:
        return redirect_with_msg("/")
    locale = resolve_locale(request, state.config)
    return await _render_auth_page(request, state, mode="login", locale=locale)


@router.post("/login")
async def login_post(request: Request) -> Response:
    state = get_webui_state(request)
    verify_same_origin(
        request,
        state.config.server.public_base_url,
        allowed_origins=state.config.server.allowed_origins,
        require_header=state.config.security.require_origin_header,
    )
    client_ip = resolve_client_ip(request, state.config.trusted_proxy_networks)
    ok_ip, retry_ip = state.login_ip_limiter.check(client_ip)
    if not ok_ip:
        raise RateLimitedError(retry_ip)
    form = await form_dict(request)
    verify_anon_csrf(request, form.get(ANON_CSRF_FORM_FIELD))
    if not state.config.auth.allow_local_password:
        raise ForbiddenError(
            "Local password authentication is disabled; use a configured sign-in method"
        )
    identifier, password = (form.get("identifier") or "").strip(), form.get("password") or ""
    locale = resolve_locale(request, state.config)
    try:
        await verify_captcha_scope(request, state, scope="login", params=form, locale=locale)
    except ValidationError as exc:
        return await _render_auth_page(
            request, state, mode="login", locale=locale, status_code=400, flash_msg=exc.message
        )
    if identifier:
        ok_u, retry_u = state.login_user_limiter.check(identifier.lower())
        if not ok_u:
            raise RateLimitedError(retry_u)
    user = await state.repo.get_user_by_username_or_email(identifier) if identifier else None
    # Argon2id is CPU-bound; run it off the event loop.  Passing a None hash still
    # performs the dummy verification, so unknown/disabled users keep the same timing.
    password_ok = await asyncio.to_thread(
        state.password_hasher.verify_password,
        password,
        user.password_hash if (user and user.is_active) else None,
    )
    if not password_ok or not user or not user.is_active:
        return await _render_auth_page(
            request,
            state,
            mode="login",
            locale=locale,
            status_code=401,
            flash_msg=t(locale, "msg.login_failed"),
        )

    existing = await authenticate_request_cookie(request, state.repo)
    return await issue_session_and_redirect(
        request,
        state,
        user_id=user.id,
        redirect_to="/",
        old_session_id=existing[0].id if existing else None,
    )


@router.get("/register")
async def register_get(request: Request) -> Response:
    state = get_webui_state(request)
    if await state.repo.count_users() == 0:
        return redirect_with_msg("/setup")
    reg_mode = await state.repo.get_setting(
        "registration_mode", state.config.auth.registration_mode
    )
    locale = resolve_locale(request, state.config)
    if reg_mode == "closed":
        return redirect_with_msg("/login", msg=t(locale, "msg.reg_closed"))
    return await _render_auth_page(
        request, state, mode="register", locale=locale, reg_mode=reg_mode
    )


@router.post("/register")
async def register_post(request: Request) -> Response:
    state = get_webui_state(request)
    verify_same_origin(
        request,
        state.config.server.public_base_url,
        allowed_origins=state.config.server.allowed_origins,
        require_header=state.config.security.require_origin_header,
    )
    reg_mode = await state.repo.get_setting(
        "registration_mode", state.config.auth.registration_mode
    )
    locale = resolve_locale(request, state.config)
    if reg_mode == "closed":
        raise ForbiddenError(t(locale, "msg.reg_closed"))
    form = await form_dict(request)
    verify_anon_csrf(request, form.get(ANON_CSRF_FORM_FIELD))
    if not state.config.auth.allow_local_password:
        raise ForbiddenError(
            "Local password registration is disabled; use a configured sign-in method"
        )
    invite_code = (form.get("invite_code") or "").strip()
    try:
        await verify_captcha_scope(request, state, scope="register", params=form, locale=locale)
        username = validate_username(form.get("username", ""))
        display_name = (form.get("display_name") or username).strip()[:64]
        email = (form.get("email") or "").strip() or None
        password = form.get("password") or ""
        if len(password) < state.config.auth.min_password_length:
            raise ValidationError(
                t(locale, "auth.password_min_hint", min_len=state.config.auth.min_password_length)
            )
        if await state.repo.get_user_by_username_or_email(username) or (
            email and await state.repo.get_user_by_username_or_email(email)
        ):
            raise ValidationError("Username or email already exists")
        # Only peek here.  The code must be consumed in the SAME transaction that
        # creates the user, otherwise a late IntegrityError silently burns it.
        if reg_mode == "invite_only" and (
            not invite_code or not await state.repo.peek_invite_code_valid(invite_code)
        ):
            raise ValidationError("Invalid or expired invite code")
    except ValidationError as exc:
        return await _render_auth_page(
            request,
            state,
            mode="register",
            locale=locale,
            status_code=400,
            flash_msg=exc.message,
            reg_mode=reg_mode,
        )

    # Argon2id is CPU-bound (64 MiB / 3 iterations); keep it off both the event
    # loop and the database write lock.
    password_hash = await asyncio.to_thread(state.password_hasher.hash_password, password)
    try:
        async with state.repo.transaction():
            if reg_mode == "invite_only" and not await state.repo.verify_and_consume_invite_code(
                invite_code
            ):
                raise ValidationError("Invalid or expired invite code")
            user = await state.repo.create_user(
                username=username,
                display_name=display_name,
                password_hash=password_hash,
                role="user",
                email=email,
                locale_preference=locale,
                theme_preference="system",
            )
    except ValidationError as exc:
        return await _render_auth_page(
            request,
            state,
            mode="register",
            locale=locale,
            status_code=400,
            flash_msg=exc.message,
            reg_mode=reg_mode,
        )
    except aiosqlite.IntegrityError:
        return await _render_auth_page(
            request,
            state,
            mode="register",
            locale=locale,
            status_code=400,
            flash_msg="Username or email already exists",
            reg_mode=reg_mode,
        )

    return await issue_session_and_redirect(
        request,
        state,
        user_id=user.id,
        redirect_to="/servers",
        msg=t(locale, "msg.welcome_add_server"),
    )


@router.post("/logout")
async def logout_post(request: Request) -> Response:
    state = get_webui_state(request)
    sess, user, _ = await require_csrf(request, state)
    await state.repo.revoke_session(sess.id)
    resp = redirect_with_msg(
        "/login", msg=t(resolve_locale(request, state.config, user), "msg.signed_out")
    )
    clear_session_cookie(resp, secure=state.config.security.secure_cookies)
    return resp


@router.get("/auth/github/login")
@router.post("/auth/github/login")
async def github_start(request: Request) -> Response:
    state = get_webui_state(request)
    gh = state.config.auth.github_oauth
    if not gh.enabled:
        return redirect_with_msg("/login", msg="GitHub OAuth disabled")
    if request.method == "POST":
        verify_same_origin(
            request,
            state.config.server.public_base_url,
            allowed_origins=state.config.server.allowed_origins,
            require_header=state.config.security.require_origin_header,
        )
        params = await form_dict(request)
        verify_anon_csrf(request, params.get(ANON_CSRF_FORM_FIELD))
    else:
        params = {str(k): str(v) for k, v in request.query_params.items()}
    locale = resolve_locale(request, state.config)

    def redirect_to_auth_page(path: str, message: str) -> Response:
        response = redirect_with_msg(path, msg=message)
        if is_htmx(request):
            return Response(status_code=204, headers={"HX-Redirect": response.headers["location"]})
        return response

    intent = params.get("intent", "login")
    if intent not in {"login", "register", "link"}:
        intent = "login"
    uid: str | None = None
    invite: str | None = None
    if intent == "link":
        _, user = await require_auth(request, state)
        uid = user.id
    elif intent == "register":
        reg_mode = await state.repo.get_setting(
            "registration_mode", state.config.auth.registration_mode
        )
        if reg_mode == "closed":
            return redirect_to_auth_page("/login", t(locale, "msg.reg_closed"))
        try:
            await verify_captcha_scope(
                request, state, scope="register", params=params, locale=locale
            )
        except ValidationError as exc:
            return redirect_to_auth_page(_GITHUB_REGISTER_URL, exc.message)
        if reg_mode == "invite_only":
            invite = (params.get("invite_code") or "").strip()
            if not invite or not await state.repo.peek_invite_code_valid(invite):
                return redirect_to_auth_page(_GITHUB_REGISTER_URL, "Valid invite code required")
    elif intent == "login":
        try:
            await verify_captcha_scope(
                request, state, scope="oauth_login", params=params, locale=locale
            )
        except ValidationError as exc:
            return redirect_to_auth_page(_GITHUB_LOGIN_URL, exc.message)
    raw_state = generate_opaque_token(32)
    verifier, challenge = generate_pkce_pair()
    await state.repo.save_oauth_state(
        raw_state=raw_state,
        provider="github",
        code_verifier=verifier,
        intent=intent,
        user_id=uid,
        invite_code=invite,
    )
    url = build_github_authorize_url(
        gh,
        redirect_uri=f"{state.config.server.public_base_url}/auth/github/callback",
        state=raw_state,
        code_challenge=challenge,
    )
    if is_htmx(request):
        # Keep the POST same-origin, then let HTMX navigate to GitHub separately.
        return Response(status_code=204, headers={"HX-Redirect": url})
    return RedirectResponse(url=url, status_code=302)


@router.get("/auth/github/callback")
async def github_callback(request: Request) -> Response:
    state = get_webui_state(request)
    raw_state, code = (
        request.query_params.get("state") or "",
        request.query_params.get("code") or "",
    )
    srec = (
        await state.repo.consume_oauth_state(raw_state, "github") if (raw_state and code) else None
    )
    if srec is None:
        return redirect_with_msg("/login", msg="Invalid or expired OAuth state")
    try:
        profile = await exchange_github_code_for_profile(
            state.config.auth.github_oauth,
            code=code,
            redirect_uri=f"{state.config.server.public_base_url}/auth/github/callback",
            code_verifier=srec.code_verifier,
            http_client=state.oauth_http_client,
        )
    except WebUIError as exc:
        return redirect_with_msg("/login", msg=exc.message)

    existing = await state.repo.get_oauth_identity("github", profile.provider_user_id)
    if srec.intent == "link":
        _, cur_user = await require_auth(request, state)
        if srec.user_id != cur_user.id:
            return redirect_with_msg("/settings", msg="OAuth user mismatch")
        if existing is not None:
            return redirect_with_msg("/settings", msg="GitHub account already linked")
        await state.repo.link_oauth_identity(
            user_id=cur_user.id,
            provider="github",
            provider_user_id=profile.provider_user_id,
            provider_username=profile.username,
            provider_email=profile.email,
            avatar_url=profile.avatar_url,
        )
        return redirect_with_msg("/settings", msg=f"Linked @{profile.username}")

    if existing is not None:
        luser = await state.repo.get_user_by_id(existing.user_id)
        if not luser or not luser.is_active:
            return redirect_with_msg("/login", msg="Account disabled")
        await state.repo.touch_oauth_identity(existing.id, profile.username)
        cur_sess = await authenticate_request_cookie(request, state.repo)
        return await issue_session_and_redirect(
            request,
            state,
            user_id=luser.id,
            redirect_to="/",
            old_session_id=cur_sess[0].id if cur_sess else None,
        )

    reg_mode = await state.repo.get_setting(
        "registration_mode", state.config.auth.registration_mode
    )
    if reg_mode == "closed":
        return redirect_with_msg("/login", msg="GitHub account not linked to any user")

    # Invite consumption, user creation and identity linking must be one atomic
    # unit.  The OAuth state has already been consumed at this point, so a partial
    # failure used to leave an orphan user plus a spent invite with no way to retry.
    try:
        async with state.repo.transaction():
            if reg_mode == "invite_only" and (
                not srec.invite_code
                or not await state.repo.verify_and_consume_invite_code(srec.invite_code)
            ):
                raise ValidationError("Valid invite code required")
            uname = await _allocate_github_username(
                state, profile.username, profile.provider_user_id
            )
            safe_email = (
                profile.email
                if (
                    profile.email
                    and not await state.repo.get_user_by_username_or_email(profile.email)
                )
                else None
            )
            new_user = await state.repo.create_user(
                username=uname,
                display_name=profile.display_name,
                password_hash=None,
                role="user",
                email=safe_email,
                avatar_url=profile.avatar_url,
                locale_preference=resolve_locale(request, state.config),
            )
            await state.repo.link_oauth_identity(
                user_id=new_user.id,
                provider="github",
                provider_user_id=profile.provider_user_id,
                provider_username=profile.username,
                provider_email=profile.email,
                avatar_url=profile.avatar_url,
            )
    except (ValidationError, aiosqlite.IntegrityError) as exc:
        retry_url = _GITHUB_REGISTER_URL if srec.intent == "register" else "/register"
        message = (
            exc.message
            if isinstance(exc, ValidationError)
            else "Account could not be created; please retry"
        )
        return redirect_with_msg(retry_url, msg=message)
    return await issue_session_and_redirect(
        request,
        state,
        user_id=new_user.id,
        redirect_to="/servers",
        msg="Account created via GitHub",
    )


@router.post("/auth/github/unlink/{identity_id}")
async def github_unlink(identity_id: str, request: Request) -> Response:
    state = get_webui_state(request)
    _, user, _ = await require_csrf(request, state)
    idents = await state.repo.list_user_oauth_identities(user.id)
    if not user.password_hash and len(idents) <= 1:
        return redirect_with_msg(
            "/settings", msg="Cannot unlink only sign-in method before setting a password"
        )
    await state.repo.unlink_oauth_identity(user.id, identity_id)
    return redirect_with_msg("/settings", msg="Unlinked GitHub")

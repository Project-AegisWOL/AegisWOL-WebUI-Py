"""Shared HTTP, template, auth, CAPTCHA, and wake dispatch helpers for WebUI routes."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from starlette.datastructures import FormData

from aegiswol_webui.aegis_client.diagnostics import diagnose_task
from aegiswol_webui.auth.captcha import (
    INVALID_CONFIG_SOURCE,
    CaptchaConfig,
    build_csp_header,
    load_effective_captcha_config,
    verify_captcha_token,
)
from aegiswol_webui.auth.sessions import (
    CSRF_FORM_FIELD,
    CSRF_HEADER_NAME,
    LOCALE_COOKIE_NAME,
    authenticate_request_cookie,
    derive_csrf_token,
    issue_new_session,
    resolve_client_ip,
    set_session_cookie,
    verify_csrf_token,
    verify_same_origin,
)
from aegiswol_webui.config import (
    VALID_LOCALES,
    VALID_THEMES,
    AppConfig,
    FooterLink,
    parse_footer_links,
)
from aegiswol_webui.db.repositories import (
    AegisServerRecord,
    DeviceRecord,
    SessionRecord,
    UserRecord,
)
from aegiswol_webui.errors import (
    ConfigError,
    ForbiddenError,
    UnauthorizedError,
    ValidationError,
    VaultError,
)
from aegiswol_webui.i18n import fmt_time_tag, t
from aegiswol_webui.palettes import DEFAULT_PALETTE, PALETTES, PALETTES_BY_ID
from aegiswol_webui.state import WebUIState, get_webui_state

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"
DEFAULT_FAVICON_HREF = "/static/default_favicon.svg"
TEMPLATES = Jinja2Templates(directory=str(TEMPLATES_DIR))

PALETTE_SWATCHES = tuple((p.id, p.swatch) for p in PALETTES)
FOOTER_SETTING_KEY = "ui_footer"
# Short TTL so CLI-side emergency changes (disable-captcha) become effective
# without a restart, while still avoiding two SQLite reads per response.
CAPTCHA_CACHE_TTL_SECONDS = 3.0
logger = logging.getLogger(__name__)


async def load_effective_footer(state: WebUIState) -> tuple[str, tuple[FooterLink, ...], str]:
    """Load effective footer (text, links, source) with DB override over config.yaml defaults."""
    raw = await state.repo.get_setting(FOOTER_SETTING_KEY, "")
    if raw.strip():
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                text = str(data.get("text") or "").strip()[:240]
                links = parse_footer_links(data.get("links"))
                return text, links, "db"
        except (json.JSONDecodeError, ConfigError) as exc:
            logger.warning("Invalid ui_footer setting in DB; falling back to config: %s", exc)
    return state.config.ui.footer_text, state.config.ui.footer_links, "config"


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request", "").lower() == "true"


def toast_headers(message: str, *, refresh: str | None = None) -> dict[str, str]:
    events: dict[str, Any] = {"showToast": {"message": message}}
    if refresh:
        events[refresh] = {}
    return {"HX-Trigger": json.dumps(events, ensure_ascii=True)}


def redirect_with_msg(url: str, *, msg: str | None = None) -> RedirectResponse:
    if msg:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urlencode({'msg': msg})}"
    return RedirectResponse(url=url, status_code=303)


def resolve_locale(request: Request, cfg: AppConfig, user: UserRecord | None = None) -> str:
    q_lang = request.query_params.get("lang")
    if q_lang in VALID_LOCALES:
        return q_lang
    # The locale cookie reflects the most recent explicit language choice
    # (set by the ?lang= switch via middleware).  It outranks the persisted
    # account preference so switching language takes effect immediately without
    # mutating the user record on a GET.
    c_lang = request.cookies.get(LOCALE_COOKIE_NAME)
    if c_lang in VALID_LOCALES:
        return c_lang
    if user and user.locale_preference in VALID_LOCALES:
        return user.locale_preference
    return cfg.ui.default_locale


def build_current_url(request: Request, *, lang: str | None = None) -> str:
    """Rebuild the current URL without flash messages, optionally overriding the language."""
    params = [(k, v) for k, v in request.query_params.multi_items() if k not in {"lang", "msg"}]
    if lang:
        params.append(("lang", lang))
    query = urlencode(params)
    return f"{request.url.path}?{query}" if query else request.url.path


def resolve_favicon_href(raw_url: str) -> str:
    """Resolve ui.favicon_url to the href emitted by the base template.

    An empty value falls back to the bundled icon; a configured value always wins.
    '@name' is mapped to the runtime route that serves data_dir.
    """
    if not raw_url.strip():
        return DEFAULT_FAVICON_HREF
    if raw_url.startswith("@"):
        return f"/brand/icon/{raw_url[1:]}"
    return raw_url


async def form_dict(request: Request) -> dict[str, str]:
    form = await request.form()
    return {str(k): str(v) for k, v in form.items()}


async def require_auth(request: Request, state: WebUIState) -> tuple[SessionRecord, UserRecord]:
    auth = await authenticate_request_cookie(request, state.repo)
    if auth is None:
        raise UnauthorizedError("Authentication required")
    # Locale for a request is resolved from ?lang=, user profile, or cookie.
    # Authentication must not write the user profile: a GET with ?lang= is a
    # temporary display preference (persisted in a cookie by the middleware),
    # not a change to the stored account setting.
    return auth


async def require_csrf_form(
    request: Request, state: WebUIState
) -> tuple[SessionRecord, UserRecord, FormData]:
    sess, user = await require_auth(request, state)
    verify_same_origin(
        request,
        state.config.server.public_base_url,
        allowed_origins=state.config.server.allowed_origins,
    )
    raw_form = await request.form() if request.method in {"POST", "PUT", "PATCH"} else FormData()
    form_tok = raw_form.get(CSRF_FORM_FIELD)
    cand = request.headers.get(CSRF_HEADER_NAME) or (
        str(form_tok) if form_tok is not None else None
    )
    verify_csrf_token(cand, csrf_secret=sess.csrf_secret, session_id=sess.id)
    return sess, user, raw_form


async def require_csrf(
    request: Request, state: WebUIState
) -> tuple[SessionRecord, UserRecord, dict[str, str]]:
    sess, user, raw_form = await require_csrf_form(request, state)
    return sess, user, {str(k): str(v) for k, v in raw_form.items()}


async def require_admin_auth(
    request: Request, state: WebUIState
) -> tuple[SessionRecord, UserRecord]:
    sess, user = await require_auth(request, state)
    if user.role != "admin":
        raise ForbiddenError("Administrator role required")
    return sess, user


async def require_admin_csrf(
    request: Request, state: WebUIState
) -> tuple[SessionRecord, UserRecord, dict[str, str]]:
    sess, user, form = await require_csrf(request, state)
    if user.role != "admin":
        raise ForbiddenError("Administrator role required")
    return sess, user, form


async def require_admin_csrf_form(
    request: Request, state: WebUIState
) -> tuple[SessionRecord, UserRecord, FormData]:
    sess, user, raw_form = await require_csrf_form(request, state)
    if user.role != "admin":
        raise ForbiddenError("Administrator role required")
    return sess, user, raw_form


async def require_managed_server(
    state: WebUIState, user: UserRecord, server_id: str
) -> AegisServerRecord:
    server = await state.repo.get_user_server(user.id, server_id)
    if server is None:
        raise HTTPException(status_code=404)
    if server.superadmin_token_enc is None:
        raise ForbiddenError("Superadmin Token required")
    return server


def decrypt_token(
    state: WebUIState, user: UserRecord, srv: AegisServerRecord, *, superadmin: bool = False
) -> str:
    credential = srv.superadmin_credential if superadmin else srv.admin_credential
    encrypted, key_id, _ = credential
    if encrypted is None or key_id is None:
        raise VaultError("Superadmin Token required" if superadmin else "Admin Token required")
    return state.vault.decrypt_token(
        encrypted,
        key_id=key_id,
        user_id=user.id,
        server_id=srv.id,
        field_name="superadmin_token" if superadmin else "admin_token",
    )


async def get_captcha(request: Request, state: WebUIState) -> CaptchaConfig:
    """Load effective CAPTCHA config with per-request and short-TTL process caching.

    The security-headers middleware calls this on every response to build CSP, so
    a process-level cache avoids two SQLite reads per request.  Admin writes
    invalidate both caches via invalidate_cached_captcha(); the TTL additionally
    lets out-of-process CLI changes take effect.  If the stored config is corrupt,
    load_effective_captcha_config() keeps the last known-good config in force.
    """
    cached = getattr(request.state, "captcha_cfg", None)
    if isinstance(cached, CaptchaConfig):
        return cached
    now = time.monotonic()
    if (
        state.captcha_config_cache is not None
        and now - state.captcha_cache_ts < CAPTCHA_CACHE_TTL_SECONDS
    ):
        request.state.captcha_cfg = state.captcha_config_cache
        return state.captcha_config_cache
    cfg = await load_effective_captcha_config(
        state.repo,
        state.vault,
        state.config.auth.captcha,
        fallback=state.captcha_last_good,
    )
    if cfg.source != INVALID_CONFIG_SOURCE:
        state.captcha_last_good = cfg
    request.state.captcha_cfg = cfg
    state.captcha_config_cache = cfg
    state.captcha_cache_ts = now
    return cfg


def invalidate_cached_captcha(request: Request) -> None:
    if hasattr(request.state, "captcha_cfg"):
        delattr(request.state, "captcha_cfg")
    state = get_webui_state(request)
    state.captcha_config_cache = None
    state.captcha_cache_ts = 0.0
    # captcha_last_good is deliberately kept: it is a valid, protective config.


async def verify_captcha_scope(
    request: Request,
    state: WebUIState,
    *,
    scope: str,
    params: dict[str, str],
    locale: str,
) -> None:
    cfg = await get_captcha(request, state)
    if not cfg.is_scope_enabled(scope):
        return
    token = (params.get(cfg.token_field) or "").strip()
    if not token:
        raise ValidationError(t(locale, "msg.captcha_required"))
    client_ip = resolve_client_ip(request, state.config.trusted_proxy_networks)
    if not await verify_captcha_token(
        cfg,
        token=token,
        remote_ip=client_ip,
        http_client=state.captcha_http_client,
    ):
        raise ValidationError(t(locale, "msg.captcha_failed"))


async def issue_session_and_redirect(
    request: Request,
    state: WebUIState,
    *,
    user_id: str,
    redirect_to: str,
    msg: str | None = None,
    old_session_id: str | None = None,
) -> RedirectResponse:
    """Touch user login timestamp, issue a fresh session cookie, and return a 303 redirect."""
    await state.repo.touch_user_login(user_id)
    raw_tok, _ = await issue_new_session(
        state.repo,
        user_id=user_id,
        ip_address=resolve_client_ip(request, state.config.trusted_proxy_networks),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=state.config.security.session_ttl_hours,
        old_session_id=old_session_id,
    )
    resp = redirect_with_msg(redirect_to, msg=msg)
    set_session_cookie(
        resp,
        raw_tok,
        ttl_hours=state.config.security.session_ttl_hours,
        secure=state.config.security.secure_cookies,
    )
    return resp


async def dispatch_device_wake(
    state: WebUIState,
    user: UserRecord,
    dev: DeviceRecord,
    srv: AegisServerRecord,
    *,
    locale: str,
) -> dict[str, Any]:
    """Send an upstream wake task for a saved device and persist device/history state."""
    ttl = dev.ttl_seconds or srv.default_ttl_seconds
    task, _, idem = await state.aegis_client.create_wake_task(
        srv.base_url,
        decrypt_token(state, user, srv),
        client_id=dev.client_id,
        mac=dev.mac,
        broadcast_ipv4=dev.broadcast_ipv4,
        port=dev.port,
        ttl_seconds=ttl,
        tls_verify=srv.tls_verify,
        locale=locale,
    )
    tid, st = str(task.get("task_id") or ""), str(task.get("status") or "PENDING")
    await state.repo.record_device_wake(user.id, dev.id, task_id=tid, status=st)
    await state.repo.record_wake_history(
        user_id=user.id,
        server_id=srv.id,
        device_id=dev.id,
        device_name=dev.name,
        task_id=tid,
        idempotency_key=idem,
        client_id=dev.client_id,
        mac=dev.mac,
        broadcast_ipv4=dev.broadcast_ipv4,
        port=dev.port,
        ttl_seconds=ttl,
        status=st,
    )
    return task


def partial_ctx(
    request: Request, locale: str, *, session: SessionRecord | None = None
) -> dict[str, Any]:
    """Build lightweight template context for HTMX partial fragments."""
    return {
        "request": request,
        "csrf_token": derive_csrf_token(session.csrf_secret, session.id) if session else "",
        "t": lambda key, **kw: t(locale, key, **kw),
        "fmt_time_tag": fmt_time_tag,
        "diagnose": lambda tk: diagnose_task(tk, locale=locale),
    }


async def base_ctx(
    request: Request,
    state: WebUIState,
    *,
    page_title: str,
    user: UserRecord | None = None,
    session: SessionRecord | None = None,
    active_nav: str = "devices",
    flash_msg: str | None = None,
) -> dict[str, Any]:
    locale = resolve_locale(request, state.config, user)
    palette = await state.repo.get_setting("ui_palette", state.config.ui.default_palette)
    active_palette = PALETTES_BY_ID.get(palette, PALETTES_BY_ID[DEFAULT_PALETTE])
    theme_mode = (
        user.theme_preference if user and user.theme_preference in VALID_THEMES else "system"
    )
    layout_cls = {
        "system": "mdui-theme-layout-auto",
        "dark": "mdui-theme-layout-dark",
        "light": "",
    }.get(theme_mode, "mdui-theme-layout-auto")
    captcha_cfg = await get_captcha(request, state)
    footer_text, footer_links, footer_source = await load_effective_footer(state)
    target_locale = "en-US" if locale == "zh-CN" else "zh-CN"

    def _captcha_enabled_for(scope: str) -> bool:
        return captcha_cfg.is_scope_enabled(scope)

    def _captcha_widget(scope: str, suffix: str = "") -> Markup:
        if not captcha_cfg.is_scope_enabled(scope):
            return Markup("")
        wid = f"aw-captcha-{scope}-{suffix}" if suffix else f"aw-captcha-{scope}"
        rendered_html = captcha_cfg.render_widget_html(
            widget_id=wid,
            action=scope,
            locale=locale,
            page_theme_mode=theme_mode,
        )
        rendered = TEMPLATES.get_template("partials/captcha_widget.html").render(
            {
                "captcha": captcha_cfg,
                "captcha_html": rendered_html,
                "captcha_action": scope,
                "captcha_script_url": captcha_cfg.render_script_url(locale=locale),
                "t": lambda key: t(locale, key),
            }
        )
        return Markup(rendered)  # noqa: S704

    return {
        **partial_ctx(request, locale, session=session),
        "brand_title": state.config.ui.brand_title,
        "favicon_url": resolve_favicon_href(state.config.ui.favicon_url),
        "page_title": page_title,
        "user": user,
        "active_nav": active_nav,
        "locale": locale,
        "current_url": build_current_url(request),
        "lang_switch_url": build_current_url(request, lang=target_locale),
        "palette": active_palette.id,
        "mdui_primary": active_palette.mdui_primary,
        "mdui_accent": active_palette.mdui_accent,
        "theme_mode": theme_mode,
        "mdui_layout_class": layout_cls,
        "flash_msg": flash_msg or request.query_params.get("msg"),
        "captcha_cfg": captcha_cfg,
        "page_csp": build_csp_header(captcha_cfg),
        "captcha_enabled_for": _captcha_enabled_for,
        "captcha_widget": _captcha_widget,
        "footer_text": footer_text,
        "footer_links": footer_links,
        "footer_source": footer_source,
    }


def issued_value_response(
    request: Request,
    *,
    locale: str,
    title: str,
    value: str,
    hint: str,
    copy_label: str,
    rows: int,
    refresh: str,
) -> Response:
    ctx = partial_ctx(request, locale)
    ctx.update(
        title=title,
        copy_value=value,
        copy_hint=hint,
        copy_label=copy_label,
        copy_rows=rows,
    )
    return TEMPLATES.TemplateResponse(
        request,
        "partials/issued_value.html",
        ctx,
        status_code=201,
        headers={"Cache-Control": "no-store", "HX-Trigger-After-Swap": refresh},
    )

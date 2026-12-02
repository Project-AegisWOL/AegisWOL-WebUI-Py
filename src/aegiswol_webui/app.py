"""Slim FastAPI BFF application factory with Jinja2Templates, StaticFiles, and modular routers."""

from __future__ import annotations

import mimetypes
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from aegiswol_webui.aegis_client.client import AegisServerClient
from aegiswol_webui.auth.captcha import CaptchaConfig, build_csp_header
from aegiswol_webui.auth.rate_limit import SlidingWindowLimiter
from aegiswol_webui.auth.sessions import LOCALE_COOKIE_NAME
from aegiswol_webui.config import VALID_LOCALES, AppConfig, load_config, validate_favicon_url
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import TokenVault
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import (
    ConfigError,
    CsrfError,
    ForbiddenError,
    RateLimitedError,
    UnauthorizedError,
    WebUIError,
)
from aegiswol_webui.routes import (
    admin_router,
    auth_router,
    devices_router,
    server_tokens_router,
    servers_router,
    settings_router,
)
from aegiswol_webui.state import WebUIState, get_webui_state
from aegiswol_webui.web_helpers import (
    STATIC_DIR,
    get_captcha,
    is_htmx,
    redirect_with_msg,
    toast_headers,
)


def create_app(
    config: AppConfig | None = None,
    *,
    password_hasher: PasswordHasher | None = None,
    aegis_transport: httpx.AsyncBaseTransport | None = None,
    oauth_http_client: httpx.AsyncClient | None = None,
    captcha_http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create and configure the standalone AegisWOL WebUI.Py FastAPI application."""
    cfg = config or load_config()
    hasher = password_hasher or PasswordHasher()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db = DatabaseManager(cfg.server.data_dir)
        await db.connect()
        app.state.webui = WebUIState(
            config=cfg,
            db=db,
            repo=Repository(db.conn),
            vault=TokenVault(
                cfg.vault_keyring[cfg.vault_primary_key_id],
                primary_key_id=cfg.vault_primary_key_id,
                historical_keys=cfg.vault_keyring,
            ),
            password_hasher=hasher,
            aegis_client=AegisServerClient(cfg.egress, transport=aegis_transport),
            login_ip_limiter=SlidingWindowLimiter(max_events=15, window_seconds=60.0),
            login_user_limiter=SlidingWindowLimiter(max_events=10, window_seconds=60.0),
            oauth_http_client=oauth_http_client,
            captcha_http_client=captcha_http_client,
        )
        try:
            yield
        finally:
            await db.close()

    app = FastAPI(
        title=cfg.ui.brand_title, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        resp: Response = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        if resp.headers.get("Content-Type", "").startswith("text/html"):
            resp.headers.setdefault("Cache-Control", "no-store")
        cap_cfg: CaptchaConfig | None = None
        if not request.url.path.startswith(("/static/", "/brand/icon/")) and hasattr(
            request.app.state, "webui"
        ):
            try:
                cap_cfg = await get_captcha(request, get_webui_state(request))
            except Exception as exc:
                # Don't fail the response over CSP header construction, but keep
                # a diagnostic instead of silently swallowing the error.
                import logging

                logging.getLogger(__name__).warning(
                    "Failed to load CAPTCHA config for CSP: %s", exc
                )
                cap_cfg = None
        resp.headers.setdefault("Content-Security-Policy", build_csp_header(cap_cfg))
        q_lang = request.query_params.get("lang")
        if q_lang in VALID_LOCALES:
            resp.set_cookie(
                LOCALE_COOKIE_NAME,
                q_lang,
                max_age=365 * 86400,
                httponly=True,
                secure=cfg.security.secure_cookies,
                samesite="lax",
            )
        return resp

    @app.exception_handler(UnauthorizedError)
    async def on_unauth(request: Request, exc: UnauthorizedError) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse(exc.to_payload(), status_code=401)
        if is_htmx(request):
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return redirect_with_msg("/login")

    @app.exception_handler(WebUIError)
    async def on_webui_error(request: Request, exc: WebUIError) -> Response:
        if request.url.path.startswith("/api/") or isinstance(
            exc, (CsrfError, RateLimitedError, ForbiddenError)
        ):
            hdrs = dict(exc.headers)
            if is_htmx(request):
                hdrs.update(toast_headers(exc.message))
            return JSONResponse(exc.to_payload(), status_code=exc.status_code, headers=hdrs)
        if is_htmx(request):
            return Response(
                status_code=204, headers={**toast_headers(exc.message), "X-AW-Error": "1"}
            )
        return redirect_with_msg("/", msg=exc.message)

    @app.get("/brand/icon/{name}", include_in_schema=False)
    async def brand_icon(name: str, request: Request) -> Response:
        """Serve a custom favicon from data_dir."""
        try:
            validate_favicon_url(f"@{name}")
        except ConfigError:
            return Response(status_code=404)
        state = get_webui_state(request)
        icon_path = state.config.server.data_dir / name
        if not icon_path.is_file():
            return Response(status_code=404)
        media_type = mimetypes.guess_type(name)[0] or "application/octet-stream"
        return FileResponse(icon_path, media_type=media_type)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        ok = await get_webui_state(request).db.is_healthy()
        return JSONResponse(
            {"status": "ready" if ok else "not_ready"}, status_code=200 if ok else 503
        )

    app.include_router(auth_router)
    app.include_router(devices_router)
    app.include_router(servers_router)
    app.include_router(server_tokens_router)
    app.include_router(settings_router)
    app.include_router(admin_router)

    return app

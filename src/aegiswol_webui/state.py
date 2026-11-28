"""Application state container for AegisWOL WebUI.Py."""

from __future__ import annotations

from dataclasses import dataclass

import httpx
from fastapi import Request

from aegiswol_webui.aegis_client.client import AegisServerClient
from aegiswol_webui.auth.captcha import CaptchaConfig
from aegiswol_webui.auth.rate_limit import SlidingWindowLimiter
from aegiswol_webui.config import AppConfig
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import TokenVault
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository


@dataclass(slots=True)
class WebUIState:
    config: AppConfig
    db: DatabaseManager
    repo: Repository
    vault: TokenVault
    password_hasher: PasswordHasher
    aegis_client: AegisServerClient
    login_ip_limiter: SlidingWindowLimiter
    login_user_limiter: SlidingWindowLimiter
    oauth_http_client: httpx.AsyncClient | None = None
    captcha_http_client: httpx.AsyncClient | None = None
    # Process-level cache of the effective CAPTCHA config. Request middleware
    # needs it for CSP on every response; reloading from SQLite each time is
    # wasteful. Invalidated by admin save/reset/rotate operations. A short TTL
    # also lets out-of-process CLI changes (e.g. disable-captcha recovery) take
    # effect without restarting the service.
    captcha_config_cache: CaptchaConfig | None = None
    captcha_cache_ts: float = 0.0
    # Last configuration that was parsed successfully. Kept separately so a
    # corrupt DB row never silently downgrades CAPTCHA protection.
    captcha_last_good: CaptchaConfig | None = None


def get_webui_state(request: Request) -> WebUIState:
    state: WebUIState = request.app.state.webui
    return state

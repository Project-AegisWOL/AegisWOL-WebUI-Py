"""Lean, extensible CAPTCHA framework supporting Turnstile, reCAPTCHA v2/v3, hCaptcha, Cap, and custom providers."""

from __future__ import annotations

import base64
import html
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlparse

import httpx

from aegiswol_webui.aegis_client.egress import METADATA_NETWORKS
from aegiswol_webui.crypto.vault import TokenVault, mask_token_hint
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import ConfigError, ValidationError, VaultError

logger = logging.getLogger(__name__)

CAPTCHA_SETTING_CONFIG_KEY = "captcha_config"
CAPTCHA_SETTING_SECRET_KEY = "captcha_secret"
_VAULT_ARGS = {"user_id": "system", "server_id": "captcha", "field_name": "secret_key"}
MAX_TOKEN_BYTES = 8192

VALID_SCOPES = ("login", "register", "oauth_login", "setup", "password_change")
DEFAULT_SCOPES = ("login", "register")
VALID_THEMES = frozenset({"auto", "light", "dark"})
VALID_FORMATS = frozenset({"form", "json", "query"})

_CSP_RE = re.compile(r"^https?://[a-zA-Z0-9.*:-]+$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_RECAPTCHA_CSP = [
    "https://www.google.com",
    "https://www.gstatic.com",
    "https://recaptcha.google.com",
]

# Preset protocol defaults — every field remains customizable in config.yaml or /admin.
CAPTCHA_PRESETS: dict[str, dict[str, Any]] = {
    "turnstile": {
        "script_url": "https://challenges.cloudflare.com/turnstile/v0/api.js",
        "widget_html": '<div class="cf-turnstile" data-sitekey="{{site_key}}" data-theme="{{theme}}" data-language="{{locale}}" data-action="{{action}}"></div>',
        "token_field": "cf-turnstile-response",
        "verify_url": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        "verify_format": "form",
        "csp_origins": ["https://challenges.cloudflare.com"],
        "verify_options": {},
    },
    "recaptcha_v2": {
        "script_url": "https://www.google.com/recaptcha/api.js",
        "widget_html": '<div class="g-recaptcha" data-sitekey="{{site_key}}" data-theme="{{resolved_theme}}"></div>',
        "token_field": "g-recaptcha-response",
        "verify_url": "https://www.google.com/recaptcha/api/siteverify",
        "verify_format": "form",
        "csp_origins": _RECAPTCHA_CSP,
        "verify_options": {},
    },
    "recaptcha_v3": {
        "script_url": "https://www.google.com/recaptcha/api.js?render={{site_key}}",
        "widget_html": '<input type="hidden" name="{{token_field}}" data-aw-recaptcha-v3="1" data-sitekey="{{site_key}}" data-action="{{action}}">',
        "token_field": "g-recaptcha-response",
        "verify_url": "https://www.google.com/recaptcha/api/siteverify",
        "verify_format": "form",
        "csp_origins": _RECAPTCHA_CSP,
        "verify_options": {"score_path": "score", "min_score": 0.5},
    },
    "hcaptcha": {
        "script_url": "https://js.hcaptcha.com/1/api.js",
        "widget_html": '<div class="h-captcha" data-sitekey="{{site_key}}" data-theme="{{resolved_theme}}"></div>',
        "token_field": "h-captcha-response",
        "verify_url": "https://api.hcaptcha.com/siteverify",
        "verify_format": "form",
        "csp_origins": [
            "https://js.hcaptcha.com",
            "https://hcaptcha.com",
            "https://*.hcaptcha.com",
        ],
        "verify_options": {"sitekey_param": "sitekey"},
    },
    "cap": {
        "script_url": "https://cdn.jsdelivr.net/npm/@cap.js/widget",
        "widget_html": '<cap-widget data-cap-api-endpoint="{{api_endpoint}}" data-cap-hidden-field-name="{{token_field}}"></cap-widget>',
        "token_field": "cap-token",
        "verify_url": "{{api_endpoint}}siteverify",
        "verify_format": "json",
        "csp_origins": ["https://cdn.jsdelivr.net"],
        "verify_options": {"remoteip_param": ""},
    },
    "custom": {
        "script_url": "",
        "widget_html": "",
        "token_field": "captcha_token",
        "verify_url": "",
        "verify_format": "json",
        "csp_origins": [],
        "verify_options": {},
    },
}


@dataclass(frozen=True, slots=True)
class CaptchaConfig:
    enabled: bool = False
    provider: str = "custom"
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    site_key: str = ""
    secret_key: str = ""
    secret_hint: str = ""
    api_endpoint: str = ""
    widget_theme: str = "auto"
    script_url: str = ""
    widget_html: str = ""
    token_field: str = "captcha_token"
    verify_url: str = ""
    verify_format: str = "json"
    verify_options: dict[str, Any] = field(default_factory=dict)
    csp_origins: tuple[str, ...] = ()
    source: str = "config"

    def is_scope_enabled(self, scope: str) -> bool:
        return self.enabled and scope in self.scopes

    def _subst(self, tpl: str, *, escape_html: bool = False, **extra: str) -> str:
        ep = (self.api_endpoint.strip().rstrip("/") + "/") if self.api_endpoint.strip() else ""
        vals = {
            "site_key": self.site_key,
            "api_endpoint": ep,
            "token_field": self.token_field,
            **extra,
        }
        out = tpl
        for k, v in vals.items():
            out = out.replace("{{" + k + "}}", html.escape(v, quote=True) if escape_html else v)
        return out

    def render_verify_url(self) -> str:
        return self._subst(self.verify_url).strip()

    def render_script_url(self, *, locale: str = "zh-CN") -> str:
        return self._subst(self.script_url, locale=locale).strip()

    def render_widget_html(
        self, *, widget_id: str, action: str, locale: str = "zh-CN", page_theme_mode: str = "system"
    ) -> str:
        resolved = (
            ("dark" if page_theme_mode == "dark" else "light")
            if self.widget_theme == "auto"
            else self.widget_theme
        )
        return self._subst(
            self.widget_html,
            escape_html=True,
            widget_id=widget_id,
            action=action,
            locale=locale,
            theme=self.widget_theme,
            resolved_theme=resolved,
        )

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "provider": self.provider,
            "scopes": list(self.scopes),
            "site_key": self.site_key,
            "api_endpoint": self.api_endpoint,
            "widget_theme": self.widget_theme,
            "script_url": self.script_url,
            "widget_html": self.widget_html,
            "token_field": self.token_field,
            "verify_url": self.verify_url,
            "verify_format": self.verify_format,
            "verify_options": dict(self.verify_options),
            "csp_origins": list(self.csp_origins),
        }


def _validate_url(raw: str, label: str, *, allow_relative: bool = False) -> str:
    s = raw.strip()
    if not s:
        return ""
    if len(s) > 1024 or any(ord(c) < 32 for c in s):
        raise ValidationError(f"{label} is invalid")
    if allow_relative and s.startswith("/") and not s.startswith("//"):
        return s
    p = urlparse(s)
    if p.scheme.lower() not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValidationError(f"{label} must be a valid http(s):// URL without credentials")
    try:
        _ = p.port
    except ValueError as exc:
        raise ValidationError(f"{label} has an invalid port") from exc
    try:
        ip = ipaddress.ip_address(p.hostname)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if any(ip in net for net in METADATA_NETWORKS):
            raise ValidationError(f"{label} targets a blocked metadata IP")
    except ValueError:
        pass
    return s


def _parse_csp(raw: Any) -> tuple[str, ...]:
    tokens = (
        [t for e in raw for t in re.split(r"[\s,;]+", str(e).strip())]
        if isinstance(raw, list | tuple)
        else re.split(r"[\s,;]+", str(raw).strip())
    )
    out: list[str] = []
    for tok in tokens:
        t = tok.strip().rstrip("/")
        if not t:
            continue
        if not _CSP_RE.match(t):
            raise ValidationError(f"Invalid CSP origin: {t!r}")
        if t not in out:
            out.append(t)
    return tuple(out)


def _strict_bool(value: Any, default: bool) -> bool:
    """Parse JSON-ish booleans strictly; never let the string "false" become True."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in {"1", "true", "yes", "on"}:
            return True
        if norm in {"0", "false", "no", "off", ""}:
            return False
    return default


def _parse_options(raw: Any, preset_opts: dict[str, Any]) -> dict[str, Any]:
    if raw is None or raw == "":
        opts: dict[str, Any] = dict(preset_opts)
    else:
        if isinstance(raw, str):
            try:
                loaded = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"verify_options must be valid JSON: {exc}") from exc
        else:
            loaded = raw
        if not isinstance(loaded, dict):
            raise ValidationError("verify_options must be a JSON object")
        opts = {str(k): v for k, v in loaded.items()}

    for map_key in ("headers", "params"):
        if map_key in opts and opts[map_key] is not None and not isinstance(opts[map_key], dict):
            raise ValidationError(f"verify_options.{map_key} must be a JSON object")
    if "timeout" in opts and opts["timeout"] is not None:
        try:
            float(opts["timeout"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("verify_options.timeout must be a number") from exc
    if "min_score" in opts and opts["min_score"] is not None:
        try:
            sc = float(opts["min_score"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("verify_options.min_score must be a number") from exc
        if not (0.0 <= sc <= 1.0):
            raise ValidationError("verify_options.min_score must be between 0.0 and 1.0")
    # Normalise security-sensitive booleans.  `bool("false")` is True, so leaving
    # these as raw strings would silently turn on fail-open / disable TLS checks.
    for bool_key, default in (("fail_open", False), ("tls_verify", True)):
        if bool_key in opts:
            opts[bool_key] = _strict_bool(opts[bool_key], default)
    return opts


def resolve_captcha_config(
    raw: dict[str, Any],
    *,
    secret_key: str = "",
    secret_hint: str = "",
    source: str = "config",
    strict_config_error: bool = False,
) -> CaptchaConfig:
    err: type[Exception] = ConfigError if strict_config_error else ValidationError
    provider = str(raw.get("provider") or "custom").strip().lower()
    if provider not in CAPTCHA_PRESETS:
        raise err(f"captcha.provider must be one of {sorted(CAPTCHA_PRESETS)}")
    p = CAPTCHA_PRESETS[provider]

    raw_en = raw.get("enabled", False)
    enabled = raw_en if isinstance(raw_en, bool) else str(raw_en).lower() in {"1", "true", "yes"}

    raw_scopes = raw.get("scopes", DEFAULT_SCOPES)
    if not isinstance(raw_scopes, list | tuple | set):
        raise err("captcha.scopes must be a list")
    scopes: list[str] = []
    for s in raw_scopes:
        sv = str(s).strip().lower()
        if sv and sv not in VALID_SCOPES:
            raise err(f"Invalid captcha scope: {sv!r}")
        if sv and sv not in scopes:
            scopes.append(sv)

    theme = str(raw.get("widget_theme") or "auto").strip().lower()
    if theme not in VALID_THEMES:
        raise err(f"captcha.widget_theme must be one of {sorted(VALID_THEMES)}")

    def _pick(k: str) -> str:
        v = raw.get(k)
        return ("" if v is None else str(v).strip()) or str(p[k])

    token_field, verify_format = _pick("token_field"), _pick("verify_format").lower()
    if not _FIELD_RE.match(token_field):
        raise err("captcha.token_field must be 1-64 alphanumeric/._- chars")
    if verify_format not in VALID_FORMATS:
        raise err(f"captcha.verify_format must be one of {sorted(VALID_FORMATS)}")

    try:
        opts = _parse_options(raw.get("verify_options"), p["verify_options"])
        csp = _parse_csp(p["csp_origins"] if raw.get("csp_origins") is None else raw["csp_origins"])
        cfg = CaptchaConfig(
            enabled=enabled,
            provider=provider,
            scopes=tuple(scopes),
            site_key=str(raw.get("site_key") or "").strip(),
            secret_key=secret_key.strip(),
            secret_hint=secret_hint or (mask_token_hint(secret_key) if secret_key.strip() else ""),
            api_endpoint=str(raw.get("api_endpoint") or "").strip(),
            widget_theme=theme,
            script_url=_pick("script_url"),
            widget_html=_pick("widget_html"),
            token_field=token_field,
            verify_url=_pick("verify_url"),
            verify_format=verify_format,
            verify_options=opts,
            csp_origins=csp,
            source=source,
        )
        for u, lbl, rel in (
            (cfg.api_endpoint, "captcha.api_endpoint", False),
            (cfg.render_script_url(), "captcha.script_url", True),
            (cfg.render_verify_url(), "captcha.verify_url", False),
        ):
            if u:
                _validate_url(u, lbl, allow_relative=rel)

        if enabled:
            if not cfg.render_verify_url():
                raise ValidationError("captcha.verify_url (or api_endpoint) is required")
            if provider == "cap" and not cfg.api_endpoint:
                raise ValidationError("captcha.api_endpoint is required for Cap")
            if (
                provider in {"turnstile", "recaptcha_v2", "recaptcha_v3", "hcaptcha"}
                and not cfg.site_key
            ):
                raise ValidationError(f"captcha.site_key is required for {provider}")
            secret_in = str(opts.get("secret_in", "body")).lower()
            if secret_in not in {"body", "bearer", "header", "none"}:
                raise ValidationError(
                    "verify_options.secret_in must be one of body, bearer, header, none"
                )
            if secret_in == "header" and not str(opts.get("secret_header") or "").strip():
                raise ValidationError(
                    "verify_options.secret_header is required when secret_in='header'"
                )
            if secret_in != "none" and not cfg.secret_key:
                raise ValidationError(
                    "captcha.secret_key is required (or set verify_options.secret_in='none')"
                )
            if not cfg.widget_html:
                raise ValidationError("captcha.widget_html is required when enabled")
    except ValidationError as exc:
        raise err(exc.message) from exc
    return cfg


# Alpine/htmx rely on inline attribute handlers and Alpine compiles expressions
# with `new Function`, so 'unsafe-inline'/'unsafe-eval' cannot be removed without
# replacing the whole front-end stack.  The directives below are the ones we can
# safely tighten without changing any request/response behaviour.
_BASE_CSP_TAIL = "form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none';"


def build_csp_header(cfg: CaptchaConfig | None) -> str:
    if cfg is None or not cfg.enabled:
        return (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; font-src 'self'; "
            "img-src 'self' data:; " + _BASE_CSP_TAIL
        )
    origins: list[str] = []
    for raw in (*CAPTCHA_PRESETS.get(cfg.provider, {}).get("csp_origins", ()), *cfg.csp_origins):
        if _CSP_RE.match(raw) and raw not in origins:
            origins.append(raw)
    for url in (cfg.render_script_url(), cfg.api_endpoint):
        p = urlparse(url.strip())
        if p.scheme.lower() in {"http", "https"} and p.hostname:
            try:
                port = p.port
            except ValueError:
                continue
            host = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
            orig = f"{p.scheme.lower()}://{host}:{port}" if port else f"{p.scheme.lower()}://{host}"
            if _CSP_RE.match(orig) and orig not in origins:
                origins.append(orig)
    ext = (" " + " ".join(origins)) if origins else ""
    return (
        f"default-src 'self'; style-src 'self' 'unsafe-inline'{ext}; "
        f"script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'{ext}; "
        f"frame-src 'self'{ext}; connect-src 'self'{ext}; worker-src 'self' blob:{ext}; "
        f"font-src 'self' data:{ext}; img-src 'self' data: blob: https:{ext}; " + _BASE_CSP_TAIL
    )


def _json_path(obj: Any, path: str) -> tuple[bool, Any]:
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


async def verify_captcha_token(
    cfg: CaptchaConfig,
    *,
    token: str | None,
    remote_ip: str = "",
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Verify submitted CAPTCHA token against the configured verification endpoint."""
    if not cfg.enabled:
        return True
    tok = (token or "").strip()
    url = cfg.render_verify_url()
    if not tok or not url or len(tok.encode("utf-8")) > MAX_TOKEN_BYTES:
        return False

    o = cfg.verify_options
    method = str(o.get("method", "POST")).upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        method = "POST"
    secret_header = str(o.get("secret_header", ""))
    secret_in = (
        "header"
        if (secret_header and o.get("secret_in", "body") == "body")
        else str(o.get("secret_in", "body")).lower()
    )

    payload: dict[str, Any] = dict(o.get("params") or {})
    payload[str(o.get("token_param", "response"))] = tok
    if o.get("remoteip_param", "remoteip") and remote_ip:
        payload[str(o.get("remoteip_param", "remoteip"))] = remote_ip
    if o.get("sitekey_param") and cfg.site_key:
        payload[str(o["sitekey_param"])] = cfg.site_key

    headers = {"Accept": "application/json", "User-Agent": "AegisWOL-WebUI-Py/0.1.0"}
    headers.update({str(k): str(v) for k, v in (o.get("headers") or {}).items()})
    if secret_in == "body" and o.get("secret_param", "secret") and cfg.secret_key:
        payload[str(o.get("secret_param", "secret"))] = cfg.secret_key
    elif secret_in == "bearer" and cfg.secret_key:
        headers["Authorization"] = f"Bearer {cfg.secret_key}"
    elif secret_in == "header" and secret_header and cfg.secret_key:
        headers[secret_header] = cfg.secret_key

    timeout = max(2.0, min(30.0, float(o.get("timeout", 10))))
    fail_open = _strict_bool(o.get("fail_open", False), False)
    tls_verify = _strict_bool(o.get("tls_verify", True), True)
    close_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=min(5.0, timeout)),
        verify=tls_verify,
        follow_redirects=False,
    )
    try:
        if method == "GET" or cfg.verify_format == "query":
            resp = await client.request(
                method, url, params={k: str(v) for k, v in payload.items()}, headers=headers
            )
        elif cfg.verify_format == "json":
            resp = await client.request(method, url, json=payload, headers=headers)
        else:
            resp = await client.request(
                method, url, data={k: str(v) for k, v in payload.items()}, headers=headers
            )
    except httpx.HTTPError as exc:
        logger.warning("CAPTCHA verify network error (%s): %s", cfg.provider, exc)
        return fail_open
    finally:
        if close_client:
            await client.aclose()

    if not (200 <= resp.status_code < 300):
        return fail_open and resp.status_code >= 500
    success_path = str(o.get("success_path") or "success")
    if success_path == "*":
        return True
    try:
        data: Any = resp.json()
    except ValueError:
        return False

    found, val = _json_path(data, success_path)
    if not (found and bool(val)):
        return False
    score_path, min_score = str(o.get("score_path") or ""), o.get("min_score")
    if score_path and min_score is not None:
        s_found, s_val = _json_path(data, score_path)
        try:
            return s_found and float(s_val) >= float(min_score)
        except (TypeError, ValueError):
            return False
    return True


async def _store_encrypted_secret(repo: Repository, blob: bytes, key_id: str, hint: str) -> None:
    await repo.set_setting(
        CAPTCHA_SETTING_SECRET_KEY,
        json.dumps(
            {"ct_b64": base64.b64encode(blob).decode("ascii"), "key_id": key_id, "hint": hint},
            ensure_ascii=True,
        ),
    )


INVALID_CONFIG_SOURCE = "db_invalid"


def _degraded_captcha(
    base_cfg: CaptchaConfig, fallback: CaptchaConfig | None, reason: str
) -> CaptchaConfig:
    """Keep protection in force when the stored CAPTCHA config cannot be used.

    Falling straight back to config.yaml would silently *disable* CAPTCHA for
    installations configured only through /admin (the shipped config.yaml has no
    captcha section).  Prefer the last known-good effective config held by the
    running process; only when there is none do we fall back, loudly.
    """
    if fallback is not None:
        logger.critical(
            "Stored CAPTCHA configuration is unusable (%s); keeping the last known-good "
            "configuration in force so protection is not silently disabled",
            reason,
        )
        return fallback
    logger.critical(
        "Stored CAPTCHA configuration is unusable (%s) and no known-good configuration "
        "exists yet; falling back to config.yaml -- CAPTCHA may be DISABLED. "
        "Stop the service and run 'aegiswol-webui disable-captcha' if locked out.",
        reason,
    )
    return replace(base_cfg, source=INVALID_CONFIG_SOURCE)


async def load_effective_captcha_config(
    repo: Repository,
    vault: TokenVault,
    base_cfg: CaptchaConfig,
    *,
    fallback: CaptchaConfig | None = None,
) -> CaptchaConfig:
    """Load the effective CAPTCHA config, never silently dropping protection.

    ``fallback`` is the last known-good effective config kept by the running
    process (see WebUIState.captcha_last_good).  CLI callers leave it unset.
    """
    raw_json = await repo.get_setting(CAPTCHA_SETTING_CONFIG_KEY, "")
    if not raw_json.strip():
        return base_cfg
    try:
        data = json.loads(raw_json)
        if not isinstance(data, dict):
            return _degraded_captcha(base_cfg, fallback, "stored config is not an object")
    except json.JSONDecodeError as exc:
        return _degraded_captcha(base_cfg, fallback, f"stored config is invalid JSON: {exc}")

    secret_plain, secret_hint = base_cfg.secret_key, base_cfg.secret_hint
    raw_sec = await repo.get_setting(CAPTCHA_SETTING_SECRET_KEY, "")
    if raw_sec.strip():
        try:
            s_obj = json.loads(raw_sec)
            if not isinstance(s_obj, dict):
                raise ValueError("stored secret is not an object")
            secret_plain = vault.decrypt_token(
                base64.b64decode(str(s_obj["ct_b64"]).encode("ascii")),
                key_id=str(s_obj["key_id"]),
                **_VAULT_ARGS,
            )
            secret_hint = str(s_obj.get("hint") or mask_token_hint(secret_plain))
        except (ValueError, KeyError, TypeError, AttributeError, VaultError) as exc:
            return _degraded_captcha(base_cfg, fallback, f"stored secret unusable: {exc}")

    try:
        return resolve_captcha_config(
            data, secret_key=secret_plain, secret_hint=secret_hint, source="db"
        )
    except ValidationError as exc:
        return _degraded_captcha(base_cfg, fallback, exc.message)


async def save_captcha_config_to_db(
    repo: Repository,
    vault: TokenVault,
    base_cfg: CaptchaConfig,
    raw_updates: dict[str, Any],
    *,
    new_secret_key: str = "",
    clear_db_secret: bool = False,
) -> CaptchaConfig:
    current = await load_effective_captcha_config(repo, vault, base_cfg)
    new_sec = new_secret_key.strip()
    eff_sec = new_sec or (base_cfg.secret_key if clear_db_secret else current.secret_key)
    eff_hint = (
        mask_token_hint(new_sec)
        if new_sec
        else (base_cfg.secret_hint if clear_db_secret else current.secret_hint)
    )
    resolved = resolve_captcha_config(
        raw_updates, secret_key=eff_sec, secret_hint=eff_hint, source="db"
    )
    if new_sec:
        await _store_encrypted_secret(repo, *vault.encrypt_token(new_sec, **_VAULT_ARGS))
    elif clear_db_secret:
        await repo.delete_setting(CAPTCHA_SETTING_SECRET_KEY)
    await repo.set_setting(
        CAPTCHA_SETTING_CONFIG_KEY, json.dumps(resolved.to_storage_dict(), ensure_ascii=True)
    )
    return resolved


async def reset_captcha_config_in_db(repo: Repository) -> None:
    await repo.delete_setting(CAPTCHA_SETTING_CONFIG_KEY)
    await repo.delete_setting(CAPTCHA_SETTING_SECRET_KEY)


async def rotate_captcha_secret_in_db(repo: Repository, vault: TokenVault) -> bool:
    raw_sec = await repo.get_setting(CAPTCHA_SETTING_SECRET_KEY, "")
    if not raw_sec.strip():
        return False
    s_obj = json.loads(raw_sec)
    blob, kid, hint = vault.reencrypt_to_primary(
        base64.b64decode(str(s_obj["ct_b64"]).encode("ascii")),
        old_key_id=str(s_obj["key_id"]),
        **_VAULT_ARGS,
    )
    await _store_encrypted_secret(repo, blob, kid, hint)
    return True

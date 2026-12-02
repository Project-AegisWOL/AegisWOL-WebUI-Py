"""Configuration loading, 0600 permission checks, and typed sections for AegisWOL WebUI.Py."""

from __future__ import annotations

import ipaddress
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from aegiswol_webui.auth.captcha import CaptchaConfig, resolve_captcha_config
from aegiswol_webui.crypto.vault import DEFAULT_KEY_ID, load_keyring_from_file, parse_master_key
from aegiswol_webui.errors import ConfigError
from aegiswol_webui.palettes import DEFAULT_PALETTE, PALETTE_IDS

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
VALID_REG_MODES = frozenset({"closed", "invite_only", "open"})
VALID_EGRESS_MODES = frozenset({"homelab", "public", "allowlist"})
VALID_LOCALES = frozenset({"zh-CN", "en-US"})
VALID_PALETTES = PALETTE_IDS
VALID_THEMES = frozenset({"system", "light", "dark"})
# '@name' in ui.favicon_url means a file in server.data_dir.
_FAVICON_FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


@dataclass(frozen=True, slots=True)
class ServerConfig:
    bind_host: str = "127.0.0.1"
    port: int = 8090
    public_base_url: str = "https://localhost:8090"
    allowed_origins: tuple[str, ...] = ()
    data_dir: Path = Path("/var/lib/aegiswol-webui")
    log_level: str = "INFO"


@dataclass(frozen=True, slots=True)
class SecurityConfig:
    vault_key_env: str = "AEGISWOL_WEBUI_VAULT_KEY"
    vault_key_file: Path = Path("/var/lib/aegiswol-webui/vault.key")
    session_ttl_hours: int = 168
    secure_cookies: bool = True
    # When True, unauthenticated form endpoints (setup/login/register/OAuth start)
    # reject requests with neither Origin nor Referer.  Off by default so scripted
    # clients keep working; enable for browser-only deployments.
    require_origin_header: bool = False


@dataclass(frozen=True, slots=True)
class GitHubOAuthConfig:
    enabled: bool = False
    display_name: str = "GitHub"
    client_id_env: str = "AEGISWOL_WEBUI_GITHUB_CLIENT_ID"
    client_secret_env: str = "AEGISWOL_WEBUI_GITHUB_CLIENT_SECRET"  # noqa: S105
    client_id: str = ""
    client_secret: str = ""
    authorize_url: str = "https://github.com/login/oauth/authorize"
    token_url: str = "https://github.com/login/oauth/access_token"  # noqa: S105
    user_api_url: str = "https://api.github.com/user"


@dataclass(frozen=True, slots=True)
class AuthConfig:
    registration_mode: str = "closed"
    allow_local_password: bool = True
    min_password_length: int = 10
    github_oauth: GitHubOAuthConfig = field(default_factory=GitHubOAuthConfig)
    captcha: CaptchaConfig = field(default_factory=CaptchaConfig)


@dataclass(frozen=True, slots=True)
class EgressConfig:
    mode: str = "homelab"
    allow_insecure_http: bool = False
    allow_private_networks: bool = True
    block_metadata_ips: bool = True
    allowed_hosts: tuple[str, ...] = ()
    request_timeout_seconds: int = 15


@dataclass(frozen=True, slots=True)
class FooterLink:
    label: str
    url: str

    @property
    def is_external(self) -> bool:
        return self.url.lower().startswith(("http://", "https://"))


def _validate_safe_url(raw_url: str, *, label: str, allow_empty: bool = False) -> str:
    """Accept only root-relative paths or http(s):// URLs; optionally allow empty."""
    s = raw_url.strip()
    if not s:
        if allow_empty:
            return ""
        raise ConfigError(f"Invalid {label} URL: {raw_url!r}")
    if len(s) > 512 or any(ord(c) < 32 for c in s):
        raise ConfigError(f"Invalid {label} URL: {raw_url!r}")
    if s.startswith("/"):
        if s.startswith("//") or "\\" in s:
            raise ConfigError(f"Invalid relative {label} URL: {raw_url!r}")
        return s
    parsed = urlparse(s)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
    ):
        raise ConfigError(f"{label} URL must be a relative path or http(s):// URL: {raw_url!r}")
    return s


def validate_footer_url(raw_url: str) -> str:
    """Validate a footer link URL, allowing only safe relative paths or http(s):// URLs."""
    return _validate_safe_url(raw_url, label="footer link")


def validate_favicon_url(raw_url: str) -> str:
    """Validate ui.favicon_url.

    An empty value falls back to the bundled default icon; '@name' refers to a file in server.data_dir; otherwise only
    root-relative paths or http(s):// URLs are accepted.
    """
    s = raw_url.strip()
    if s.startswith("@"):
        name = s[1:]
        if not _FAVICON_FILE_RE.fullmatch(name) or Path(name).name != name:
            raise ConfigError(f"Invalid favicon file name: {raw_url!r}")
        return s
    return _validate_safe_url(s, label="favicon", allow_empty=True)


def parse_footer_links(raw: Any) -> tuple[FooterLink, ...]:
    """Parse and validate a list of structured footer links ({label, url})."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError("ui.footer_links must be a list of {label, url} objects")
    if len(raw) > 12:
        raise ConfigError("ui.footer_links supports at most 12 links")
    links: list[FooterLink] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ConfigError("Each entry in ui.footer_links must be a mapping with label and url")
        label = str(item.get("label") or "").strip()[:64]
        url = validate_footer_url(str(item.get("url") or ""))
        if not label:
            raise ConfigError("Each footer link must have a non-empty label")
        links.append(FooterLink(label=label, url=url))
    return tuple(links)


@dataclass(frozen=True, slots=True)
class UIConfig:
    brand_title: str = "AegisWOL"
    default_locale: str = "zh-CN"
    default_palette: str = DEFAULT_PALETTE
    favicon_url: str = ""
    footer_text: str = ""
    footer_links: tuple[FooterLink, ...] = ()


@dataclass(frozen=True, slots=True)
class AppConfig:
    server: ServerConfig
    security: SecurityConfig
    auth: AuthConfig
    egress: EgressConfig
    ui: UIConfig
    trusted_proxy_networks: tuple[IPNetwork, ...]
    vault_primary_key_id: str
    vault_keyring: dict[str, bytes]


def check_file_permissions_0600(path: Path, label: str) -> None:
    """Ensure secret/config file is a regular file with 0600 (or 0400) permissions."""
    if not path.exists():
        raise ConfigError(f"{label} file not found: {path}")
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{label} path is not a regular file: {path}")
    mode = st.st_mode & 0o777
    # Checking only 0o077 let 0700 / 0500 pass a "must be 0600" check.
    # 0400 (owner read-only) is equally safe and accepted.
    if mode not in (0o600, 0o400):
        raise ConfigError(
            f"{label} file {path} has invalid permissions "
            f"({oct(mode)}); must be 0600 (or 0400 read-only)"
        )


def _check_not_temp_dir(path: Path, *, allow_temp_dir: bool) -> None:
    if allow_temp_dir:
        return
    resolved = path.resolve()
    tmp_roots = {
        Path("/tmp").resolve(),  # noqa: S108
        Path("/var/tmp").resolve(),  # noqa: S108
        Path(tempfile.gettempdir()).resolve(),
    }
    for root in tmp_roots:
        if resolved == root or root in resolved.parents:
            raise ConfigError(f"data_dir {path} must not be inside temporary directory {root}")


def _as_bool(raw: Any, *, section: str, key: str, default: bool) -> bool:
    """Parse a YAML/JSON-ish boolean strictly; never let the string "false" become True."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in {"1", "true", "yes", "on"}:
            return True
        if norm in {"0", "false", "no", "off", ""}:
            return False
    raise ConfigError(f"{section}.{key} must be a boolean (true/false), got {raw!r}")


def _as_int(raw: Any, *, section: str, key: str, default: int, lo: int, hi: int) -> int:
    """Parse a bounded integer config value, raising ConfigError instead of ValueError."""
    if raw is None:
        return default
    if isinstance(raw, bool) or (isinstance(raw, float) and not raw.is_integer()):
        raise ConfigError(f"{section}.{key} must be an integer, got {raw!r}")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{section}.{key} must be an integer, got {raw!r}") from exc
    if not lo <= value <= hi:
        raise ConfigError(f"{section}.{key} must be between {lo} and {hi}, got {value}")
    return value


def load_config(
    config_path: str | Path | None = None,
    *,
    allow_temp_dir: bool = False,
) -> AppConfig:
    """Load and validate AegisWOL WebUI configuration from YAML and environment."""
    resolved_path: Path | None = None
    raw_data: dict[str, Any] = {}

    env_cfg = os.environ.get("AEGISWOL_WEBUI_CONFIG_PATH")
    default_local = Path("config.yaml")
    target: str | Path | None = (
        config_path or env_cfg or (default_local if default_local.is_file() else None)
    )
    if target is not None:
        resolved_path = Path(target)
        check_file_permissions_0600(resolved_path, "Configuration")
        try:
            loaded = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ConfigError(f"Failed to parse YAML config {resolved_path}: {exc}") from exc
        if loaded is None:
            raw_data = {}
        elif isinstance(loaded, dict):
            raw_data = loaded
        else:
            raise ConfigError("Top-level YAML configuration must be a mapping")

    srv_raw = raw_data.get("server") or {}
    sec_raw = raw_data.get("security") or {}
    auth_raw = raw_data.get("auth") or {}
    egress_raw = raw_data.get("egress") or {}
    ui_raw = raw_data.get("ui") or {}

    if not all(isinstance(x, dict) for x in (srv_raw, sec_raw, auth_raw, egress_raw, ui_raw)):
        raise ConfigError("Config sections (server, security, auth, egress, ui) must be mappings")

    data_dir = Path(str(srv_raw.get("data_dir", "/var/lib/aegiswol-webui")))
    _check_not_temp_dir(data_dir, allow_temp_dir=allow_temp_dir)

    port = _as_int(srv_raw.get("port"), section="server", key="port", default=8090, lo=1, hi=65535)

    public_base_url = str(srv_raw.get("public_base_url", f"https://localhost:{port}")).rstrip("/")
    if not public_base_url.startswith(("https://", "http://")):
        raise ConfigError("server.public_base_url must start with https:// or http://")

    raw_proxies = srv_raw.get("trusted_proxies", ["127.0.0.1", "::1"])
    if not isinstance(raw_proxies, list) or not all(isinstance(p, str) for p in raw_proxies):
        raise ConfigError("server.trusted_proxies must be a list of IP/CIDR strings")
    proxy_nets: list[IPNetwork] = []
    for item in raw_proxies:
        try:
            proxy_nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ConfigError(f"Invalid trusted proxy network {item!r}: {exc}") from exc

    raw_origins = srv_raw.get("allowed_origins", [])
    if not isinstance(raw_origins, list) or not all(isinstance(o, str) for o in raw_origins):
        raise ConfigError("server.allowed_origins must be a list of origin strings")
    allowed_origins: list[str] = []
    for item in raw_origins:
        origin = item.strip().rstrip("/")
        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError(f"Invalid allowed origin {item!r} (expected scheme://host[:port])")
        if parsed.username or parsed.password or parsed.path not in {"", "/"}:
            raise ConfigError(f"Invalid allowed origin {item!r} (no credentials or path allowed)")
        norm = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if norm not in allowed_origins:
            allowed_origins.append(norm)

    server_cfg = ServerConfig(
        bind_host=str(srv_raw.get("bind_host", "127.0.0.1")),
        port=port,
        public_base_url=public_base_url,
        allowed_origins=tuple(allowed_origins),
        data_dir=data_dir,
        log_level=str(srv_raw.get("log_level", "INFO")).upper(),
    )

    default_vault_file = data_dir / "vault.key"
    vault_file = Path(str(sec_raw.get("vault_key_file", str(default_vault_file))))
    session_ttl_hours = _as_int(
        sec_raw.get("session_ttl_hours"),
        section="security",
        key="session_ttl_hours",
        default=168,
        lo=1,
        hi=8760,
    )

    security_cfg = SecurityConfig(
        vault_key_env=str(sec_raw.get("vault_key_env", "AEGISWOL_WEBUI_VAULT_KEY")),
        vault_key_file=vault_file,
        session_ttl_hours=session_ttl_hours,
        secure_cookies=_as_bool(
            sec_raw.get("secure_cookies"),
            section="security",
            key="secure_cookies",
            default=True,
        ),
        require_origin_header=_as_bool(
            sec_raw.get("require_origin_header"),
            section="security",
            key="require_origin_header",
            default=False,
        ),
    )

    # Resolve Vault key: env takes priority over file
    env_vault_val = os.environ.get(security_cfg.vault_key_env, "").strip()
    if env_vault_val:
        if ":" in env_vault_val:
            kid, kraw = env_vault_val.split(":", 1)
            primary_key_id = kid.strip() or DEFAULT_KEY_ID
            primary_key = parse_master_key(kraw)
        else:
            primary_key_id = DEFAULT_KEY_ID
            primary_key = parse_master_key(env_vault_val)
        keyring: dict[str, bytes] = {primary_key_id: primary_key}
        if vault_file.exists():
            _, file_ring = load_keyring_from_file(vault_file)
            for k, v in file_ring.items():
                keyring.setdefault(k, v)
    else:
        primary_key_id, keyring = load_keyring_from_file(vault_file)

    reg_mode = str(auth_raw.get("registration_mode", "closed"))
    if reg_mode not in VALID_REG_MODES:
        raise ConfigError(f"auth.registration_mode must be one of {sorted(VALID_REG_MODES)}")

    min_pw_len = _as_int(
        auth_raw.get("min_password_length"),
        section="auth",
        key="min_password_length",
        default=10,
        lo=8,
        hi=128,
    )

    gh_raw = auth_raw.get("github_oauth") or {}
    if not isinstance(gh_raw, dict):
        raise ConfigError("auth.github_oauth must be a mapping")
    gh_enabled = _as_bool(
        gh_raw.get("enabled"),
        section="auth.github_oauth",
        key="enabled",
        default=False,
    )
    gh_cid_env = str(gh_raw.get("client_id_env", "AEGISWOL_WEBUI_GITHUB_CLIENT_ID"))
    gh_sec_env = str(gh_raw.get("client_secret_env", "AEGISWOL_WEBUI_GITHUB_CLIENT_SECRET"))
    gh_cid = str(gh_raw.get("client_id") or os.environ.get(gh_cid_env, "")).strip()
    gh_sec = str(gh_raw.get("client_secret") or os.environ.get(gh_sec_env, "")).strip()
    if gh_enabled and (not gh_cid or not gh_sec):
        raise ConfigError(
            f"GitHub OAuth is enabled but credentials are missing "
            f"(set {gh_cid_env} and {gh_sec_env})"
        )

    gh_cfg = GitHubOAuthConfig(
        enabled=gh_enabled,
        display_name=str(gh_raw.get("display_name", "GitHub")),
        client_id_env=gh_cid_env,
        client_secret_env=gh_sec_env,
        client_id=gh_cid,
        client_secret=gh_sec,
        authorize_url=str(gh_raw.get("authorize_url", "https://github.com/login/oauth/authorize")),
        token_url=str(gh_raw.get("token_url", "https://github.com/login/oauth/access_token")),
        user_api_url=str(gh_raw.get("user_api_url", "https://api.github.com/user")),
    )

    cap_raw = auth_raw.get("captcha") or {}
    if not isinstance(cap_raw, dict):
        raise ConfigError("auth.captcha must be a mapping")
    cap_site_env = str(cap_raw.get("site_key_env", "AEGISWOL_WEBUI_CAPTCHA_SITE_KEY"))
    cap_sec_env = str(cap_raw.get("secret_key_env", "AEGISWOL_WEBUI_CAPTCHA_SECRET_KEY"))
    cap_site_val = str(cap_raw.get("site_key") or os.environ.get(cap_site_env, "")).strip()
    cap_sec_val = str(cap_raw.get("secret_key") or os.environ.get(cap_sec_env, "")).strip()
    cap_merged = dict(cap_raw)
    if cap_site_val:
        cap_merged["site_key"] = cap_site_val
    captcha_cfg = resolve_captcha_config(
        cap_merged,
        secret_key=cap_sec_val,
        source="config",
        strict_config_error=True,
    )

    auth_cfg = AuthConfig(
        registration_mode=reg_mode,
        allow_local_password=_as_bool(
            auth_raw.get("allow_local_password"),
            section="auth",
            key="allow_local_password",
            default=True,
        ),
        min_password_length=min_pw_len,
        github_oauth=gh_cfg,
        captcha=captcha_cfg,
    )

    egress_mode = str(egress_raw.get("mode", "homelab"))
    if egress_mode not in VALID_EGRESS_MODES:
        raise ConfigError(f"egress.mode must be one of {sorted(VALID_EGRESS_MODES)}")
    req_timeout = _as_int(
        egress_raw.get("request_timeout_seconds"),
        section="egress",
        key="request_timeout_seconds",
        default=15,
        lo=2,
        hi=60,
    )
    allowed_hosts_raw = egress_raw.get("allowed_hosts", [])
    if not isinstance(allowed_hosts_raw, list) or not all(
        isinstance(h, str) for h in allowed_hosts_raw
    ):
        raise ConfigError("egress.allowed_hosts must be a list of strings")

    allow_priv = _as_bool(
        egress_raw.get("allow_private_networks"),
        section="egress",
        key="allow_private_networks",
        default=egress_mode == "homelab",
    )
    allow_http = _as_bool(
        egress_raw.get("allow_insecure_http"),
        section="egress",
        key="allow_insecure_http",
        default=False,
    )
    if allow_http:
        import logging

        logging.getLogger(__name__).warning(
            "egress.allow_insecure_http is enabled: plain http:// upstream URLs are permitted"
        )
    egress_cfg = EgressConfig(
        mode=egress_mode,
        allow_insecure_http=allow_http,
        allow_private_networks=allow_priv,
        block_metadata_ips=_as_bool(
            egress_raw.get("block_metadata_ips"),
            section="egress",
            key="block_metadata_ips",
            default=True,
        ),
        allowed_hosts=tuple(h.strip().lower() for h in allowed_hosts_raw if h.strip()),
        request_timeout_seconds=req_timeout,
    )

    locale = str(ui_raw.get("default_locale", "zh-CN"))
    if locale not in VALID_LOCALES:
        raise ConfigError(f"ui.default_locale must be one of {sorted(VALID_LOCALES)}")
    palette = str(ui_raw.get("default_palette", DEFAULT_PALETTE))
    if palette not in VALID_PALETTES:
        raise ConfigError(f"ui.default_palette must be one of {sorted(VALID_PALETTES)}")

    favicon_url = validate_favicon_url(str(ui_raw.get("favicon_url") or ""))
    footer_text = str(ui_raw.get("footer_text") or "").strip()[:240]
    footer_links = parse_footer_links(ui_raw.get("footer_links"))

    ui_cfg = UIConfig(
        brand_title=str(ui_raw.get("brand_title", "AegisWOL")),
        default_locale=locale,
        default_palette=palette,
        favicon_url=favicon_url,
        footer_text=footer_text,
        footer_links=footer_links,
    )

    return AppConfig(
        server=server_cfg,
        security=security_cfg,
        auth=auth_cfg,
        egress=egress_cfg,
        ui=ui_cfg,
        trusted_proxy_networks=tuple(proxy_nets),
        vault_primary_key_id=primary_key_id,
        vault_keyring=keyring,
    )

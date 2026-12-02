"""An empty ui.favicon_url uses the bundled default icon; a configured URL overrides it."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
import yaml

from aegiswol_webui.app import create_app
from aegiswol_webui.config import (
    AppConfig,
    AuthConfig,
    ConfigError,
    EgressConfig,
    SecurityConfig,
    ServerConfig,
    UIConfig,
    load_config,
    validate_favicon_url,
)
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import generate_vault_key_b64, parse_master_key


def _config(tmp_path: Path, favicon_url: str = "") -> AppConfig:
    return AppConfig(
        server=ServerConfig(data_dir=tmp_path / "data", public_base_url="http://testserver"),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(registration_mode="closed"),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(favicon_url=favicon_url),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": parse_master_key(generate_vault_key_b64())},
    )


def test_validate_favicon_url() -> None:
    assert validate_favicon_url("") == ""
    assert validate_favicon_url("   ") == ""
    assert validate_favicon_url("/static/brand.png") == "/static/brand.png"
    assert (
        validate_favicon_url("https://cdn.example.com/favicon.ico")
        == "https://cdn.example.com/favicon.ico"
    )
    assert validate_favicon_url("@favicon.png") == "@favicon.png"
    assert validate_favicon_url("@my-icon_v2.svg") == "@my-icon_v2.svg"
    for bad in (
        "javascript:alert(1)",
        "data:image/svg+xml,<svg/>",
        "//evil.example/icon.png",
        "http://user:pass@example.com/icon.png",
        "/bad\\path",
        "/icon\n.png",
        "a" * 513,
        "@",
        "@../escape.png",
        "@foo/bar.png",
        "@.hidden",
    ):
        with pytest.raises(ConfigError):
            validate_favicon_url(bad)


def test_load_config_reads_favicon_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGISWOL_WEBUI_VAULT_KEY", generate_vault_key_b64())
    cfg_path = tmp_path / "config.yaml"

    def write(value: str) -> Path:
        doc = {
            "server": {
                "data_dir": str(tmp_path / "data"),
                "public_base_url": "http://testserver",
            },
            "security": {"secure_cookies": "false", "require_origin_header": "false"},
            "ui": {"favicon_url": value},
        }
        cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        return cfg_path

    assert load_config(write("/static/brand.png"), allow_temp_dir=True).ui.favicon_url == (
        "/static/brand.png"
    )
    assert load_config(write("@favicon.png"), allow_temp_dir=True).ui.favicon_url == (
        "@favicon.png"
    )
    assert load_config(write(""), allow_temp_dir=True).ui.favicon_url == ""
    with pytest.raises(ConfigError, match="favicon URL"):
        load_config(write("javascript:alert(1)"), allow_temp_dir=True)


@pytest.mark.parametrize(
    ("favicon_url", "expected"),
    [
        ("", '<link rel="icon" href="/static/default_favicon.svg">'),
        ("/static/brand.png", '<link rel="icon" href="/static/brand.png">'),
        ("@favicon.png", '<link rel="icon" href="/brand/icon/favicon.png">'),
    ],
)
async def test_favicon_link_rendered_by_base_template(
    tmp_path: Path, favicon_url: str, expected: str
) -> None:
    """Exactly one icon link is emitted; a custom URL replaces the default href."""
    app = create_app(_config(tmp_path, favicon_url), password_hasher=PasswordHasher())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            page = await client.get("/setup")
            assert page.status_code == 200
            assert expected in page.text
            assert page.text.count('rel="icon"') == 1
            if favicon_url:
                assert "/static/default_favicon.svg" not in page.text


async def test_bundled_default_favicon_is_served(tmp_path: Path) -> None:
    """The fallback href points at a real packaged asset, not a dead link."""
    app = create_app(_config(tmp_path, ""), password_hasher=PasswordHasher())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            res = await client.get("/static/default_favicon.svg")
            assert res.status_code == 200
            assert res.headers["content-type"].startswith("image/svg+xml")
            assert b"<svg" in res.content
            assert "X-Content-Type-Options" in res.headers


async def test_favicon_url_is_html_escaped(tmp_path: Path) -> None:
    """A quote in the configured URL must not break out of the href attribute."""
    url = 'https://cdn.example.com/icon.png"onload="alert(1)'
    app = create_app(_config(tmp_path, url), password_hasher=PasswordHasher())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            page = await client.get("/setup")
            assert page.status_code == 200
            assert "&#34;onload=&#34;" in page.text
            assert 'onload="alert(1)"' not in page.text


async def test_brand_icon_route_serves_data_dir_without_image_rebuild(tmp_path: Path) -> None:
    """'@favicon.png' is served from data_dir (the Docker volume), not the image."""
    cfg = _config(tmp_path, "@favicon.png")
    cfg.server.data_dir.mkdir(parents=True, exist_ok=True)
    png = b"\x89PNG\r\n\x1a\n" + b"payload"
    (cfg.server.data_dir / "favicon.png").write_bytes(png)

    app = create_app(cfg, password_hasher=PasswordHasher())
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            res = await client.get("/brand/icon/favicon.png")
            assert res.status_code == 200
            assert res.headers["content-type"] == "image/png"
            assert res.content == png
            assert (await client.get("/brand/icon/missing.png")).status_code == 404
            # Encoded traversal must be rejected before touching the filesystem.
            assert (await client.get("/brand/icon/%2e%2e%2fconfig.yaml")).status_code == 404

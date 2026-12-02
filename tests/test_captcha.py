"""Tests for the lean, extensible CAPTCHA framework, presets, CSP, WebUI routes, Admin UI, and CLI."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import yaml

from aegiswol_webui.app import create_app
from aegiswol_webui.auth.captcha import (
    CAPTCHA_SETTING_CONFIG_KEY,
    CAPTCHA_SETTING_SECRET_KEY,
    build_csp_header,
    load_effective_captcha_config,
    resolve_captcha_config,
    save_captcha_config_to_db,
    verify_captcha_token,
)
from aegiswol_webui.auth.sessions import (
    ANON_CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    derive_csrf_token,
)
from aegiswol_webui.cli import main as cli_main
from aegiswol_webui.config import (
    AppConfig,
    AuthConfig,
    EgressConfig,
    GitHubOAuthConfig,
    SecurityConfig,
    ServerConfig,
    UIConfig,
    load_config,
)
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import TokenVault, generate_vault_key_b64, parse_master_key
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import ValidationError

FAST_HASHER = PasswordHasher(memory_cost=8192, iterations=1, lanes=1)


def _make_cfg(
    tmp_path: Path,
    *,
    captcha_raw: dict[str, object] | None = None,
    captcha_secret: str = "",
    github_enabled: bool = False,
) -> AppConfig:
    key = parse_master_key(generate_vault_key_b64())
    return AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(
            registration_mode="invite_only",
            min_password_length=10,
            github_oauth=GitHubOAuthConfig(
                enabled=github_enabled,
                client_id="gh-cid" if github_enabled else "",
                client_secret="gh-sec" if github_enabled else "",
            ),
            captcha=resolve_captcha_config(captcha_raw or {}, secret_key=captcha_secret),
        ),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )


async def test_presets_and_custom_provider_verification() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "cloudflare.com" in u:
            b = parse_qs(req.content.decode())
            return httpx.Response(
                200, json={"success": b.get("response") == ["cf-ok"] and b.get("secret") == ["s1"]}
            )
        if "recaptcha/api/siteverify" in u:
            tok = parse_qs(req.content.decode()).get("response", [""])[0]
            if tok == "v3-hi":
                return httpx.Response(200, json={"success": True, "score": 0.9})
            if tok == "v3-lo":
                return httpx.Response(200, json={"success": True, "score": 0.2})
            return httpx.Response(200, json={"success": tok == "v2-ok"})
        if "api.hcaptcha.com" in u:
            b = parse_qs(req.content.decode())
            return httpx.Response(
                200, json={"success": b.get("sitekey") == ["hc-k"] and b.get("response") == ["ok"]}
            )
        if "cap.home.arpa" in u:
            d = json.loads(req.content.decode())
            return httpx.Response(
                200, json={"success": d == {"secret": "cs", "response": "cap-ok"}}
            )
        if "custom.local" in u:
            d = json.loads(req.content.decode())
            ok = req.headers.get("x-key") == "k" and d.get("pow") == "p1" and d.get("v") == 2
            return httpx.Response(200, json={"data": {"ok": ok}})
        return httpx.Response(204 if "2xx.local" in u else 500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as cli:
        cf = resolve_captcha_config(
            {"enabled": True, "provider": "turnstile", "site_key": "0x4A"}, secret_key="s1"
        )
        assert await verify_captcha_token(cf, token="cf-ok", remote_ip="1.2.3.4", http_client=cli)
        assert not await verify_captcha_token(cf, token="bad", http_client=cli)
        assert "https://challenges.cloudflare.com" in build_csp_header(cf)

        rv3 = resolve_captcha_config(
            {"enabled": True, "provider": "recaptcha_v3", "site_key": "6Le"}, secret_key="s2"
        )
        assert await verify_captcha_token(rv3, token="v3-hi", http_client=cli)
        assert not await verify_captcha_token(rv3, token="v3-lo", http_client=cli)

        hc = resolve_captcha_config(
            {"enabled": True, "provider": "hcaptcha", "site_key": "hc-k"}, secret_key="s3"
        )
        assert await verify_captcha_token(hc, token="ok", http_client=cli)

        cap = resolve_captcha_config(
            {"enabled": True, "provider": "cap", "api_endpoint": "https://cap.home.arpa/k1"},
            secret_key="cs",
        )
        assert await verify_captcha_token(cap, token="cap-ok", http_client=cli)
        assert "worker-src 'self' blob:" in build_csp_header(cap)
        assert "https://cap.home.arpa" in build_csp_header(cap)

        custom = resolve_captcha_config(
            {
                "enabled": True,
                "provider": "custom",
                "widget_html": "<div></div>",
                "verify_url": "https://custom.local/v",
                "verify_format": "json",
                "script_url": "/widgets/example.js",
                "widget_options": {"adapter": "ExampleCaptcha.mount"},
                "verify_options": {
                    "secret_header": "X-Key",
                    "token_param": "pow",
                    "params": {"v": 2},
                    "success_path": "data.ok",
                },
            },
            secret_key="k",
        )
        assert await verify_captcha_token(custom, token="p1", http_client=cli)
        assert not await verify_captcha_token(custom, token="wrong", http_client=cli)
        assert resolve_captcha_config(custom.to_storage_dict(), secret_key="k") == custom

        s2xx = resolve_captcha_config(
            {
                "enabled": True,
                "provider": "custom",
                "widget_html": "<div></div>",
                "verify_url": "https://2xx.local/v",
                "verify_options": {"secret_in": "none", "success_path": "*"},
            }
        )
        assert await verify_captcha_token(s2xx, token="x", http_client=cli)

        f_open = resolve_captcha_config(
            {
                "enabled": True,
                "provider": "custom",
                "widget_html": "<div></div>",
                "verify_url": "https://down.local/v",
                "verify_options": {"secret_in": "none", "fail_open": True},
            }
        )
        assert await verify_captcha_token(f_open, token="x", http_client=cli)

    with pytest.raises(ValidationError, match="metadata"):
        resolve_captcha_config(
            {
                "enabled": True,
                "widget_html": "<div/>",
                "verify_url": "http://169.254.169.254/x",
                "verify_options": {"secret_in": "none"},
            }
        )
    with pytest.raises(ValidationError, match="CSP"):
        resolve_captcha_config({"csp_origins": "https://ok.test; evil"})
    with pytest.raises(ValidationError, match="headers"):
        resolve_captcha_config({"verify_options": {"headers": "not-a-dict"}})
    with pytest.raises(ValidationError, match="min_score"):
        resolve_captcha_config({"verify_options": {"min_score": 2.5}})
    assert "frame-src" not in build_csp_header(resolve_captcha_config({}))


@pytest.mark.parametrize(
    ("peer", "expected_ip"),
    [("fe80::1%eth0", "fe80::1"), ("unix-socket", None), ("2001:db8::1", "2001:db8::1")],
)
async def test_hcaptcha_setup_sends_valid_client_ip_and_logs_rejections(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, peer: str, expected_ip: str | None
) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "POST"
        assert str(req.url) == "https://api.hcaptcha.com/siteverify"
        params = parse_qs(req.content.decode())
        token = params.pop("response")
        expected = {"secret": ["hc-secret"], "sitekey": ["hc-key"]}
        if expected_ip is not None:
            expected["remoteip"] = [expected_ip]
        assert params == expected
        if token == ["expired-token"]:
            return httpx.Response(
                200,
                json={"success": False, "error-codes": ["expired-input-response", "expired-token"]},
            )
        assert token == ["fresh-token"]
        return httpx.Response(200, json={"success": True})

    cfg = _make_cfg(
        tmp_path,
        captcha_raw={
            "enabled": True,
            "provider": "hcaptcha",
            "site_key": "hc-key",
            "scopes": ["setup"],
            "verify_options": {"sitekey_param": "sitekey", "timeout": None},
        },
        captcha_secret="hc-secret",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as verifier:
        app = create_app(cfg, password_hasher=FAST_HASHER, captcha_http_client=verifier)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=(peer, 1234)),
                base_url="http://testserver",
            ) as client,
        ):
            setup = await client.get("/setup")
            assert 'data-token-field="h-captcha-response"' in setup.text
            data = {
                "anon_csrf_token": client.cookies[ANON_CSRF_COOKIE_NAME],
                "username": "admin",
                "display_name": "Admin",
                "password": "StrongPassword123!",
            }
            denied = await client.post(
                "/setup", data=data | {"h-captcha-response": "expired-token"}
            )
            assert denied.status_code == 400
            assert "expired-input-response" in caplog.text
            assert "expired-token" not in caplog.text
            assert "hc-secret" not in caplog.text

            accepted = await client.post(
                "/setup", data=data | {"h-captcha-response": "fresh-token"}
            )
            assert accepted.status_code == 303
            assert SESSION_COOKIE_NAME in accepted.cookies


async def test_failed_captcha_key_change_keeps_the_previous_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    base = cfg.auth.captcha
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        repo, vault = app.state.webui.repo, app.state.webui.vault
        options = {"enabled": True, "provider": "hcaptcha", "site_key": "old-site"}
        original = await save_captcha_config_to_db(
            repo, vault, base, options, new_secret_key="old-secret"
        )
        legacy = original.to_storage_dict()
        del legacy["widget_options"]
        await repo.set_setting(CAPTCHA_SETTING_CONFIG_KEY, json.dumps(legacy))
        writing_config = asyncio.Event()
        reading_config = asyncio.Event()
        finish_write = asyncio.Event()
        set_setting = repo.set_setting

        async def fail_config_write(key: str, value: str) -> None:
            if key == CAPTCHA_SETTING_CONFIG_KEY:
                writing_config.set()
                await finish_write.wait()
                raise RuntimeError("failed to write configuration")
            await set_setting(key, value)

        async def load_config_during_write():
            reading_config.set()
            return await load_effective_captcha_config(repo, vault, base)

        monkeypatch.setattr(repo, "set_setting", fail_config_write)
        saving = asyncio.create_task(
            save_captcha_config_to_db(
                repo, vault, base, options | {"site_key": "new-site"}, new_secret_key="new-secret"
            )
        )
        await writing_config.wait()
        loading = asyncio.create_task(load_config_during_write())
        await reading_config.wait()
        finish_write.set()
        with pytest.raises(RuntimeError, match="failed to write configuration"):
            await saving
        latest = await loading
        assert latest == original


async def test_webui_captcha_routes_and_admin_live_settings(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if "cloudflare.com" in str(req.url):
            b = parse_qs(req.content.decode())
            return httpx.Response(
                200,
                json={"success": b.get("response") == ["cf-ok"] and b.get("secret") == ["cf-sec"]},
            )
        d = json.loads(req.content.decode())
        return httpx.Response(
            200,
            json={"success": d.get("response") == "cap-ok" and d.get("secret") == "cap-sec"},
        )

    cap_cli = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cfg = _make_cfg(
        tmp_path,
        captcha_raw={
            "enabled": True,
            "provider": "cap",
            "scopes": ["setup"],
            "api_endpoint": "https://cap.lan/s1/",
        },
        captcha_secret="cap-sec",
        github_enabled=True,
    )
    app = create_app(cfg, password_hasher=FAST_HASHER, captcha_http_client=cap_cli)

    async with app.router.lifespan_context(app):
        st = app.state.webui
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as c:
            # 1. /setup protected by Cap; anonymous double-submit CSRF token is issued on GET
            assert "<cap-widget" in (await c.get("/setup")).text
            anon_csrf = c.cookies.get(ANON_CSRF_COOKIE_NAME)
            assert anon_csrf
            assert (
                await c.post(
                    "/setup",
                    data={
                        "anon_csrf_token": anon_csrf,
                        "username": "admin",
                        "display_name": "A",
                        "password": "StrongPassword123!",
                    },
                )
            ).status_code == 400
            r_setup = await c.post(
                "/setup",
                data={
                    "anon_csrf_token": anon_csrf,
                    "username": "admin",
                    "display_name": "Admin",
                    "password": "StrongPassword123!",
                    "cap-token": "cap-ok",
                },
            )
            assert r_setup.status_code == 303
            admin_ck = r_setup.cookies.get(SESSION_COOKIE_NAME)
            assert admin_ck
            c.cookies.set(SESSION_COOKIE_NAME, admin_ck)
            sp = await st.repo.get_active_session_by_token(admin_ck)
            assert sp is not None
            csrf = derive_csrf_token(sp[0].csrf_secret, sp[0].id)

            # 2. Admin saves Turnstile config live; secret encrypted & write-only
            assert (
                await c.post(
                    "/admin/captcha",
                    data={
                        "csrf_token": csrf,
                        "enabled": "1",
                        "provider": "turnstile",
                        "scopes": ["login", "register", "oauth_login", "password_change"],
                        "site_key": "0x4_TEST",
                        "secret_key": "cf-sec",
                    },
                )
            ).status_code == 303
            assert "cf-sec" not in await st.repo.get_setting(CAPTCHA_SETTING_SECRET_KEY, "")
            assert "cf-sec" not in (await c.get("/admin")).text

            # 3. Password change requires CAPTCHA
            await c.post(
                "/settings/password",
                data={
                    "csrf_token": csrf,
                    "current_password": "StrongPassword123!",
                    "new_password": "NewPassword456!",
                },
            )
            u1 = await st.repo.get_user_by_id(sp[1].id)
            assert u1 and FAST_HASHER.verify_password("StrongPassword123!", u1.password_hash)

            await c.post(
                "/settings/password",
                data={
                    "csrf_token": csrf,
                    "current_password": "StrongPassword123!",
                    "new_password": "NewPassword456!",
                    "cf-turnstile-response": "cf-ok",
                },
            )
            u2 = await st.repo.get_user_by_id(sp[1].id)
            assert u2 and FAST_HASHER.verify_password("NewPassword456!", u2.password_hash)

            # 4. Login, OAuth login, Register (invite preserved on failure)
            await st.repo.set_setting("registration_mode", "invite_only")
            inv, _ = await st.repo.create_invite_code(created_by_user_id=sp[1].id, max_uses=1)
            c.cookies.clear()
            assert (
                await c.post("/login", data={"identifier": "admin", "password": "NewPassword456!"})
            ).status_code == 400
            assert (
                await c.post(
                    "/login",
                    data={
                        "identifier": "admin",
                        "password": "NewPassword456!",
                        "cf-turnstile-response": "cf-ok",
                    },
                )
            ).status_code == 303
            assert (await c.post("/auth/github/login", data={"intent": "login"})).status_code == 303
            assert (
                await c.post(
                    "/auth/github/login",
                    data={"intent": "login", "cf-turnstile-response": "cf-ok"},
                )
            ).status_code == 302
            hx = {"HX-Request": "true"}
            for intent, path in [("login", "/login"), ("register", "/register")]:
                oauth_params = {"intent": intent, "invite_code": inv}
                denied = await c.post("/auth/github/login", headers=hx, data=oauth_params)
                assert denied.status_code == 204
                retry = urlsplit(denied.headers["HX-Redirect"])
                assert retry.path == path
                retry_params = parse_qs(retry.query)
                assert retry_params["msg"]
                assert retry_params["via"] == ["github"]
                allowed = await c.post(
                    "/auth/github/login",
                    headers=hx,
                    data=oauth_params | {"cf-turnstile-response": "cf-ok"},
                )
                assert allowed.status_code == 204
                assert allowed.headers["HX-Redirect"].startswith(
                    "https://github.com/login/oauth/authorize?"
                )

            assert (
                await c.post(
                    "/register",
                    data={
                        "invite_code": inv,
                        "username": "bob",
                        "display_name": "Bob",
                        "password": "BobPassword123!",
                        "cf-turnstile-response": "wrong",
                    },
                )
            ).status_code == 400
            assert await st.repo.peek_invite_code_valid(inv) is True

            r_reg = await c.post(
                "/register",
                data={
                    "invite_code": inv,
                    "username": "bob",
                    "display_name": "Bob",
                    "password": "BobPassword123!",
                    "cf-turnstile-response": "cf-ok",
                },
            )
            assert r_reg.status_code == 303
            assert await st.repo.peek_invite_code_valid(inv) is False

            # Non-admin denied; admin reset works
            bob_ck = r_reg.cookies.get(SESSION_COOKIE_NAME)
            assert bob_ck
            c.cookies.set(SESSION_COOKIE_NAME, bob_ck)
            bp = await st.repo.get_active_session_by_token(bob_ck)
            assert bp is not None
            assert (
                await c.post(
                    "/admin/captcha",
                    data={"csrf_token": derive_csrf_token(bp[0].csrf_secret, bp[0].id)},
                )
            ).status_code == 403

            c.cookies.clear()
            for path, scope in (("/login", "login"), ("/login?via=github", "oauth_login")):
                login_page = await c.get(path)
                assert login_page.status_code == 200
                assert login_page.text.count('data-aw-captcha-box="1"') == 1
                assert f'data-action="{scope}"' in login_page.text
                assert ('name="password"' in login_page.text) == (scope == "login")

            for path in ("/register", "/register?via=github"):
                registration_page = await c.get(path)
                assert registration_page.status_code == 200
                assert registration_page.text.count('data-aw-captcha-box="1"') == 1

            c.cookies.set(SESSION_COOKIE_NAME, admin_ck)
            assert (
                await c.post("/admin/captcha/reset", data={"csrf_token": csrf})
            ).status_code == 303
            assert (
                await load_effective_captcha_config(st.repo, st.vault, st.config.auth.captcha)
            ).source == "config"
    await cap_cli.aclose()


def test_yaml_cli_disable_captcha_and_vault_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import aegiswol_webui.config as cfg_mod

    monkeypatch.setattr(cfg_mod, "_check_not_temp_dir", lambda *a, **kw: None)
    monkeypatch.setenv("AEGISWOL_WEBUI_CAPTCHA_SECRET_KEY", "env-sec-7777")

    cfg_path, data_dir, vault_file = tmp_path / "config.yaml", tmp_path / "data", tmp_path / "v.key"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "server": {"data_dir": str(data_dir), "public_base_url": "https://ui.example.com"},
                "security": {"vault_key_file": str(vault_file)},
                "auth": {"captcha": {"enabled": True, "provider": "turnstile", "site_key": "0x4Y"}},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)

    loaded = load_config(cfg_path)
    assert loaded.auth.captcha.enabled and loaded.auth.captcha.secret_key == "env-sec-7777"

    async def _seed() -> None:
        db = DatabaseManager(data_dir)
        await db.connect()
        try:
            vault = TokenVault(
                loaded.vault_keyring[loaded.vault_primary_key_id],
                primary_key_id=loaded.vault_primary_key_id,
                historical_keys=loaded.vault_keyring,
            )
            await save_captcha_config_to_db(
                Repository(db.conn),
                vault,
                loaded.auth.captcha,
                {"enabled": True, "provider": "turnstile", "site_key": "0x4DB"},
                new_secret_key="db-sec-8888",
            )
        finally:
            await db.close()

    asyncio.run(_seed())
    vault_file.write_text(
        f"v2:{generate_vault_key_b64()}\n{vault_file.read_text(encoding='utf-8')}", encoding="utf-8"
    )
    os.chmod(vault_file, 0o600)

    assert cli_main(["rotate-vault-key", "--config", str(cfg_path)]) == 0
    assert cli_main(["disable-captcha", "--config", str(cfg_path)]) == 0

    reloaded = load_config(cfg_path)

    async def _check() -> None:
        db = DatabaseManager(data_dir)
        await db.connect()
        try:
            repo = Repository(db.conn)
            vault = TokenVault(
                reloaded.vault_keyring[reloaded.vault_primary_key_id],
                primary_key_id=reloaded.vault_primary_key_id,
                historical_keys=reloaded.vault_keyring,
            )
            assert (
                json.loads(await repo.get_setting(CAPTCHA_SETTING_SECRET_KEY, "{}"))["key_id"]
                == "v2"
            )
            eff = await load_effective_captcha_config(repo, vault, reloaded.auth.captcha)
            assert not eff.enabled and eff.secret_key == "db-sec-8888"
        finally:
            await db.close()

    asyncio.run(_check())

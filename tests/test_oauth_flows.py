"""Integration tests for GitHub OAuth2 (PKCE S256, state validation, invite gating, account linking, and anti-hijacking)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

from aegiswol_webui.app import create_app
from aegiswol_webui.auth.sessions import (
    ANON_CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    derive_csrf_token,
)
from aegiswol_webui.config import (
    AppConfig,
    AuthConfig,
    EgressConfig,
    GitHubOAuthConfig,
    SecurityConfig,
    ServerConfig,
    UIConfig,
)
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import generate_vault_key_b64, parse_master_key

FAST_HASHER = PasswordHasher(memory_cost=8192, iterations=1, lanes=1)


def _make_test_config(tmp_path: Path, *, reg_mode: str = "closed") -> AppConfig:
    key = parse_master_key(generate_vault_key_b64())
    return AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(
            vault_key_file=tmp_path / "vault.key",
            secure_cookies=False,
        ),
        auth=AuthConfig(
            registration_mode=reg_mode,
            min_password_length=10,
            github_oauth=GitHubOAuthConfig(
                enabled=True,
                client_id="gh-client-123",
                client_secret="gh-secret-456",
            ),
        ),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )


def _make_github_mock_client(
    *,
    gh_id: str = "9001",
    login: str = "octocat",
    email: str = "alice@example.com",
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login/oauth/access_token":
            body = parse_qs(request.content.decode("utf-8"))
            assert "code_verifier" in body
            return httpx.Response(200, json={"access_token": "gho_mock_access_token"})
        if request.url.path == "/user":
            return httpx.Response(
                200,
                json={
                    "id": int(gh_id),
                    "login": login,
                    "name": "Octo Cat",
                    "email": email,
                    "avatar_url": "https://avatars.githubusercontent.com/u/9001",
                },
            )
        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_github_oauth_anti_hijacking_and_explicit_account_linking(tmp_path: Path) -> None:
    cfg = _make_test_config(tmp_path, reg_mode="closed")
    gh_client = _make_github_mock_client(gh_id="9001", login="alice", email="alice@example.com")
    app = create_app(cfg, password_hasher=FAST_HASHER, oauth_http_client=gh_client)

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client,
    ):
        # 1. Initialize local admin user "alice" with email "alice@example.com"
        r_setup = await client.post(
            "/setup",
            data={
                "username": "alice",
                "display_name": "Alice Local",
                "email": "alice@example.com",
                "password": "StrongAdminPassword123",
            },
        )
        assert r_setup.status_code == 303
        admin_cookie = r_setup.cookies.get(SESSION_COOKIE_NAME)
        assert admin_cookie

        # 2. Unauthenticated attacker tries to log in via GitHub with matching email "alice@example.com"
        # Must NOT auto-merge into Alice's account!
        client.cookies.clear()
        r_start = await client.get("/auth/github/login")
        assert r_start.status_code == 302
        loc = urlparse(r_start.headers["location"])
        qs = parse_qs(loc.query)
        assert qs["code_challenge_method"] == ["S256"]
        state_val = qs["state"][0]

        r_cb = await client.get(f"/auth/github/callback?code=mock_code&state={state_val}")
        assert r_cb.status_code == 303
        assert "not+linked" in r_cb.headers["location"]
        assert SESSION_COOKIE_NAME not in r_cb.cookies

        # 3. Now Alice logs in and explicitly links her GitHub account from Settings
        client.cookies.set(SESSION_COOKIE_NAME, admin_cookie)
        r_link_start = await client.get("/auth/github/login?intent=link")
        assert r_link_start.status_code == 302
        link_state = parse_qs(urlparse(r_link_start.headers["location"]).query)["state"][0]

        r_link_cb = await client.get(f"/auth/github/callback?code=mock_code&state={link_state}")
        assert r_link_cb.status_code == 303
        assert "/settings" in r_link_cb.headers["location"]

        # 4. Now logging in via GitHub succeeds and issues a valid session for Alice
        client.cookies.clear()
        r_login_start = await client.get("/auth/github/login")
        login_state = parse_qs(urlparse(r_login_start.headers["location"]).query)["state"][0]
        r_login_cb = await client.get(f"/auth/github/callback?code=mock_code&state={login_state}")
        assert r_login_cb.status_code == 303
        assert r_login_cb.headers["location"] == "/"
        assert SESSION_COOKIE_NAME in r_login_cb.cookies
    await gh_client.aclose()


async def test_github_oauth_invite_registration_and_anti_lockout(tmp_path: Path) -> None:
    cfg = _make_test_config(tmp_path, reg_mode="invite_only")
    gh_client = _make_github_mock_client(gh_id="7777", login="bob_gh", email="bob@example.com")
    app = create_app(cfg, password_hasher=FAST_HASHER, oauth_http_client=gh_client)

    async with app.router.lifespan_context(app):
        state = app.state.webui
        admin = await state.repo.create_user(
            username="admin",
            display_name="Admin",
            password_hash=FAST_HASHER.hash_password("AdminPassword123!"),
            role="admin",
        )
        await state.repo.set_setting("registration_mode", "invite_only")
        invite_code, _ = await state.repo.create_invite_code(
            created_by_user_id=admin.id,
            max_uses=1,
            ttl_hours=24,
            note="Bob invite",
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            local_page = await client.get("/register")
            assert local_page.status_code == 200
            assert local_page.text.count('name="invite_code"') == 1
            assert 'name="password"' in local_page.text
            assert 'href="/register?via=github"' in local_page.text

            github_page = await client.get("/register?via=github")
            assert github_page.status_code == 200
            assert github_page.text.count('name="invite_code"') == 1
            assert 'name="password"' not in github_page.text
            assert '<form method="post" action="/auth/github/login"' in github_page.text
            anon_csrf = client.cookies.get(ANON_CSRF_COOKIE_NAME)
            assert anon_csrf

            r_start = await client.post(
                "/auth/github/login",
                data={
                    "intent": "register",
                    "invite_code": invite_code,
                    "anon_csrf_token": anon_csrf,
                },
            )
            assert r_start.status_code == 302
            st_val = parse_qs(urlparse(r_start.headers["location"]).query)["state"][0]

            r_cb = await client.get(f"/auth/github/callback?code=code123&state={st_val}")
            assert r_cb.status_code == 303
            assert "/servers" in r_cb.headers["location"]
            bob_cookie = r_cb.cookies.get(SESSION_COOKIE_NAME)
            assert bob_cookie

            # Bob has no local password yet; attempting to unlink his only OAuth identity must be refused
            client.cookies.set(SESSION_COOKIE_NAME, bob_cookie)
            sess_pair = await state.repo.get_active_session_by_token(bob_cookie)
            assert sess_pair is not None
            sess, bob_user = sess_pair
            csrf = derive_csrf_token(sess.csrf_secret, sess.id)
            idents = await state.repo.list_user_oauth_identities(bob_user.id)
            assert len(idents) == 1

            r_unlink = await client.post(
                f"/auth/github/unlink/{idents[0].id}",
                data={"csrf_token": csrf},
            )
            assert r_unlink.status_code == 303
            assert "only+sign-in+method" in r_unlink.headers["location"]
            assert len(await state.repo.list_user_oauth_identities(bob_user.id)) == 1
    await gh_client.aclose()

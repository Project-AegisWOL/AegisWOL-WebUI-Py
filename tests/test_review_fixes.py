"""Regression tests for the 2026-11-27 code review fixes.

Every test here replaces an ad-hoc PoC or a static finding from CODE_REVIEW.html.
The HTTP contract of the WebUI forms and the upstream /api/v1/admin/* API are
intentionally unchanged; these tests pin the internal invariants instead.
"""

from __future__ import annotations

import ast
import asyncio
import ipaddress
import json
import os
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi import Request
from starlette.datastructures import Headers

from aegiswol_webui.auth.captcha import (
    CAPTCHA_SETTING_CONFIG_KEY,
    CAPTCHA_SETTING_SECRET_KEY,
    INVALID_CONFIG_SOURCE,
    CaptchaConfig,
    _parse_options,
    build_csp_header,
    load_effective_captcha_config,
)
from aegiswol_webui.auth.oauth import exchange_github_code_for_profile
from aegiswol_webui.auth.sessions import resolve_client_ip
from aegiswol_webui.cli import build_parser
from aegiswol_webui.config import GitHubOAuthConfig, SecurityConfig, load_config
from aegiswol_webui.crypto.vault import TokenVault, generate_vault_key_b64, parse_master_key
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import ConfigError, WebUIError
from aegiswol_webui.i18n import TRANSLATIONS

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "aegiswol_webui"


async def _open_repo(tmp_path: Path) -> tuple[DatabaseManager, Repository]:
    db = DatabaseManager(tmp_path / "data")
    await db.connect()
    return db, Repository(db.conn)


def _server_kwargs() -> dict[str, object]:
    return {
        "admin_token_enc": b"x" * 40,
        "admin_token_key_id": "v1",
        "admin_token_hint": "hint",
    }


class _Boom(Exception):
    """Sentinel used to force a transaction rollback."""


# --- P0-2 / P1-8: shared aiosqlite connection -------------------------------


async def test_concurrent_writes_are_serialised(tmp_path: Path) -> None:
    """Two simultaneous create_server calls used to raise 'transaction within a transaction'."""
    db, repo = await _open_repo(tmp_path)
    try:
        user = await repo.create_user(
            username="tester", display_name="T", password_hash=None, role="admin"
        )
        results = await asyncio.gather(
            repo.create_server(
                server_id="s1",
                user_id=user.id,
                name="one",
                base_url="https://a",
                **_server_kwargs(),  # type: ignore[arg-type]
            ),
            repo.create_server(
                server_id="s2",
                user_id=user.id,
                name="two",
                base_url="https://b",
                **_server_kwargs(),  # type: ignore[arg-type]
            ),
            return_exceptions=True,
        )
        assert all(not isinstance(r, BaseException) for r in results), results
        servers = await repo.list_user_servers(user.id)
        assert len(servers) == 2
        assert sum(1 for s in servers if s.is_default) == 1
    finally:
        await db.close()


async def test_transaction_is_reentrant_and_atomic(tmp_path: Path) -> None:
    """Route-level transactions may wrap repository methods that also open one."""
    db, repo = await _open_repo(tmp_path)
    try:
        user = await repo.create_user(
            username="tester", display_name="T", password_hash=None, role="admin"
        )

        async def create(sid: str) -> None:
            await repo.create_server(
                server_id=sid,
                user_id=user.id,
                name=sid,
                base_url="https://a",
                **_server_kwargs(),  # type: ignore[arg-type]
            )

        async with repo.transaction():
            await create("s1")
            await create("s2")
        assert len(await repo.list_user_servers(user.id)) == 2

        with pytest.raises(_Boom):
            async with repo.transaction():
                await create("s3")
                raise _Boom()
        assert len(await repo.list_user_servers(user.id)) == 2
    finally:
        await db.close()


async def test_last_default_server_cannot_be_unset(tmp_path: Path) -> None:
    db, repo = await _open_repo(tmp_path)
    try:
        user = await repo.create_user(
            username="tester", display_name="T", password_hash=None, role="admin"
        )
        await repo.create_server(
            server_id="s1",
            user_id=user.id,
            name="one",
            base_url="https://a",
            **_server_kwargs(),  # type: ignore[arg-type]
        )
        await repo.update_server(
            user_id=user.id,
            server_id="s1",
            name="one",
            base_url="https://a",
            default_ttl_seconds=60,
            tls_verify=True,
            is_default=False,
        )
        servers = await repo.list_user_servers(user.id)
        assert sum(1 for s in servers if s.is_default) == 1
    finally:
        await db.close()


# --- P1-4: invite consumption must be atomic with user creation -------------


async def test_failed_registration_does_not_burn_invite_code(tmp_path: Path) -> None:
    db, repo = await _open_repo(tmp_path)
    try:
        admin = await repo.create_user(
            username="admin", display_name="A", password_hash=None, role="admin"
        )
        code, _ = await repo.create_invite_code(
            created_by_user_id=admin.id, max_uses=1, ttl_hours=72
        )
        assert await repo.peek_invite_code_valid(code)

        with pytest.raises(_Boom):
            async with repo.transaction():
                assert await repo.verify_and_consume_invite_code(code)
                raise _Boom()  # stands in for a late IntegrityError in create_user

        # The UPDATE was rolled back, so the code is still usable.
        assert await repo.peek_invite_code_valid(code)
        assert await repo.verify_and_consume_invite_code(code)
        assert not await repo.peek_invite_code_valid(code)
    finally:
        await db.close()


# --- P0-3: CAPTCHA must fail closed on a corrupt stored config --------------


async def test_captcha_keeps_last_known_good_config(tmp_path: Path) -> None:
    db, repo = await _open_repo(tmp_path)
    try:
        vault = TokenVault(parse_master_key(generate_vault_key_b64()))
        base = CaptchaConfig(enabled=False)
        good = CaptchaConfig(
            enabled=True,
            scopes=("login",),
            verify_url="https://x/verify",
            widget_html="<div></div>",
            secret_key="s",
            source="db",
        )
        await repo.set_setting(CAPTCHA_SETTING_CONFIG_KEY, json.dumps({"provider": "bogus"}))
        kept = await load_effective_captcha_config(repo, vault, base, fallback=good)
        assert kept.enabled is True and kept.source == "db"

        # Cold start with no known-good config must be explicit, not silently disabled.
        cold = await load_effective_captcha_config(repo, vault, base)
        assert cold.source == INVALID_CONFIG_SOURCE

        # A malformed secret record must not escape as TypeError.
        await repo.set_setting(CAPTCHA_SETTING_SECRET_KEY, json.dumps(["not", "dict"]))
        await repo.set_setting(
            CAPTCHA_SETTING_CONFIG_KEY,
            json.dumps(
                {
                    "enabled": True,
                    "verify_url": "https://x/v",
                    "widget_html": "<i></i>",
                    "scopes": ["login"],
                }
            ),
        )
        recovered = await load_effective_captcha_config(repo, vault, base, fallback=good)
        assert recovered.enabled is True
    finally:
        await db.close()


def test_captcha_boolean_options_are_strict() -> None:
    """bool("false") is True; fail_open / tls_verify must never be inverted."""
    opts = _parse_options({"fail_open": "false", "tls_verify": "false"}, {})
    assert opts["fail_open"] is False
    assert opts["tls_verify"] is False


# --- P1-1: X-Forwarded-For must not be spoofable ----------------------------


def _proxy_request(peer: str, xff: str | None) -> Request:
    headers = {"x-forwarded-for": xff} if xff else {}
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/login",
            "headers": Headers(headers).raw,
            "query_string": b"",
            "client": (peer, 12345),
        }
    )


def test_xff_walks_right_to_left_past_trusted_proxies() -> None:
    nets = (ipaddress.ip_network("127.0.0.1"), ipaddress.ip_network("10.0.0.0/8"))
    # nginx appends its peer; the leftmost hop is fully attacker-controlled.
    assert (
        resolve_client_ip(_proxy_request("10.0.0.2", "1.2.3.4, 203.0.113.9, 10.0.0.2"), nets)
        == "203.0.113.9"
    )
    assert resolve_client_ip(_proxy_request("10.0.0.2", "1.2.3.4, 10.0.0.2"), nets) == "1.2.3.4"
    # An untrusted peer cannot inject XFF at all.
    assert resolve_client_ip(_proxy_request("203.0.113.50", "1.2.3.4"), nets) == "203.0.113.50"


# --- P1-9: config / CLI validation ------------------------------------------


def test_config_parses_booleans_strictly_and_reports_bad_ints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISWOL_WEBUI_VAULT_KEY", generate_vault_key_b64())
    cfg_path = tmp_path / "config.yaml"

    def write(
        *, server: dict[str, object] | None = None, security: dict[str, object] | None = None
    ) -> Path:
        doc = {
            "server": {
                "data_dir": str(tmp_path / "data"),
                "public_base_url": "http://testserver",
                **(server or {}),
            },
            "security": {
                "secure_cookies": "false",
                "require_origin_header": "false",
                **(security or {}),
            },
        }
        cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        return cfg_path

    loaded = load_config(write(), allow_temp_dir=True)
    assert loaded.security.secure_cookies is False
    assert loaded.security.require_origin_header is False

    with pytest.raises(ConfigError, match=r"server\.port must be an integer"):
        load_config(write(server={"port": "not-a-number"}), allow_temp_dir=True)
    with pytest.raises(ConfigError, match=r"must be a boolean"):
        load_config(write(security={"secure_cookies": "maybe"}), allow_temp_dir=True)
    with pytest.raises(ConfigError, match=r"server\.port must be between"):
        load_config(write(server={"port": 99999}), allow_temp_dir=True)


def test_cli_rejects_out_of_range_invite_options() -> None:
    parser = build_parser()
    args = parser.parse_args(["create-invite", "--max-uses", "3", "--ttl-hours", "72"])
    assert (args.max_uses, args.ttl_hours) == (3, 72)
    for bad in (
        ["create-invite", "--max-uses", "-5"],
        ["create-invite", "--ttl-hours", "9999"],
        ["create-invite", "--max-uses", "abc"],
    ):
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(bad)
        assert exc.value.code == 2


# --- P1-3: OAuth failures must not become 500s ------------------------------


def _gh_cfg() -> GitHubOAuthConfig:
    return GitHubOAuthConfig(enabled=True, client_id="cid", client_secret="sec")


async def _exchange(client: httpx.AsyncClient) -> object:
    return await exchange_github_code_for_profile(
        _gh_cfg(),
        code="c",
        redirect_uri="http://testserver/auth/github/callback",
        code_verifier="v",
        http_client=client,
    )


async def test_oauth_network_failure_is_normalised() -> None:
    def raiser(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection reset")

    async with httpx.AsyncClient(transport=httpx.MockTransport(raiser)) as client:
        with pytest.raises(WebUIError) as exc:
            await _exchange(client)
        assert exc.value.code == "oauth_unavailable"


async def test_oauth_malformed_json_is_normalised() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, text="<html>not json</html>"))
    ) as client:
        with pytest.raises(WebUIError) as exc:
            await _exchange(client)
        assert exc.value.code == "oauth_bad_response"

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=["a", "list"]))
    ) as client:
        with pytest.raises(WebUIError) as exc:
            await _exchange(client)
        assert exc.value.code == "oauth_bad_response"


async def test_oauth_email_lookup_failure_does_not_abort_sign_in() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if "access_token" in str(req.url):
            return httpx.Response(200, json={"access_token": "tok"})
        if req.url.path.endswith("/emails"):
            raise httpx.ConnectError("emails endpoint down")
        return httpx.Response(200, json={"id": 42, "login": "octocat", "name": "Octo Cat"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        profile = await _exchange(client)
    assert profile.username == "octocat"  # type: ignore[attr-defined]
    assert profile.email is None  # type: ignore[attr-defined]


# --- P0-1 / P1-2 / P1-6 / P1-5: static invariants --------------------------


def test_toast_escaping_and_csp_hardening() -> None:
    js = (SRC / "static/app.js").read_text(encoding="utf-8")
    assert "function escapeHtml(" in js
    assert "escapeHtml(msg)" in js
    assert "counter.innerHTML =" not in js
    assert "data-flash-msg" in (SRC / "templates/base.html").read_text(encoding="utf-8")

    csp = build_csp_header(CaptchaConfig(enabled=False))
    for directive in (
        "form-action 'self'",
        "base-uri 'none'",
        "object-src 'none'",
        "frame-ancestors 'none'",
    ):
        assert directive in csp
    # With CAPTCHA off, arbitrary remote images (tracking pixels) are not allowed.
    assert "img-src 'self' data:" in csp
    assert "https:" not in csp


def test_require_origin_header_stays_opt_in_for_scripted_clients() -> None:
    assert SecurityConfig().require_origin_header is False
    auth = (SRC / "routes/auth.py").read_text(encoding="utf-8")
    assert "require_header=state.config.security.require_origin_header" in auth
    assert "require_header=True" not in auth


def test_argon2id_is_never_called_inline_in_async_routes() -> None:
    for rel in ("routes/auth.py", "routes/settings.py"):
        tree = ast.parse((SRC / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"hash_password", "verify_password"}
            ):
                raise AssertionError(
                    f"{rel}:{node.lineno} calls {node.func.attr} synchronously; "
                    "pass the bound method to asyncio.to_thread instead"
                )


def test_invite_creation_does_not_mutate_registration_policy() -> None:
    src = (SRC / "routes/admin.py").read_text(encoding="utf-8")
    start = src.index("async def admin_invite_create")
    end = src.index("@router.post", start)
    assert 'set_setting("registration_mode"' not in src[start:end]
    assert "admin.invite_mode_hint" in (SRC / "templates/admin.html").read_text(encoding="utf-8")


def test_translation_dictionaries_stay_in_sync() -> None:
    assert set(TRANSLATIONS["zh-CN"]) == set(TRANSLATIONS["en-US"])
    assert "admin.invite_mode_hint" in TRANSLATIONS["zh-CN"]


# --- P1-7 / N-1 / N-3: deployment configuration -----------------------------


def test_deployment_config_matches_diagnostics() -> None:
    nginx = (ROOT / "deploy/nginx-webui.conf").read_text(encoding="utf-8")
    assert "proxy_buffering         off;" in nginx
    assert "X-Forwarded-Host" in nginx
    assert "Strict-Transport-Security" in nginx

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["aegiswol-webui"]
    assert svc["command"] == ["--host", "0.0.0.0", "--port", "${AEGISWOL_WEBUI_PORT:-8090}"]
    assert svc["env_file"] == [{"path": ".env", "required": False}]
    assert "AEGISWOL_WEBUI_PORT=${AEGISWOL_WEBUI_PORT:-8090}" in svc["environment"]
    assert (
        "AEGISWOL_WEBUI_CONFIG_PATH=${AEGISWOL_WEBUI_CONFIG_PATH:-/etc/aegiswol-webui/config.yaml}"
        in svc["environment"]
    )
    assert "healthcheck" in svc

    deploy_doc = (ROOT / "docs/deployment.md").read_text(encoding="utf-8")
    assert "--host 0.0.0.0" in deploy_doc
    assert "trusted_proxies" in deploy_doc
    assert "require_origin_header" in (ROOT / "config.example.yaml").read_text(encoding="utf-8")


def test_dotenv_example_lists_every_supported_variable() -> None:
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name in (
        "AEGISWOL_WEBUI_PORT",
        "AEGISWOL_WEBUI_CONFIG_PATH",
        "AEGISWOL_WEBUI_VAULT_KEY",
        "AEGISWOL_WEBUI_GITHUB_CLIENT_ID",
        "AEGISWOL_WEBUI_GITHUB_CLIENT_SECRET",
        "AEGISWOL_WEBUI_CAPTCHA_SITE_KEY",
        "AEGISWOL_WEBUI_CAPTCHA_SECRET_KEY",
    ):
        assert f"# {name}=" in example


# --- P2 correctness / dead-code follow-ups ----------------------------------


def test_serve_port_override_and_conflict_diagnostic() -> None:
    import socket

    from aegiswol_webui.cli import _check_listen_address

    args = build_parser().parse_args(["serve", "--port", "18090"])
    assert args.host is None and args.port == 18090
    with pytest.raises(SystemExit):
        build_parser().parse_args(["serve", "--port", "70000"])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        with pytest.raises(ConfigError, match="already in use"):
            _check_listen_address("127.0.0.1", port)


def test_diagnostics_tolerate_untrusted_upstream_values() -> None:
    from aegiswol_webui.aegis_client.diagnostics import diagnose_task
    from aegiswol_webui.i18n import fmt_time

    diag = diagnose_task({"status": "PENDING", "attempt_count": "not-a-number"})
    assert diag.case_code == "pending_poll"
    assert fmt_time(10**30) == "—"  # no OverflowError from an absurd epoch value
    assert fmt_time("not-a-timestamp") == "not-a-timestamp"


def test_httpcore_exception_mapping_picks_most_specific() -> None:
    import httpcore

    from aegiswol_webui.aegis_client.pinned_transport import _map_httpcore_exc

    assert isinstance(_map_httpcore_exc(httpcore.ConnectTimeout("x")), httpx.ConnectTimeout)
    assert isinstance(_map_httpcore_exc(httpcore.ConnectError("x")), httpx.ConnectError)


def test_secret_file_permissions_are_strict(tmp_path: Path) -> None:
    from aegiswol_webui.config import check_file_permissions_0600

    path = tmp_path / "secret"
    path.write_text("x", encoding="utf-8")
    os.chmod(path, 0o700)
    with pytest.raises(ConfigError, match="must be 0600"):
        check_file_permissions_0600(path, "Secret")
    os.chmod(path, 0o600)
    check_file_permissions_0600(path, "Secret")


def test_safe_return_to_rejects_control_characters() -> None:
    from aegiswol_webui.routes.settings import _safe_return_to

    assert _safe_return_to("/settings") == "/settings"
    assert _safe_return_to("/settings\r\nX-Evil: 1") == "/"
    assert _safe_return_to("//evil.example") == "/"


def test_p2_dead_code_and_admin_guards() -> None:
    assert "or 60" not in (SRC / "aegis_client/client.py").read_text(encoding="utf-8")
    assert "Server URL port must be between" not in (SRC / "aegis_client/egress.py").read_text(
        encoding="utf-8"
    )
    admin = (SRC / "routes/admin.py").read_text(encoding="utf-8")
    assert "msg.last_admin_protected" in admin
    assert "msg.captcha_scopes_required" in admin
    form = (SRC / "templates/admin.html").read_text(encoding="utf-8")
    assert 'method="post" action="/admin/registration-mode"' in form

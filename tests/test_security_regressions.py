"""Security and correctness regression tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import Request
from starlette.datastructures import Headers

from aegiswol_webui.aegis_client.egress import (
    validate_and_normalize_server_url_detailed,
)
from aegiswol_webui.auth.sessions import verify_same_origin
from aegiswol_webui.config import EgressConfig
from aegiswol_webui.crypto.vault import parse_master_key
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import CsrfError, EgressBlockedError


def _request(headers: dict[str, str]) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/setup",
            "headers": Headers(headers).raw,
            "query_string": b"",
        }
    )


def test_same_origin_never_trusts_host_header() -> None:
    pub = "https://wol.example.com"
    # A cross-site Origin must be rejected even when Host matches the attacker.
    with pytest.raises(CsrfError):
        verify_same_origin(
            _request({"origin": "https://evil.example", "host": "evil.example"}),
            pub,
        )
    # Explicit allowlist supports multi-domain deployments.
    verify_same_origin(
        _request({"origin": "https://alt.example.com"}),
        pub,
        allowed_origins=("https://alt.example.com/",),
    )
    # Missing Origin is allowed by default but rejected in strict mode.
    verify_same_origin(_request({}), pub)
    with pytest.raises(CsrfError):
        verify_same_origin(_request({}), pub, require_header=True)


def test_egress_detailed_returns_validated_ip() -> None:
    cfg = EgressConfig(mode="homelab", allow_private_networks=True)
    url, host, ip = validate_and_normalize_server_url_detailed(
        "https://wol.home.arpa/api/v1/admin",
        cfg,
        resolver=lambda _: ["10.0.0.5"],
    )
    assert url == "https://wol.home.arpa"
    assert host == "wol.home.arpa"
    assert ip == "10.0.0.5"

    with pytest.raises(EgressBlockedError):
        validate_and_normalize_server_url_detailed("https://169.254.169.254", cfg)


@pytest.mark.parametrize("hex_key", ["00" * 32, "01" * 32])
def test_parse_master_key_rejects_low_entropy_hex(hex_key: str) -> None:
    with pytest.raises(Exception, match="insufficient entropy"):
        parse_master_key(hex_key)


async def test_delete_default_server_promotes_another(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "data")
    await db.connect()
    try:
        repo = Repository(db.conn)
        user = await repo.create_user(
            username="admin", display_name="Admin", password_hash="x", role="admin"
        )
        s1 = await repo.create_server(
            server_id="s1",
            user_id=user.id,
            name="one",
            base_url="https://a",
            admin_token_enc=b"x" * 32,
            admin_token_key_id="v1",
            admin_token_hint="h",
            is_default=True,
        )
        s2 = await repo.create_server(
            server_id="s2",
            user_id=user.id,
            name="two",
            base_url="https://b",
            admin_token_enc=b"x" * 32,
            admin_token_key_id="v1",
            admin_token_hint="h",
        )
        assert s1.is_default is True and s2.is_default is False
        assert await repo.delete_server(user.id, "s1") is True
        remaining = await repo.list_user_servers(user.id)
        assert len(remaining) == 1
        assert remaining[0].id == "s2" and remaining[0].is_default is True
    finally:
        await db.close()


async def test_oauth_state_consumption_is_single_use(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "data")
    await db.connect()
    try:
        repo = Repository(db.conn)
        await repo.save_oauth_state(
            raw_state="state-abc", provider="github", code_verifier="v", intent="login"
        )
        first = await repo.consume_oauth_state("state-abc", "github")
        second = await repo.consume_oauth_state("state-abc", "github")
        assert first is not None
        assert second is None
    finally:
        await db.close()


async def test_pinned_async_transport_returns_httpx_async_byte_stream() -> None:
    """PinnedAsyncTransport must wrap httpcore's stream in httpx.AsyncByteStream."""
    import asyncio

    import httpx

    from aegiswol_webui.aegis_client.pinned_transport import PinnedAsyncTransport

    async def handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(4096)
        body = b'{"clients":[]}'
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        transport = PinnedAsyncTransport(host="localhost", ip="127.0.0.1", tls_verify=False)
        async with httpx.AsyncClient(transport=transport) as client:
            resp = await client.get(f"http://localhost:{port}/api/v1/admin/clients")
            assert resp.status_code == 200
            assert resp.json() == {"clients": []}


async def test_migration_v2_upgrades_legacy_theme_check_without_losing_child_rows(
    tmp_path: Path,
) -> None:
    """Upgrading an older v1 DB with CHECK (theme_preference IN ('light', 'dark')) preserves all data."""
    import aiosqlite

    from aegiswol_webui.db.migrations import MIGRATION_STATEMENTS

    data_dir = tmp_path / "legacy_data"
    data_dir.mkdir(parents=True)
    db_path = data_dir / "aegiswol-webui.db"
    async with aiosqlite.connect(str(db_path)) as conn:
        await conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL, description TEXT NOT NULL)"
        )
        for stmt in MIGRATION_STATEMENTS[1]:
            legacy_stmt = stmt.replace(
                "theme_preference TEXT NOT NULL DEFAULT 'system' CHECK (theme_preference IN ('system', 'light', 'dark'))",
                "theme_preference TEXT NOT NULL DEFAULT 'light' CHECK (theme_preference IN ('light', 'dark'))",
            )
            await conn.execute(legacy_stmt)
        await conn.execute("INSERT INTO schema_migrations VALUES (1, 1000, 'legacy v1')")
        await conn.execute(
            "INSERT INTO users (id, username, email, display_name, role, is_active, theme_preference, locale_preference, created_at_ms, updated_at_ms) "
            "VALUES ('u1', 'legacy', NULL, 'Legacy User', 'admin', 1, 'light', 'zh-CN', 1000, 1000)"
        )
        await conn.execute(
            "INSERT INTO aegis_servers (id, user_id, name, base_url, admin_token_enc, admin_token_key_id, admin_token_hint, default_ttl_seconds, tls_verify, is_default, created_at_ms, updated_at_ms) "
            "VALUES ('s1', 'u1', 'Srv', 'https://127.0.0.1:8443', X'00', 'v1', '••••1234', 60, 1, 1, 1000, 1000)"
        )
        await conn.commit()

    db = DatabaseManager(data_dir)
    await db.connect()
    try:
        repo = Repository(db.conn)
        await repo.update_user_theme("u1", "system")
        user = await repo.get_user_by_id("u1")
        assert user is not None and user.theme_preference == "system"
        # Child rows referencing users(id) must still exist!
        servers = await repo.list_user_servers("u1")
        assert len(servers) == 1 and servers[0].id == "s1"
    finally:
        await db.close()

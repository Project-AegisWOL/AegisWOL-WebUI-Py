"""Versioned SQLite schema DDL and migrations for AegisWOL WebUI.Py."""

from __future__ import annotations

import aiosqlite

SCHEMA_VERSION = 2

SCHEMA_MIGRATIONS_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL,
    description TEXT NOT NULL
);
"""


# Versioned migrations.  Each version is an explicit tuple of statements rather
# than one blob split on ';', so a semicolon inside a string literal or comment
# can never truncate a statement.  Future versions append an entry here and
# bump SCHEMA_VERSION; the runner applies every pending version in order.
# (Note: executescript() is intentionally NOT used — it implicitly commits the
# surrounding BEGIN IMMEDIATE transaction held by DatabaseManager.connect().)
_USERS_COLUMNS_SQL = (
    " id TEXT PRIMARY KEY,"
    " username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
    " email TEXT UNIQUE COLLATE NOCASE,"
    " display_name TEXT NOT NULL,"
    " avatar_url TEXT,"
    " password_hash TEXT,"
    " role TEXT NOT NULL CHECK (role IN ('admin', 'user')),"
    " is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),"
    " theme_preference TEXT NOT NULL DEFAULT 'system' CHECK (theme_preference IN ('system', 'light', 'dark')),"
    " locale_preference TEXT NOT NULL DEFAULT 'zh-CN' CHECK (locale_preference IN ('zh-CN', 'en-US')),"
    " created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, last_login_at_ms INTEGER"
)

MIGRATION_STATEMENTS: dict[int, tuple[str, ...]] = {
    1: (
        "CREATE TABLE IF NOT EXISTS instance_settings ("
        " key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS users ({_USERS_COLUMNS_SQL})",
        "CREATE TABLE IF NOT EXISTS oauth_identities ("
        " id TEXT PRIMARY KEY,"
        " user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " provider TEXT NOT NULL, provider_user_id TEXT NOT NULL,"
        " provider_username TEXT NOT NULL, provider_email TEXT, avatar_url TEXT,"
        " created_at_ms INTEGER NOT NULL, last_used_at_ms INTEGER NOT NULL,"
        " UNIQUE (provider, provider_user_id))",
        "CREATE INDEX IF NOT EXISTS idx_oauth_user_id ON oauth_identities (user_id)",
        "CREATE TABLE IF NOT EXISTS sessions ("
        " id TEXT PRIMARY KEY,"
        " user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " token_hash TEXT NOT NULL UNIQUE, csrf_secret TEXT NOT NULL,"
        " ip_address TEXT NOT NULL, user_agent TEXT NOT NULL,"
        " created_at_ms INTEGER NOT NULL, last_seen_at_ms INTEGER NOT NULL,"
        " expires_at_ms INTEGER NOT NULL, revoked_at_ms INTEGER)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id)",
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at_ms)",
        "CREATE TABLE IF NOT EXISTS oauth_states ("
        " state_hash TEXT PRIMARY KEY, provider TEXT NOT NULL,"
        " code_verifier TEXT NOT NULL,"
        " intent TEXT NOT NULL CHECK (intent IN ('login', 'register', 'link')),"
        " user_id TEXT REFERENCES users(id) ON DELETE CASCADE, invite_code TEXT,"
        " created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_oauth_states_expires ON oauth_states (expires_at_ms)",
        "CREATE TABLE IF NOT EXISTS invite_codes ("
        " id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, code_preview TEXT NOT NULL,"
        " created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " max_uses INTEGER NOT NULL CHECK (max_uses >= 1),"
        " use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),"
        " expires_at_ms INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',"
        " revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),"
        " created_at_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS aegis_servers ("
        " id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " name TEXT NOT NULL, base_url TEXT NOT NULL,"
        " admin_token_enc BLOB NOT NULL, admin_token_key_id TEXT NOT NULL,"
        " admin_token_hint TEXT NOT NULL,"
        " default_ttl_seconds INTEGER NOT NULL DEFAULT 60 CHECK (default_ttl_seconds BETWEEN 5 AND 300),"
        " tls_verify INTEGER NOT NULL DEFAULT 1 CHECK (tls_verify IN (0, 1)),"
        " is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),"
        " last_health_status TEXT, last_checked_at_ms INTEGER,"
        " created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_servers_user_id ON aegis_servers (user_id)",
        "CREATE TABLE IF NOT EXISTS devices ("
        " id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " server_id TEXT NOT NULL REFERENCES aegis_servers(id) ON DELETE CASCADE,"
        " client_id TEXT NOT NULL, name TEXT NOT NULL,"
        " icon TEXT NOT NULL DEFAULT 'computer', mac TEXT NOT NULL,"
        " broadcast_ipv4 TEXT NOT NULL DEFAULT '255.255.255.255',"
        " port INTEGER NOT NULL DEFAULT 9 CHECK (port BETWEEN 1 AND 65535),"
        " ttl_seconds INTEGER CHECK (ttl_seconds IS NULL OR (ttl_seconds BETWEEN 5 AND 300)),"
        " group_name TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',"
        " is_favorite INTEGER NOT NULL DEFAULT 0 CHECK (is_favorite IN (0, 1)),"
        " sort_order INTEGER NOT NULL DEFAULT 0, last_woken_at_ms INTEGER,"
        " last_task_id TEXT, last_task_status TEXT,"
        " created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_devices_user_server ON devices (user_id, server_id)",
        "CREATE INDEX IF NOT EXISTS idx_devices_user_group ON devices (user_id, group_name)",
        "CREATE TABLE IF NOT EXISTS wake_history_cache ("
        " id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        " server_id TEXT NOT NULL REFERENCES aegis_servers(id) ON DELETE CASCADE,"
        " device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,"
        " device_name TEXT NOT NULL DEFAULT '', task_id TEXT NOT NULL,"
        " idempotency_key TEXT NOT NULL, client_id TEXT NOT NULL, mac TEXT NOT NULL,"
        " broadcast_ipv4 TEXT NOT NULL, port INTEGER NOT NULL, ttl_seconds INTEGER NOT NULL,"
        " last_known_status TEXT NOT NULL, last_failure_code TEXT,"
        " created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_history_user_created ON wake_history_cache (user_id, created_at_ms DESC)",
        "CREATE INDEX IF NOT EXISTS idx_history_server_task ON wake_history_cache (server_id, task_id)",
    ),
}
MIGRATION_DESCRIPTIONS: dict[int, str] = {
    1: "Initial v1 schema: users, oauth, sessions, invites, servers, devices, wake_history",
    2: "Allow 'system' in users.theme_preference CHECK constraint",
}

_USERS_V2_DDL = f"CREATE TABLE users_v2_tmp ({_USERS_COLUMNS_SQL})"


async def _migrate_v2_users_theme_system(conn: aiosqlite.Connection) -> None:
    """Rebuild users table when an older v1 DB restricts theme_preference to ('light', 'dark')."""
    cur = await conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    )
    row = await cur.fetchone()
    ddl = str(row["sql"]) if row and row["sql"] else ""
    if "'system'" in ddl:
        return
    cols = (
        "id, username, email, display_name, avatar_url, password_hash, role, is_active, "
        "theme_preference, locale_preference, created_at_ms, updated_at_ms, last_login_at_ms"
    )
    await conn.execute(_USERS_V2_DDL)
    await conn.execute(f"INSERT INTO users_v2_tmp ({cols}) SELECT {cols} FROM users")  # noqa: S608
    await conn.execute("DROP TABLE users")
    await conn.execute("ALTER TABLE users_v2_tmp RENAME TO users")


async def apply_migrations(conn: aiosqlite.Connection, *, now_ms: int) -> None:
    """Apply pending versioned schema migrations inside an active transaction."""
    await conn.execute(SCHEMA_MIGRATIONS_DDL)
    cur = await conn.execute("SELECT MAX(version) AS v FROM schema_migrations")
    row = await cur.fetchone()
    current_v = int(row["v"]) if row is not None and row["v"] is not None else 0

    for version in range(current_v + 1, SCHEMA_VERSION + 1):
        if version == 2:
            await _migrate_v2_users_theme_system(conn)
        else:
            statements = MIGRATION_STATEMENTS.get(version)
            if statements is None:
                raise RuntimeError(f"Missing migration statements for schema version {version}")
            for sql in statements:
                await conn.execute(sql)
        await conn.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms, description) VALUES (?, ?, ?)",
            (version, now_ms, MIGRATION_DESCRIPTIONS.get(version, f"Schema v{version}")),
        )

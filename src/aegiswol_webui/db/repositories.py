"""Concise typed SQLite repositories for AegisWOL WebUI.Py."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import aiosqlite

from aegiswol_webui.db.connection import now_utc_ms
from aegiswol_webui.errors import ValidationError

_MAX_USER_AGENT_LENGTH = 8192
ServerCredential = tuple[bytes | None, str | None, str | None]
EMPTY_CREDENTIAL: ServerCredential = (None, None, None)


def hash_token_sha256(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class UserRecord:
    id: str
    username: str
    email: str | None
    display_name: str
    avatar_url: str | None
    password_hash: str | None
    role: str
    is_active: bool
    theme_preference: str
    locale_preference: str
    created_at_ms: int
    updated_at_ms: int
    last_login_at_ms: int | None

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> UserRecord:
        d = dict(r)
        d["is_active"] = bool(d["is_active"])
        return cls(**d)


@dataclass(frozen=True, slots=True)
class OAuthIdentityRecord:
    id: str
    user_id: str
    provider: str
    provider_user_id: str
    provider_username: str
    provider_email: str | None
    avatar_url: str | None
    created_at_ms: int
    last_used_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> OAuthIdentityRecord:
        return cls(**dict(r))


@dataclass(frozen=True, slots=True)
class SessionRecord:
    id: str
    user_id: str
    token_hash: str
    csrf_secret: str
    ip_address: str
    user_agent: str
    created_at_ms: int
    last_seen_at_ms: int
    expires_at_ms: int
    revoked_at_ms: int | None

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> SessionRecord:
        return cls(**dict(r))


@dataclass(frozen=True, slots=True)
class OAuthStateRecord:
    state_hash: str
    provider: str
    code_verifier: str
    intent: str
    user_id: str | None
    invite_code: str | None
    created_at_ms: int
    expires_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> OAuthStateRecord:
        return cls(**dict(r))


@dataclass(frozen=True, slots=True)
class InviteCodeRecord:
    id: str
    code_hash: str
    code_preview: str
    created_by_user_id: str
    max_uses: int
    use_count: int
    expires_at_ms: int
    note: str
    revoked: bool
    created_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> InviteCodeRecord:
        d = dict(r)
        d["revoked"] = bool(d["revoked"])
        return cls(**d)


@dataclass(frozen=True, slots=True)
class AegisServerRecord:
    id: str
    user_id: str
    name: str
    base_url: str
    admin_token_enc: bytes | None
    admin_token_key_id: str | None
    admin_token_hint: str | None
    superadmin_token_enc: bytes | None
    superadmin_token_key_id: str | None
    superadmin_token_hint: str | None
    default_ttl_seconds: int
    tls_verify: bool
    is_default: bool
    last_health_status: str | None
    last_checked_at_ms: int | None
    created_at_ms: int
    updated_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> AegisServerRecord:
        d = dict(r)
        for field in ("admin_token_enc", "superadmin_token_enc"):
            if d[field] is not None:
                d[field] = bytes(d[field])
        d["tls_verify"] = bool(d["tls_verify"])
        d["is_default"] = bool(d["is_default"])
        return cls(**d)

    @property
    def admin_credential(self) -> ServerCredential:
        return self.admin_token_enc, self.admin_token_key_id, self.admin_token_hint

    @property
    def superadmin_credential(self) -> ServerCredential:
        return self.superadmin_token_enc, self.superadmin_token_key_id, self.superadmin_token_hint


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    id: str
    user_id: str
    server_id: str
    client_id: str
    name: str
    icon: str
    mac: str
    broadcast_ipv4: str
    port: int
    ttl_seconds: int | None
    group_name: str
    notes: str
    is_favorite: bool
    sort_order: int
    last_woken_at_ms: int | None
    last_task_id: str | None
    last_task_status: str | None
    created_at_ms: int
    updated_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> DeviceRecord:
        d = dict(r)
        d["is_favorite"] = bool(d["is_favorite"])
        return cls(**d)


@dataclass(frozen=True, slots=True)
class WakeHistoryRecord:
    id: str
    user_id: str
    server_id: str
    device_id: str | None
    device_name: str
    task_id: str
    idempotency_key: str
    client_id: str
    mac: str
    broadcast_ipv4: str
    port: int
    ttl_seconds: int
    last_known_status: str
    last_failure_code: str | None
    created_at_ms: int
    updated_at_ms: int

    @classmethod
    def from_row(cls, r: aiosqlite.Row) -> WakeHistoryRecord:
        return cls(**dict(r))


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Repository:
    """Async SQLite repository with serialised access to the shared connection.

    DatabaseManager exposes ONE aiosqlite connection for the whole process.  With
    ``isolation_level=None`` every statement is autocommit, so a multi-statement
    ``BEGIN IMMEDIATE`` transaction that spans ``await`` points can interleave with
    another request's statements.  That produces either
    ``cannot start a transaction within a transaction`` or, worse, silently folds
    another request's writes into a transaction that later rolls back.

    All database access therefore goes through ``_guard``: a single asyncio.Lock
    is held for the whole transaction, and single statements hold it individually.
    ``transaction()`` is re-entrant so higher-level routes can wrap several
    repository calls without nesting BEGIN/COMMIT.
    """

    def __init__(self, conn: aiosqlite.Connection) -> None:
        self._c = conn
        self._lock = asyncio.Lock()
        self._tx_owner: asyncio.Task[Any] | None = None

    @asynccontextmanager
    async def _guard(self) -> AsyncIterator[None]:
        if self._tx_owner is not None and self._tx_owner is asyncio.current_task():
            # The current coroutine already holds the lock for its transaction.
            yield
            return
        async with self._lock:
            yield

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        """Run several repository calls in one atomic IMMEDIATE transaction."""
        task = asyncio.current_task()
        if self._tx_owner is not None and self._tx_owner is task:
            yield
            return
        async with self._lock:
            await self._c.execute("BEGIN IMMEDIATE")
            self._tx_owner = task
            try:
                yield
                await self._c.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(Exception):
                    await self._c.execute("ROLLBACK")
                raise
            finally:
                self._tx_owner = None

    async def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        async with self._guard():
            return await self._c.execute(sql, params)

    async def _one(self, sql: str, params: tuple[Any, ...] = ()) -> aiosqlite.Row | None:
        async with self._guard():
            cur = await self._c.execute(sql, params)
            return await cur.fetchone()

    async def _all(self, sql: str, params: tuple[Any, ...] = ()) -> list[aiosqlite.Row]:
        async with self._guard():
            cur = await self._c.execute(sql, params)
            return list(await cur.fetchall())

    # --- Settings ---

    async def get_setting(self, key: str, default: str) -> str:
        row = await self._one("SELECT value FROM instance_settings WHERE key = ?", (key,))
        return str(row["value"]) if row else default

    async def get_settings(self, *keys: str) -> dict[str, str]:
        if not keys:
            return {}
        placeholders = ", ".join("?" for _ in keys)
        rows = await self._all(
            f"SELECT key, value FROM instance_settings WHERE key IN ({placeholders})",  # noqa: S608
            keys,
        )
        return {str(row["key"]): str(row["value"]) for row in rows}

    async def set_setting(self, key: str, value: str) -> None:
        await self._exec(
            "INSERT INTO instance_settings (key, value, updated_at_ms) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
            (key, value, now_utc_ms()),
        )

    async def delete_setting(self, key: str) -> bool:
        cur = await self._exec("DELETE FROM instance_settings WHERE key = ?", (key,))
        return (cur.rowcount or 0) > 0

    # --- Users ---

    async def count_users(self) -> int:
        row = await self._one("SELECT COUNT(*) AS cnt FROM users")
        return int(row["cnt"]) if row else 0

    async def create_user(
        self,
        *,
        username: str,
        display_name: str,
        password_hash: str | None,
        role: str = "user",
        email: str | None = None,
        avatar_url: str | None = None,
        locale_preference: str = "zh-CN",
        theme_preference: str = "system",
    ) -> UserRecord:
        uid, now = str(uuid.uuid4()), now_utc_ms()
        clean_email = email.strip() if email and email.strip() else None
        await self._exec(
            "INSERT INTO users (id, username, email, display_name, avatar_url, password_hash, "
            "role, is_active, theme_preference, locale_preference, created_at_ms, updated_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
            (
                uid,
                username.strip(),
                clean_email,
                display_name.strip() or username.strip(),
                avatar_url,
                password_hash,
                role,
                theme_preference,
                locale_preference,
                now,
                now,
            ),
        )
        u = await self.get_user_by_id(uid)
        assert u is not None
        return u

    async def get_user_by_id(self, user_id: str) -> UserRecord | None:
        row = await self._one("SELECT * FROM users WHERE id = ?", (user_id,))
        return UserRecord.from_row(row) if row else None

    async def get_user_by_username_or_email(self, identifier: str) -> UserRecord | None:
        c = identifier.strip()
        row = await self._one(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE OR (email IS NOT NULL AND email = ? COLLATE NOCASE)",
            (c, c),
        )
        return UserRecord.from_row(row) if row else None

    async def list_users(self) -> list[UserRecord]:
        return [
            UserRecord.from_row(r)
            for r in await self._all("SELECT * FROM users ORDER BY created_at_ms ASC")
        ]

    async def is_email_taken(self, email: str, *, exclude_user_id: str | None = None) -> bool:
        clean = email.strip()
        if not clean:
            return False
        if exclude_user_id:
            row = await self._one(
                "SELECT 1 FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE AND id != ?",
                (clean, exclude_user_id),
            )
        else:
            row = await self._one(
                "SELECT 1 FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE",
                (clean,),
            )
        return row is not None

    async def update_user_profile(
        self,
        user_id: str,
        *,
        display_name: str,
        email: str | None,
        theme_preference: str,
        locale_preference: str,
    ) -> None:
        clean_email = email.strip() if email and email.strip() else None
        await self._exec(
            "UPDATE users SET display_name = ?, email = ?, theme_preference = ?, locale_preference = ?, updated_at_ms = ? WHERE id = ?",
            (
                display_name.strip(),
                clean_email,
                theme_preference,
                locale_preference,
                now_utc_ms(),
                user_id,
            ),
        )

    async def update_user_theme(self, user_id: str, theme_preference: str) -> None:
        await self._exec(
            "UPDATE users SET theme_preference = ?, updated_at_ms = ? WHERE id = ?",
            (theme_preference, now_utc_ms(), user_id),
        )

    async def update_user_password(self, user_id: str, password_hash: str) -> None:
        await self._exec(
            "UPDATE users SET password_hash = ?, updated_at_ms = ? WHERE id = ?",
            (password_hash, now_utc_ms(), user_id),
        )

    async def set_user_active(self, user_id: str, is_active: bool) -> None:
        await self._exec(
            "UPDATE users SET is_active = ?, updated_at_ms = ? WHERE id = ?",
            (int(is_active), now_utc_ms(), user_id),
        )
        if not is_active:
            await self.revoke_all_user_sessions(user_id)

    async def touch_user_login(self, user_id: str) -> None:
        now = now_utc_ms()
        await self._exec(
            "UPDATE users SET last_login_at_ms = ?, updated_at_ms = ? WHERE id = ?",
            (now, now, user_id),
        )

    # --- OAuth ---

    async def get_oauth_identity(
        self, provider: str, provider_user_id: str
    ) -> OAuthIdentityRecord | None:
        row = await self._one(
            "SELECT * FROM oauth_identities WHERE provider = ? AND provider_user_id = ?",
            (provider, provider_user_id),
        )
        return OAuthIdentityRecord.from_row(row) if row else None

    async def list_user_oauth_identities(self, user_id: str) -> list[OAuthIdentityRecord]:
        return [
            OAuthIdentityRecord.from_row(r)
            for r in await self._all(
                "SELECT * FROM oauth_identities WHERE user_id = ? ORDER BY created_at_ms ASC",
                (user_id,),
            )
        ]

    async def link_oauth_identity(
        self,
        *,
        user_id: str,
        provider: str,
        provider_user_id: str,
        provider_username: str,
        provider_email: str | None,
        avatar_url: str | None,
    ) -> OAuthIdentityRecord:
        now = now_utc_ms()
        await self._exec(
            "INSERT INTO oauth_identities (id, user_id, provider, provider_user_id, provider_username, "
            "provider_email, avatar_url, created_at_ms, last_used_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                user_id,
                provider,
                provider_user_id,
                provider_username,
                provider_email,
                avatar_url,
                now,
                now,
            ),
        )
        rec = await self.get_oauth_identity(provider, provider_user_id)
        assert rec is not None
        return rec

    async def touch_oauth_identity(self, identity_id: str, provider_username: str) -> None:
        await self._exec(
            "UPDATE oauth_identities SET last_used_at_ms = ?, provider_username = ? WHERE id = ?",
            (now_utc_ms(), provider_username, identity_id),
        )

    async def unlink_oauth_identity(self, user_id: str, identity_id: str) -> bool:
        cur = await self._exec(
            "DELETE FROM oauth_identities WHERE id = ? AND user_id = ?", (identity_id, user_id)
        )
        return (cur.rowcount or 0) > 0

    async def save_oauth_state(
        self,
        *,
        raw_state: str,
        provider: str,
        code_verifier: str,
        intent: str,
        user_id: str | None = None,
        invite_code: str | None = None,
        ttl_seconds: int = 600,
    ) -> None:
        now = now_utc_ms()
        await self._exec("DELETE FROM oauth_states WHERE expires_at_ms <= ?", (now,))
        await self._exec(
            "INSERT INTO oauth_states (state_hash, provider, code_verifier, intent, user_id, invite_code, created_at_ms, expires_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                hash_token_sha256(raw_state),
                provider,
                code_verifier,
                intent,
                user_id,
                invite_code,
                now,
                now + ttl_seconds * 1000,
            ),
        )

    async def consume_oauth_state(self, raw_state: str, provider: str) -> OAuthStateRecord | None:
        now, shash = now_utc_ms(), hash_token_sha256(raw_state)
        # Atomic delete-and-return prevents two concurrent callbacks from consuming
        # the same state (SQLite >= 3.35, covered by requires-python >= 3.11).
        row = await self._one(
            "DELETE FROM oauth_states WHERE state_hash = ? AND provider = ? RETURNING *",
            (shash, provider),
        )
        if row is None or int(row["expires_at_ms"]) <= now:
            return None
        return OAuthStateRecord.from_row(row)

    # --- Sessions ---

    async def create_session(
        self,
        *,
        user_id: str,
        raw_token: str,
        csrf_secret: str,
        ip_address: str,
        user_agent: str,
        ttl_hours: int,
    ) -> SessionRecord:
        sid, now = str(uuid.uuid4()), now_utc_ms()
        # Keep storage bounded for unusually large, client-controlled header values.
        if len(user_agent) > _MAX_USER_AGENT_LENGTH:
            user_agent = user_agent[: _MAX_USER_AGENT_LENGTH - 1] + "…"
        await self._exec(
            "INSERT INTO sessions (id, user_id, token_hash, csrf_secret, ip_address, user_agent, created_at_ms, last_seen_at_ms, expires_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sid,
                user_id,
                hash_token_sha256(raw_token),
                csrf_secret,
                ip_address,
                user_agent,
                now,
                now,
                now + ttl_hours * 3600_000,
            ),
        )
        row = await self._one("SELECT * FROM sessions WHERE id = ?", (sid,))
        assert row is not None
        return SessionRecord.from_row(row)

    async def get_active_session_by_token(
        self, raw_token: str
    ) -> tuple[SessionRecord, UserRecord] | None:
        now = now_utc_ms()
        row = await self._one(
            "SELECT * FROM sessions WHERE token_hash = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?",
            (hash_token_sha256(raw_token), now),
        )
        if not row:
            return None
        sess = SessionRecord.from_row(row)
        user = await self.get_user_by_id(sess.user_id)
        if not user or not user.is_active:
            return None
        if now - sess.last_seen_at_ms >= 60_000:
            await self._exec("UPDATE sessions SET last_seen_at_ms = ? WHERE id = ?", (now, sess.id))
        return sess, user

    async def list_active_user_sessions(self, user_id: str) -> list[SessionRecord]:
        return [
            SessionRecord.from_row(r)
            for r in await self._all(
                "SELECT * FROM sessions WHERE user_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? ORDER BY last_seen_at_ms DESC",
                (user_id, now_utc_ms()),
            )
        ]

    async def revoke_session(self, session_id: str, *, user_id: str | None = None) -> bool:
        now = now_utc_ms()
        if user_id is not None:
            cur = await self._exec(
                "UPDATE sessions SET revoked_at_ms = ? WHERE id = ? AND user_id = ? AND revoked_at_ms IS NULL",
                (now, session_id, user_id),
            )
        else:
            cur = await self._exec(
                "UPDATE sessions SET revoked_at_ms = ? WHERE id = ? AND revoked_at_ms IS NULL",
                (now, session_id),
            )
        return (cur.rowcount or 0) > 0

    async def revoke_all_user_sessions(
        self, user_id: str, *, except_session_id: str | None = None
    ) -> int:
        now = now_utc_ms()
        if except_session_id is not None:
            cur = await self._exec(
                "UPDATE sessions SET revoked_at_ms = ? WHERE user_id = ? AND id != ? AND revoked_at_ms IS NULL",
                (now, user_id, except_session_id),
            )
        else:
            cur = await self._exec(
                "UPDATE sessions SET revoked_at_ms = ? WHERE user_id = ? AND revoked_at_ms IS NULL",
                (now, user_id),
            )
        return cur.rowcount or 0

    # --- Invites ---

    async def create_invite_code(
        self,
        *,
        created_by_user_id: str,
        max_uses: int = 1,
        ttl_hours: int = 72,
        note: str = "",
        raw_code: str | None = None,
    ) -> tuple[str, InviteCodeRecord]:
        code = raw_code or f"aw-inv-{os.urandom(8).hex()}"
        iid, now = str(uuid.uuid4()), now_utc_ms()
        await self._exec(
            "INSERT INTO invite_codes (id, code_hash, code_preview, created_by_user_id, max_uses, use_count, expires_at_ms, note, revoked, created_at_ms) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, ?, 0, ?)",
            (
                iid,
                hash_token_sha256(code),
                f"{code[:10]}…{code[-4:]}",
                created_by_user_id,
                max_uses,
                now + ttl_hours * 3600_000,
                note.strip(),
                now,
            ),
        )
        row = await self._one("SELECT * FROM invite_codes WHERE id = ?", (iid,))
        assert row is not None
        return code, InviteCodeRecord.from_row(row)

    async def verify_and_consume_invite_code(self, raw_code: str) -> bool:
        cur = await self._exec(
            "UPDATE invite_codes SET use_count = use_count + 1 WHERE code_hash = ? AND revoked = 0 AND expires_at_ms > ? AND use_count < max_uses",
            (hash_token_sha256(raw_code.strip()), now_utc_ms()),
        )
        return (cur.rowcount or 0) == 1

    async def peek_invite_code_valid(self, raw_code: str) -> bool:
        row = await self._one(
            "SELECT 1 FROM invite_codes WHERE code_hash = ? AND revoked = 0 AND expires_at_ms > ? AND use_count < max_uses",
            (hash_token_sha256(raw_code.strip()), now_utc_ms()),
        )
        return row is not None

    async def list_invite_codes(self) -> list[InviteCodeRecord]:
        return [
            InviteCodeRecord.from_row(r)
            for r in await self._all("SELECT * FROM invite_codes ORDER BY created_at_ms DESC")
        ]

    async def revoke_invite_code(self, invite_id: str) -> bool:
        cur = await self._exec("UPDATE invite_codes SET revoked = 1 WHERE id = ?", (invite_id,))
        return (cur.rowcount or 0) > 0

    # --- Servers ---

    async def list_user_servers(self, user_id: str) -> list[AegisServerRecord]:
        return [
            AegisServerRecord.from_row(r)
            for r in await self._all(
                "SELECT * FROM aegis_servers WHERE user_id = ? ORDER BY is_default DESC, created_at_ms ASC",
                (user_id,),
            )
        ]

    async def get_user_server(self, user_id: str, server_id: str) -> AegisServerRecord | None:
        row = await self._one(
            "SELECT * FROM aegis_servers WHERE id = ? AND user_id = ?", (server_id, user_id)
        )
        return AegisServerRecord.from_row(row) if row else None

    async def create_server(
        self,
        *,
        server_id: str,
        user_id: str,
        name: str,
        base_url: str,
        admin_token_enc: bytes | None = None,
        admin_token_key_id: str | None = None,
        admin_token_hint: str | None = None,
        superadmin_credential: ServerCredential = EMPTY_CREDENTIAL,
        default_ttl_seconds: int = 60,
        tls_verify: bool = True,
        is_default: bool = False,
    ) -> AegisServerRecord:
        now = now_utc_ms()
        async with self.transaction():
            make_def = is_default or len(await self.list_user_servers(user_id)) == 0
            if make_def:
                await self._exec(
                    "UPDATE aegis_servers SET is_default = 0 WHERE user_id = ?", (user_id,)
                )
            await self._exec(
                "INSERT INTO aegis_servers (id, user_id, name, base_url, admin_token_enc, admin_token_key_id, "
                "admin_token_hint, superadmin_token_enc, superadmin_token_key_id, superadmin_token_hint, "
                "default_ttl_seconds, tls_verify, is_default, created_at_ms, updated_at_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    server_id,
                    user_id,
                    name.strip(),
                    base_url.rstrip("/"),
                    admin_token_enc,
                    admin_token_key_id,
                    admin_token_hint,
                    *superadmin_credential,
                    default_ttl_seconds,
                    int(tls_verify),
                    int(make_def),
                    now,
                    now,
                ),
            )
        srv = await self.get_user_server(user_id, server_id)
        assert srv is not None
        return srv

    async def update_server(
        self,
        *,
        user_id: str,
        server_id: str,
        name: str,
        base_url: str,
        default_ttl_seconds: int,
        tls_verify: bool,
        is_default: bool,
        admin_token_enc: bytes | None = None,
        admin_token_key_id: str | None = None,
        admin_token_hint: str | None = None,
        superadmin_credential: ServerCredential | None = None,
        remove_admin_token: bool = False,
        remove_superadmin_token: bool = False,
    ) -> AegisServerRecord | None:
        now = now_utc_ms()
        base_url = base_url.rstrip("/")
        async with self.transaction():
            current = await self.get_user_server(user_id, server_id)
            if current is None:
                return None
            same_url = base_url == current.base_url
            admin = EMPTY_CREDENTIAL
            if admin_token_enc is not None:
                admin = admin_token_enc, admin_token_key_id, admin_token_hint
            elif same_url and not remove_admin_token:
                admin = current.admin_credential

            superadmin = superadmin_credential
            if superadmin is None:
                superadmin = (
                    current.superadmin_credential
                    if same_url and not remove_superadmin_token
                    else EMPTY_CREDENTIAL
                )
            if admin[0] is None and superadmin[0] is None:
                raise ValidationError("At least one Token is required for this Server URL")

            if current.is_default or is_default:
                is_default = True
                await self._exec(
                    "UPDATE aegis_servers SET is_default = 0 WHERE user_id = ?", (user_id,)
                )
            await self._exec(
                """UPDATE aegis_servers SET name=?, base_url=?, default_ttl_seconds=?,
                tls_verify=?, is_default=?, admin_token_enc=?, admin_token_key_id=?,
                admin_token_hint=?, superadmin_token_enc=?, superadmin_token_key_id=?,
                superadmin_token_hint=?, updated_at_ms=?
                WHERE id=? AND user_id=?""",
                (
                    name.strip(),
                    base_url,
                    default_ttl_seconds,
                    int(tls_verify),
                    int(is_default),
                    *admin,
                    *superadmin,
                    now,
                    server_id,
                    user_id,
                ),
            )
        return await self.get_user_server(user_id, server_id)

    async def update_server_health(self, user_id: str, server_id: str, status_text: str) -> None:
        await self._exec(
            "UPDATE aegis_servers SET last_health_status = ?, last_checked_at_ms = ? WHERE id = ? AND user_id = ?",
            (status_text, now_utc_ms(), server_id, user_id),
        )

    async def delete_server(self, user_id: str, server_id: str) -> bool:
        async with self.transaction():
            target = await self.get_user_server(user_id, server_id)
            if target is None:
                return False
            cur = await self._exec(
                "DELETE FROM aegis_servers WHERE id = ? AND user_id = ?", (server_id, user_id)
            )
            if (cur.rowcount or 0) > 0 and target.is_default:
                # Deleting the default endpoint must leave another one marked
                # default, otherwise device forms/upstream calls lose their target.
                await self._exec(
                    "UPDATE aegis_servers SET is_default = 1, updated_at_ms = ? "
                    "WHERE id = (SELECT id FROM aegis_servers WHERE user_id = ? "
                    "ORDER BY created_at_ms ASC LIMIT 1)",
                    (now_utc_ms(), user_id),
                )
        return True

    async def list_all_servers_for_rotation(self) -> list[AegisServerRecord]:
        return [
            AegisServerRecord.from_row(r) for r in await self._all("SELECT * FROM aegis_servers")
        ]

    # --- Devices ---

    async def list_user_devices(
        self,
        user_id: str,
        *,
        server_id: str | None = None,
        group_name: str | None = None,
        favorites_only: bool = False,
        search_query: str | None = None,
    ) -> list[DeviceRecord]:
        sf = server_id or None
        gf = group_name or None
        q = (
            f"%{_escape_like(search_query.strip())}%"
            if (search_query and search_query.strip())
            else None
        )
        rows = await self._all(
            "SELECT * FROM devices WHERE user_id = ? AND (? IS NULL OR server_id = ?) AND (? IS NULL OR group_name = ?) "
            "AND (? = 0 OR is_favorite = 1) AND (? IS NULL OR name LIKE ? ESCAPE '\\' OR mac LIKE ? ESCAPE '\\' "
            "OR client_id LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\' OR group_name LIKE ? ESCAPE '\\') "
            "ORDER BY is_favorite DESC, sort_order ASC, name ASC",
            (user_id, sf, sf, gf, gf, int(favorites_only), q, q, q, q, q, q),
        )
        return [DeviceRecord.from_row(r) for r in rows]

    async def list_user_device_groups(self, user_id: str) -> list[str]:
        rows = await self._all(
            "SELECT DISTINCT group_name FROM devices WHERE user_id = ? AND group_name != '' ORDER BY group_name ASC",
            (user_id,),
        )
        return [str(r["group_name"]) for r in rows]

    async def get_user_device(self, user_id: str, device_id: str) -> DeviceRecord | None:
        row = await self._one(
            "SELECT * FROM devices WHERE id = ? AND user_id = ?", (device_id, user_id)
        )
        return DeviceRecord.from_row(row) if row else None

    async def create_device(
        self,
        *,
        user_id: str,
        server_id: str,
        client_id: str,
        name: str,
        icon: str,
        mac: str,
        broadcast_ipv4: str,
        port: int = 9,
        ttl_seconds: int | None = None,
        group_name: str = "",
        notes: str = "",
        is_favorite: bool = False,
        sort_order: int = 0,
    ) -> DeviceRecord:
        did, now = str(uuid.uuid4()), now_utc_ms()
        await self._exec(
            "INSERT INTO devices (id, user_id, server_id, client_id, name, icon, mac, broadcast_ipv4, "
            "port, ttl_seconds, group_name, notes, is_favorite, sort_order, created_at_ms, updated_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                did,
                user_id,
                server_id,
                client_id,
                name.strip(),
                icon.strip() or "computer",
                mac,
                broadcast_ipv4,
                port,
                ttl_seconds,
                group_name.strip(),
                notes.strip(),
                int(is_favorite),
                sort_order,
                now,
                now,
            ),
        )
        dev = await self.get_user_device(user_id, did)
        assert dev is not None
        return dev

    async def update_device(
        self,
        user_id: str,
        device_id: str,
        *,
        server_id: str,
        client_id: str,
        name: str,
        icon: str,
        mac: str,
        broadcast_ipv4: str,
        port: int,
        ttl_seconds: int | None,
        group_name: str,
        notes: str,
        is_favorite: bool,
        clear_task: bool = False,
    ) -> DeviceRecord | None:
        """Update every editable device field; stale task state is dropped when wake params change."""
        await self._exec(
            "UPDATE devices SET server_id=?, client_id=?, name=?, icon=?, mac=?, broadcast_ipv4=?, "
            "port=?, ttl_seconds=?, group_name=?, notes=?, is_favorite=?, "
            "last_task_id=CASE WHEN ? THEN NULL ELSE last_task_id END, "
            "last_task_status=CASE WHEN ? THEN NULL ELSE last_task_status END, "
            "updated_at_ms=? WHERE id=? AND user_id=?",
            (
                server_id,
                client_id,
                name.strip(),
                icon,
                mac,
                broadcast_ipv4,
                port,
                ttl_seconds,
                group_name.strip(),
                notes.strip(),
                int(is_favorite),
                int(clear_task),
                int(clear_task),
                now_utc_ms(),
                device_id,
                user_id,
            ),
        )
        return await self.get_user_device(user_id, device_id)

    async def toggle_device_favorite(self, user_id: str, device_id: str) -> DeviceRecord | None:
        dev = await self.get_user_device(user_id, device_id)
        if not dev:
            return None
        await self._exec(
            "UPDATE devices SET is_favorite = ?, updated_at_ms = ? WHERE id = ? AND user_id = ?",
            (int(not dev.is_favorite), now_utc_ms(), device_id, user_id),
        )
        return await self.get_user_device(user_id, device_id)

    async def record_device_wake(
        self, user_id: str, device_id: str, *, task_id: str, status: str
    ) -> None:
        now = now_utc_ms()
        await self._exec(
            "UPDATE devices SET last_woken_at_ms = ?, last_task_id = ?, last_task_status = ?, updated_at_ms = ? WHERE id = ? AND user_id = ?",
            (now, task_id, status, now, device_id, user_id),
        )

    async def update_device_task_status(self, user_id: str, task_id: str, status: str) -> None:
        await self._exec(
            "UPDATE devices SET last_task_status = ? WHERE user_id = ? AND last_task_id = ?",
            (status, user_id, task_id),
        )

    async def delete_device(self, user_id: str, device_id: str) -> bool:
        cur = await self._exec(
            "DELETE FROM devices WHERE id = ? AND user_id = ?", (device_id, user_id)
        )
        return (cur.rowcount or 0) > 0

    # --- Wake History ---

    async def record_wake_history(
        self,
        *,
        user_id: str,
        server_id: str,
        device_id: str | None,
        device_name: str,
        task_id: str,
        idempotency_key: str,
        client_id: str,
        mac: str,
        broadcast_ipv4: str,
        port: int,
        ttl_seconds: int,
        status: str,
    ) -> None:
        hid, now = str(uuid.uuid4()), now_utc_ms()
        await self._exec(
            "INSERT INTO wake_history_cache (id, user_id, server_id, device_id, device_name, task_id, "
            "idempotency_key, client_id, mac, broadcast_ipv4, port, ttl_seconds, last_known_status, created_at_ms, updated_at_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                hid,
                user_id,
                server_id,
                device_id,
                device_name,
                task_id,
                idempotency_key,
                client_id,
                mac,
                broadcast_ipv4,
                port,
                ttl_seconds,
                status,
                now,
                now,
            ),
        )

    async def update_wake_history_status(
        self,
        user_id: str,
        server_id: str,
        task_id: str,
        status: str,
        last_failure_code: str | None = None,
    ) -> None:
        await self._exec(
            "UPDATE wake_history_cache SET last_known_status = ?, last_failure_code = ?, updated_at_ms = ? "
            "WHERE user_id = ? AND server_id = ? AND task_id = ?",
            (status, last_failure_code, now_utc_ms(), user_id, server_id, task_id),
        )

    async def list_wake_history(self, user_id: str, *, limit: int = 50) -> list[WakeHistoryRecord]:
        return [
            WakeHistoryRecord.from_row(r)
            for r in await self._all(
                "SELECT * FROM wake_history_cache WHERE user_id = ? ORDER BY created_at_ms DESC LIMIT ?",
                (user_id, limit),
            )
        ]

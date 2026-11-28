"""Unit tests for SQLite repositories, opaque sessions, CSRF verification, and rate limiting."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegiswol_webui.auth.rate_limit import SlidingWindowLimiter
from aegiswol_webui.auth.sessions import (
    derive_csrf_token,
    issue_new_session,
    verify_csrf_token,
)
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import ConfigError, CsrfError


async def test_database_lock_sessions_and_csrf(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "data")
    await db.connect()
    try:
        # Second instance on same data_dir must fail flock
        db2 = DatabaseManager(tmp_path / "data")
        with pytest.raises(ConfigError, match="already holds lock"):
            await db2.connect()

        assert await db.is_healthy() is True
        repo = Repository(db.conn)
        assert await repo.count_users() == 0

        user = await repo.create_user(
            username="alice",
            display_name="Alice",
            password_hash="$argon2id$v=19$m=8192,t=1,p=1$dummy$dummy",
            role="admin",
        )
        assert await repo.count_users() == 1

        raw_tok, sess = await issue_new_session(
            repo,
            user_id=user.id,
            ip_address="192.168.1.50",
            user_agent="Mozilla/5.0",
            ttl_hours=24,
        )
        # Raw token is never stored in DB
        assert sess.token_hash != raw_tok

        auth_res = await repo.get_active_session_by_token(raw_tok)
        assert auth_res is not None
        assert auth_res[1].username == "alice"

        # CSRF token verification
        csrf_tok = derive_csrf_token(sess.csrf_secret, sess.id)
        verify_csrf_token(csrf_tok, csrf_secret=sess.csrf_secret, session_id=sess.id)

        with pytest.raises(CsrfError):
            verify_csrf_token("forged-token", csrf_secret=sess.csrf_secret, session_id=sess.id)

        # Session rotation revokes old session
        raw_tok2, sess2 = await issue_new_session(
            repo,
            user_id=user.id,
            ip_address="192.168.1.50",
            user_agent="Mozilla/5.0",
            ttl_hours=24,
            old_session_id=sess.id,
        )
        assert await repo.get_active_session_by_token(raw_tok) is None
        assert await repo.get_active_session_by_token(raw_tok2) is not None
        assert sess2.id != sess.id
    finally:
        await db.close()


def test_sliding_window_rate_limiter() -> None:
    limiter = SlidingWindowLimiter(max_events=3, window_seconds=60.0)
    assert limiter.check("192.168.1.10", now=100.0) == (True, 0)
    assert limiter.check("192.168.1.10", now=110.0) == (True, 0)
    assert limiter.check("192.168.1.10", now=120.0) == (True, 0)
    allowed, retry = limiter.check("192.168.1.10", now=125.0)
    assert allowed is False
    assert retry == 35
    # After window expires
    assert limiter.check("192.168.1.10", now=161.0) == (True, 0)

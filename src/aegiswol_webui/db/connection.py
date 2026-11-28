"""Single-instance file lock and SQLite WAL connection management."""

from __future__ import annotations

import contextlib
import fcntl
import os
import time
from pathlib import Path

import aiosqlite

from aegiswol_webui.db.migrations import apply_migrations
from aegiswol_webui.errors import ConfigError


def now_utc_ms() -> int:
    """Return current UTC epoch timestamp in integer milliseconds."""
    return int(time.time() * 1000)


class DatabaseManager:
    """Manages the exclusive data_dir lock and SQLite WAL connection."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.db_path = data_dir / "aegiswol-webui.db"
        self.lock_path = data_dir / "aegiswol-webui.lock"
        self._lock_fd: int | None = None
        self._conn: aiosqlite.Connection | None = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection is not initialized")
        return self._conn

    async def connect(self) -> None:
        """Create data_dir (0700), acquire flock, open SQLite in WAL mode, and apply migrations."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass

        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise ConfigError(
                f"Another AegisWOL WebUI instance already holds lock on {self.lock_path}"
            ) from exc
        self._lock_fd = fd

        conn = await aiosqlite.connect(str(self.db_path), isolation_level=None)
        conn.row_factory = aiosqlite.Row
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

        await conn.execute("PRAGMA journal_mode = WAL")
        await conn.execute("PRAGMA synchronous = FULL")
        await conn.execute("PRAGMA busy_timeout = 5000")

        # Keep foreign_keys OFF while migrations run so table-rebuild migrations
        # (DROP TABLE + RENAME) never cascade-delete referencing rows, then verify
        # referential integrity with PRAGMA foreign_key_check before committing.
        await conn.execute("PRAGMA foreign_keys = OFF")
        await conn.execute("BEGIN IMMEDIATE")
        try:
            await apply_migrations(conn, now_ms=now_utc_ms())
            fk_cur = await conn.execute("PRAGMA foreign_key_check")
            fk_issues = await fk_cur.fetchall()
            if fk_issues:
                raise RuntimeError(f"Foreign key check failed after migration: {fk_issues}")
            await conn.execute("COMMIT")
        except Exception:
            await conn.execute("ROLLBACK")
            await conn.close()
            self._release_lock()
            raise
        await conn.execute("PRAGMA foreign_keys = ON")

        self._conn = conn

    async def is_healthy(self) -> bool:
        if self._conn is None:
            return False
        try:
            cur = await self._conn.execute("SELECT 1 AS ok")
            row = await cur.fetchone()
            return row is not None and int(row["ok"]) == 1
        except Exception:
            return False

    async def close(self) -> None:
        if self._conn is not None:
            try:
                await self._conn.close()
            finally:
                self._conn = None
        self._release_lock()

    def _release_lock(self) -> None:
        if self._lock_fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(self._lock_fd)
            self._lock_fd = None

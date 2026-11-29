"""Single-instance file lock and SQLite WAL connection management."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import os
import time
from pathlib import Path

import aiosqlite

from aegiswol_webui.errors import ConfigError

SCHEMA_VERSION = 1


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
        """Acquire the instance lock and open or initialize the database."""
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

        conn = None
        try:
            conn = await aiosqlite.connect(self.db_path, isolation_level=None, timeout=5)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA foreign_keys = ON")
            await conn.execute("PRAGMA synchronous = FULL")
            [(version,)] = await conn.execute_fetchall("PRAGMA user_version")
            if version != SCHEMA_VERSION:
                if version != 0 or await conn.execute_fetchall(
                    "SELECT 1 FROM sqlite_schema LIMIT 1"
                ):
                    raise ConfigError(
                        "Unsupported SQLite schema. Use a fresh WebUI data directory."
                    )
                schema = Path(__file__).with_name("schema.sql")
                await conn.executescript(
                    await asyncio.to_thread(schema.read_text, encoding="utf-8")
                )
            os.chmod(self.db_path, 0o600)
            await conn.execute("PRAGMA journal_mode = WAL")
        except BaseException:
            try:
                if conn is not None:
                    await conn.close()
            finally:
                self._release_lock()
            raise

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

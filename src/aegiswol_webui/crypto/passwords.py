"""Argon2id password hashing with timing-safe dummy verification against user enumeration."""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


@dataclass(frozen=True, slots=True)
class PasswordHasher:
    """OWASP-compliant Argon2id password hasher producing PHC strings."""

    memory_cost: int = 65536  # 64 MiB
    iterations: int = 3
    lanes: int = 4
    length: int = 32
    _dummy_phc: str = ""

    def __post_init__(self) -> None:
        if not self._dummy_phc:
            kdf = Argon2id(
                salt=b"aegiswol-webui00",
                length=self.length,
                iterations=self.iterations,
                lanes=self.lanes,
                memory_cost=self.memory_cost,
            )
            object.__setattr__(
                self,
                "_dummy_phc",
                kdf.derive_phc_encoded(b"dummy-timing-shield-password"),
            )

    def hash_password(self, password: str) -> str:
        """Hash a plaintext password using Argon2id and return a PHC string."""
        if not password:
            raise ValueError("password must not be empty")
        salt = os.urandom(16)
        kdf = Argon2id(
            salt=salt,
            length=self.length,
            iterations=self.iterations,
            lanes=self.lanes,
            memory_cost=self.memory_cost,
        )
        return kdf.derive_phc_encoded(password.encode("utf-8"))

    def verify_password(self, password: str, phc_hash: str | None) -> bool:
        """Verify password against PHC hash; run dummy Argon2id when hash is None."""
        if phc_hash is None or not phc_hash:
            self.dummy_verify(password)
            return False
        try:
            Argon2id.verify_phc_encoded(password.encode("utf-8"), phc_hash)
            return True
        except (InvalidKey, ValueError):
            return False

    def dummy_verify(self, candidate: str = "dummy") -> None:
        """Execute a full Argon2id verification to equalize response timing."""
        with contextlib.suppress(InvalidKey, ValueError):
            Argon2id.verify_phc_encoded(candidate.encode("utf-8"), self._dummy_phc)

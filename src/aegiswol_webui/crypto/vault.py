"""Admin Token Vault using HKDF-SHA256 + ChaCha20-Poly1305 with per-record AAD binding."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aegiswol_webui.errors import ConfigError, VaultError

VAULT_AAD_PREFIX = b"AEGISWOL-WEBUI-VAULT-V1\x00"
VAULT_HKDF_INFO = b"aegiswol-webui-vault-v1"
NONCE_BYTES = 12
MASTER_KEY_BYTES = 32
DEFAULT_KEY_ID = "v1"


def generate_vault_key_b64() -> str:
    """Generate a fresh 32-byte CSPRNG master key encoded in standard Base64."""
    return base64.b64encode(os.urandom(MASTER_KEY_BYTES)).decode("ascii")


def parse_master_key(raw_text: str) -> bytes:
    """Parse a 32-byte master key from Base64 (44 chars) or 64-char hex."""
    cleaned = raw_text.strip()
    if not cleaned:
        raise ConfigError("Vault master key is empty")

    # Try 64-char hex first
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == MASTER_KEY_BYTES:
                if len(set(key)) < 4:
                    raise ConfigError("Vault master key has insufficient entropy")
                return key
        except ValueError:
            pass

    # Try Base64
    try:
        key = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except Exception as exc:
        raise ConfigError("Vault master key must be valid 32-byte Base64 or 64-char hex") from exc

    if len(key) != MASTER_KEY_BYTES:
        raise ConfigError(f"Vault master key must decode to {MASTER_KEY_BYTES} bytes")
    if len(set(key)) < 4:
        raise ConfigError("Vault master key has insufficient entropy")
    return key


def ensure_vault_key_file(path: Path) -> tuple[str, bytes]:
    """Load or auto-create a 0600 vault key file. Supports optional `<key_id>:<base64>` lines."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(path.parent, 0o700)
        key_b64 = generate_vault_key_b64()
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"{DEFAULT_KEY_ID}:{key_b64}\n")
        return DEFAULT_KEY_ID, parse_master_key(key_b64)

    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Vault key path {path} is not a regular file")
    if st.st_mode & 0o077:
        raise ConfigError(
            f"Vault key file {path} has overly permissive permissions "
            f"({oct(st.st_mode & 0o777)}); must be 0600"
        )

    lines = [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        raise ConfigError(f"Vault key file {path} is empty")

    first = lines[0]
    if ":" in first:
        key_id, raw_key = first.split(":", 1)
        key_id = key_id.strip() or DEFAULT_KEY_ID
        return key_id, parse_master_key(raw_key)
    return DEFAULT_KEY_ID, parse_master_key(first)


def load_keyring_from_file(path: Path) -> tuple[str, dict[str, bytes]]:
    """Load primary key and optional historical keys from a 0600 vault key file."""
    primary_id, primary_key = ensure_vault_key_file(path)
    keyring: dict[str, bytes] = {primary_id: primary_key}
    lines = [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    for idx, line in enumerate(lines):
        if ":" in line:
            k_id, raw = line.split(":", 1)
            k_id = k_id.strip()
            if not k_id:
                raise ConfigError(f"Empty key_id in vault key file {path} at line {idx + 1}")
            keyring[k_id] = parse_master_key(raw)
        elif idx == 0:
            keyring[primary_id] = parse_master_key(line)
    return primary_id, keyring


def mask_token_hint(token: str) -> str:
    """Create a write-only non-sensitive display hint: last 4 chars + short SHA-256 fingerprint."""
    cleaned = token.strip()
    if len(cleaned) < 8:
        return "••••"
    suffix = cleaned[-4:]
    fp = hashlib.sha256(b"AEGISWOL-WEBUI-HINT\x00" + cleaned.encode("utf-8")).hexdigest()[:6]
    return f"••••{suffix} ({fp})"


def _build_aad(user_id: str, server_id: str, field_name: str = "admin_token") -> bytes:
    if not user_id or not server_id or "\x00" in user_id or "\x00" in server_id:
        raise VaultError("Invalid user_id or server_id for vault AAD")
    return VAULT_AAD_PREFIX + f"{user_id}\x00{server_id}\x00{field_name}".encode()


def _derive_aead_key(master_key: bytes, key_id: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=key_id.encode("utf-8"),
        info=VAULT_HKDF_INFO,
    )
    return hkdf.derive(master_key)


class TokenVault:
    """Encrypts and decrypts per-user AegisWOL Admin Tokens bound to (user_id, server_id)."""

    def __init__(
        self,
        primary_key: bytes,
        *,
        primary_key_id: str = DEFAULT_KEY_ID,
        historical_keys: dict[str, bytes] | None = None,
    ) -> None:
        if len(primary_key) != MASTER_KEY_BYTES:
            raise VaultError("primary_key must be 32 bytes")
        self.primary_key_id = primary_key_id
        all_keys: dict[str, bytes] = dict(historical_keys or {})
        all_keys[primary_key_id] = primary_key
        self._ciphers: dict[str, ChaCha20Poly1305] = {
            kid: ChaCha20Poly1305(_derive_aead_key(mkey, kid)) for kid, mkey in all_keys.items()
        }

    def encrypt_token(
        self,
        plaintext_token: str,
        *,
        user_id: str,
        server_id: str,
        field_name: str = "admin_token",
    ) -> tuple[bytes, str, str]:
        """Return (nonce_plus_ciphertext, key_id, masked_hint)."""
        cleaned = plaintext_token.strip()
        if not cleaned:
            raise VaultError("Token must not be empty")
        nonce = os.urandom(NONCE_BYTES)
        aad = _build_aad(user_id, server_id, field_name=field_name)
        cipher = self._ciphers[self.primary_key_id]
        ct = cipher.encrypt(nonce, cleaned.encode("utf-8"), aad)
        return nonce + ct, self.primary_key_id, mask_token_hint(cleaned)

    def decrypt_token(
        self,
        blob: bytes,
        *,
        key_id: str,
        user_id: str,
        server_id: str,
        field_name: str = "admin_token",
    ) -> str:
        """Decrypt and verify AAD binding for a stored secret."""
        if len(blob) <= NONCE_BYTES + 16:
            raise VaultError("Corrupted vault ciphertext length")
        cipher = self._ciphers.get(key_id)
        if cipher is None:
            raise VaultError(f"Unknown vault key_id: {key_id!r}")
        nonce = blob[:NONCE_BYTES]
        ct = blob[NONCE_BYTES:]
        aad = _build_aad(user_id, server_id, field_name=field_name)
        try:
            pt = cipher.decrypt(nonce, ct, aad)
            return pt.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise VaultError("Vault token authentication or AAD verification failed") from exc

    def reencrypt_to_primary(
        self,
        blob: bytes,
        *,
        old_key_id: str,
        user_id: str,
        server_id: str,
        field_name: str = "admin_token",
    ) -> tuple[bytes, str, str]:
        """Decrypt with old_key_id and re-encrypt with a fresh nonce under primary_key_id."""
        plaintext = self.decrypt_token(
            blob,
            key_id=old_key_id,
            user_id=user_id,
            server_id=server_id,
            field_name=field_name,
        )
        return self.encrypt_token(
            plaintext, user_id=user_id, server_id=server_id, field_name=field_name
        )

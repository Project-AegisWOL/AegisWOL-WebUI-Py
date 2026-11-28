"""Unit tests for Argon2id password hasher, ChaCha20-Poly1305 Token Vault, AAD binding, and key rotation."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import (
    TokenVault,
    ensure_vault_key_file,
    generate_vault_key_b64,
    load_keyring_from_file,
    mask_token_hint,
    parse_master_key,
)
from aegiswol_webui.errors import ConfigError, VaultError


def test_argon2id_password_hash_and_verify() -> None:
    # Fast params for unit tests
    hasher = PasswordHasher(memory_cost=8192, iterations=1, lanes=1)
    phc = hasher.hash_password("CorrectHorseBatteryStaple!99")
    assert phc.startswith("$argon2id$")
    assert hasher.verify_password("CorrectHorseBatteryStaple!99", phc) is True
    assert hasher.verify_password("WrongPassword", phc) is False
    # Non-existent user runs dummy verification and returns False
    assert hasher.verify_password("AnyPassword", None) is False


def test_vault_encrypt_decrypt_and_aad_isolation() -> None:
    key = parse_master_key(generate_vault_key_b64())
    vault = TokenVault(key, primary_key_id="v1")

    token = "aw_admin_secret_token_0123456789abcdef"
    blob, kid, hint = vault.encrypt_token(token, user_id="user-alice", server_id="srv-home")

    assert kid == "v1"
    assert token not in hint
    assert hint.startswith("••••cdef")
    assert token.encode("utf-8") not in blob

    # Correct owner and server decrypts cleanly
    recovered = vault.decrypt_token(
        blob,
        key_id=kid,
        user_id="user-alice",
        server_id="srv-home",
    )
    assert recovered == token

    # Cross-user swap must fail AAD authentication
    with pytest.raises(VaultError):
        vault.decrypt_token(
            blob,
            key_id=kid,
            user_id="user-bob",
            server_id="srv-home",
        )

    # Cross-server swap must fail AAD authentication
    with pytest.raises(VaultError):
        vault.decrypt_token(
            blob,
            key_id=kid,
            user_id="user-alice",
            server_id="srv-office",
        )

    # Bit-flip tampering must fail authentication
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    with pytest.raises(VaultError):
        vault.decrypt_token(
            bytes(tampered),
            key_id=kid,
            user_id="user-alice",
            server_id="srv-home",
        )


def test_vault_key_rotation_and_0600_file_permissions(tmp_path: Path) -> None:
    key_file = tmp_path / "vault.key"
    kid1, key1 = ensure_vault_key_file(key_file)
    assert kid1 == "v1"
    assert (key_file.stat().st_mode & 0o777) == 0o600

    v1_vault = TokenVault(key1, primary_key_id="v1")
    blob_v1, _, _ = v1_vault.encrypt_token(
        "super-secret-admin-token-12345678",
        user_id="u1",
        server_id="s1",
    )

    # Rotate to v2 while keeping v1 in keyring file
    key2_b64 = generate_vault_key_b64()
    old_content = key_file.read_text(encoding="utf-8")
    key_file.write_text(f"v2:{key2_b64}\n{old_content}", encoding="utf-8")

    primary_id, keyring = load_keyring_from_file(key_file)
    assert primary_id == "v2"
    assert "v1" in keyring and "v2" in keyring

    v2_vault = TokenVault(
        keyring[primary_id],
        primary_key_id=primary_id,
        historical_keys=keyring,
    )
    # Can still decrypt v1 record
    assert (
        v2_vault.decrypt_token(blob_v1, key_id="v1", user_id="u1", server_id="s1")
        == "super-secret-admin-token-12345678"
    )

    # Re-encrypt to v2
    blob_v2, new_kid, _ = v2_vault.reencrypt_to_primary(
        blob_v1,
        old_key_id="v1",
        user_id="u1",
        server_id="s1",
    )
    assert new_kid == "v2"
    assert blob_v2 != blob_v1
    assert (
        v2_vault.decrypt_token(blob_v2, key_id="v2", user_id="u1", server_id="s1")
        == "super-secret-admin-token-12345678"
    )

    # Overly permissive file permissions (0644) must be rejected
    os.chmod(key_file, 0o644)
    with pytest.raises(ConfigError, match="0600"):
        ensure_vault_key_file(key_file)
    assert mask_token_hint("short") == "••••"

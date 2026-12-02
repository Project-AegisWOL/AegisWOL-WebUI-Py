"""Command-line interface for AegisWOL WebUI.Py (`python -m aegiswol_webui`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
from collections.abc import Callable, Sequence

import uvicorn

from aegiswol_webui.aegis_client.validators import validate_username
from aegiswol_webui.auth.captcha import (
    CAPTCHA_SETTING_CONFIG_KEY,
    load_effective_captcha_config,
    rotate_captcha_secret_in_db,
)
from aegiswol_webui.build_info import version_line
from aegiswol_webui.config import AppConfig, load_config
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import TokenVault, generate_vault_key_b64
from aegiswol_webui.db.connection import DatabaseManager
from aegiswol_webui.db.repositories import Repository
from aegiswol_webui.errors import ConfigError, ValidationError


async def _cmd_create_admin(
    cfg: AppConfig,
    *,
    username: str,
    password: str,
    display_name: str | None,
    email: str | None,
) -> int:
    clean_user = validate_username(username)
    if len(password) < cfg.auth.min_password_length:
        raise ValidationError(
            f"Password must be at least {cfg.auth.min_password_length} characters"
        )
    db = DatabaseManager(cfg.server.data_dir)
    await db.connect()
    try:
        repo = Repository(db.conn)
        if await repo.get_user_by_username_or_email(clean_user) is not None:
            raise ValidationError(f"User {clean_user!r} already exists")
        hasher = PasswordHasher()
        user = await repo.create_user(
            username=clean_user,
            display_name=(display_name or clean_user).strip(),
            password_hash=hasher.hash_password(password),
            role="admin",
            email=email,
            locale_preference=cfg.ui.default_locale,
        )
        print(f"Created admin user: {user.username} (id={user.id})")
        return 0
    finally:
        await db.close()


async def _cmd_create_invite(
    cfg: AppConfig,
    *,
    max_uses: int,
    ttl_hours: int,
    note: str,
) -> int:
    db = DatabaseManager(cfg.server.data_dir)
    await db.connect()
    try:
        repo = Repository(db.conn)
        users = await repo.list_users()
        admins = [u for u in users if u.role == "admin"]
        if not admins:
            raise ValidationError("No admin user exists yet; run create-admin or /setup first")
        raw_code, rec = await repo.create_invite_code(
            created_by_user_id=admins[0].id,
            max_uses=max_uses,
            ttl_hours=ttl_hours,
            note=note,
        )
        print(f"INVITE_CODE={raw_code}")
        print(f"max_uses={rec.max_uses} expires_at_ms={rec.expires_at_ms}")
        return 0
    finally:
        await db.close()


async def _cmd_rotate_vault_key(cfg: AppConfig) -> int:
    """Re-encrypt all stored Server credentials to the current primary vault key."""
    db = DatabaseManager(cfg.server.data_dir)
    await db.connect()
    try:
        repo = Repository(db.conn)
        vault = TokenVault(
            cfg.vault_keyring[cfg.vault_primary_key_id],
            primary_key_id=cfg.vault_primary_key_id,
            historical_keys=cfg.vault_keyring,
        )
        servers = await repo.list_all_servers_for_rotation()
        rotated = 0
        for srv in servers:
            credentials = {}
            for field, credential in (
                ("admin_token", srv.admin_credential),
                ("superadmin_token", srv.superadmin_credential),
            ):
                blob, key_id, _ = credential
                if blob is not None and key_id is not None:
                    credentials[field] = vault.reencrypt_to_primary(
                        blob,
                        old_key_id=key_id,
                        user_id=srv.user_id,
                        server_id=srv.id,
                        field_name=field,
                    )
            new_blob, new_kid, new_hint = credentials.get("admin_token", (None, None, None))
            await repo.update_server(
                user_id=srv.user_id,
                server_id=srv.id,
                name=srv.name,
                base_url=srv.base_url,
                default_ttl_seconds=srv.default_ttl_seconds,
                tls_verify=srv.tls_verify,
                is_default=srv.is_default,
                admin_token_enc=new_blob,
                admin_token_key_id=new_kid,
                admin_token_hint=new_hint,
                superadmin_credential=credentials.get("superadmin_token"),
            )
            rotated += len(credentials)
        captcha_rotated = await rotate_captcha_secret_in_db(repo, vault)
        suffix = " + CAPTCHA secret" if captcha_rotated else ""
        print(
            f"Rotated {rotated} server token record(s){suffix} to primary key_id={cfg.vault_primary_key_id!r}"
        )
        return 0
    finally:
        await db.close()


async def _cmd_disable_captcha(cfg: AppConfig) -> int:
    """Emergency CLI escape hatch to disable CAPTCHA in SQLite instance_settings."""
    db = DatabaseManager(cfg.server.data_dir)
    await db.connect()
    try:
        repo = Repository(db.conn)
        vault = TokenVault(
            cfg.vault_keyring[cfg.vault_primary_key_id],
            primary_key_id=cfg.vault_primary_key_id,
            historical_keys=cfg.vault_keyring,
        )
        current = await load_effective_captcha_config(repo, vault, cfg.auth.captcha)
        updated = current.to_storage_dict()
        updated["enabled"] = False
        await repo.set_setting(CAPTCHA_SETTING_CONFIG_KEY, json.dumps(updated, ensure_ascii=True))
        print("CAPTCHA disabled in instance_settings (recovery mode).")
        return 0
    finally:
        await db.close()


def _bounded_int(lo: int, hi: int) -> Callable[[str], int]:
    """argparse type helper: reject non-integer / out-of-range invite options."""

    def parse(value: str) -> int:
        try:
            parsed = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
        if not lo <= parsed <= hi:
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}, got {parsed}")
        return parsed

    return parse


def _check_listen_address(host: str, port: int) -> None:
    """Fail early with an actionable message when the configured port is busy."""
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise ConfigError(f"Cannot resolve bind_host: {host!r}") from None
    for family, kind, protocol, _, address in addresses:
        with socket.socket(family, kind, protocol) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(address)
            except OSError:
                raise ConfigError(
                    f"Listen address {host}:{port} is already in use; "
                    "change server.port in config.yaml (or pass serve --port), "
                ) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegiswol-webui",
        description="AegisWOL WebUI.Py — Standalone Classic Material Design Web Console",
    )
    parser.add_argument("--version", action="version", version=version_line())
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version", help="Show the installed version and build identity")

    p_serve = sub.add_parser("serve", help="Run the AegisWOL WebUI.Py HTTP server")
    p_serve.add_argument("--config", help="Path to config.yaml (0600)")
    p_serve.add_argument(
        "--host",
        help="Override server.bind_host (containers need 0.0.0.0; default stays loopback)",
    )
    p_serve.add_argument(
        "--port",
        type=_bounded_int(1, 65535),
        help="Override server.port when the default is occupied by another service",
    )

    p_chk = sub.add_parser("check-config", help="Validate configuration and file permissions")
    p_chk.add_argument("--config", required=True, help="Path to config.yaml (0600)")

    sub.add_parser("gen-vault-key", help="Generate a 32-byte Base64 Vault Master Key")

    p_adm = sub.add_parser("create-admin", help="Create an administrator account in SQLite")
    p_adm.add_argument("--config", help="Path to config.yaml (0600)")
    p_adm.add_argument("--username", required=True)
    p_adm.add_argument(
        "--password",
        help="Password (INSECURE: visible in shell history/ps; prefer AEGISWOL_WEBUI_ADMIN_PASSWORD env or stdin)",
    )
    p_adm.add_argument("--display-name")
    p_adm.add_argument("--email")

    p_inv = sub.add_parser("create-invite", help="Generate an invite code")
    p_inv.add_argument("--config", help="Path to config.yaml (0600)")
    p_inv.add_argument("--max-uses", type=_bounded_int(1, 100), default=1)
    p_inv.add_argument("--ttl-hours", type=_bounded_int(1, 720), default=72)
    p_inv.add_argument("--note", default="")

    p_rot = sub.add_parser(
        "rotate-vault-key", help="Re-encrypt all saved Server credentials to primary key"
    )
    p_rot.add_argument("--config", help="Path to config.yaml (0600)")

    p_cap = sub.add_parser(
        "disable-captcha", help="Disable CAPTCHA verification in SQLite (admin lockout recovery)"
    )
    p_cap.add_argument("--config", help="Path to config.yaml (0600)")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(version_line())
        return 0

    if args.command == "gen-vault-key":
        print(generate_vault_key_b64())
        return 0

    try:
        cfg = load_config(getattr(args, "config", None))
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.command == "check-config":
        print(
            f"Configuration OK: bind={cfg.server.bind_host}:{cfg.server.port} "
            f"data_dir={cfg.server.data_dir} vault_key_id={cfg.vault_primary_key_id}"
        )
        return 0

    try:
        if args.command == "create-admin":
            # Prefer env/stdin so secrets never appear in shell history or ps.
            import getpass

            password = os.environ.get("AEGISWOL_WEBUI_ADMIN_PASSWORD", "").strip()
            if not password and args.password:
                password = args.password
                print(
                    "Warning: --password exposes the secret in shell history and process listings; "
                    "use AEGISWOL_WEBUI_ADMIN_PASSWORD or stdin instead.",
                    file=sys.stderr,
                )
            elif not sys.stdin.isatty():
                password = sys.stdin.read().rstrip("\r\n")
            else:
                password = getpass.getpass("Admin password: ")
            if not password:
                print("Error: admin password must not be empty", file=sys.stderr)
                return 1
            return asyncio.run(
                _cmd_create_admin(
                    cfg,
                    username=args.username,
                    password=password,
                    display_name=args.display_name,
                    email=args.email,
                )
            )
        if args.command == "create-invite":
            return asyncio.run(
                _cmd_create_invite(
                    cfg,
                    max_uses=args.max_uses,
                    ttl_hours=args.ttl_hours,
                    note=args.note,
                )
            )
        if args.command == "rotate-vault-key":
            return asyncio.run(_cmd_rotate_vault_key(cfg))
        if args.command == "disable-captcha":
            return asyncio.run(_cmd_disable_captcha(cfg))
    except (ConfigError, ValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.command == "serve":
        from aegiswol_webui.app import create_app

        host = getattr(args, "host", None) or cfg.server.bind_host
        port = getattr(args, "port", None) or cfg.server.port
        try:
            _check_listen_address(host, port)
        except ConfigError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
        # Startup banner: always visible, independent of uvicorn's log level.
        print(version_line(), flush=True)
        app = create_app(cfg)
        uvicorn.run(
            app,
            host=host,
            port=port,
            workers=1,
            log_level=cfg.server.log_level.lower(),
        )
        return 0

    return 1

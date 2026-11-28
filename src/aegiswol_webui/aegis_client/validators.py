"""Input validators strictly aligned with AegisWOL Server specifications."""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Any

from aegiswol_webui.errors import ValidationError

CLIENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,31}$")

MAC_COLON_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
MAC_HYPHEN_RE = re.compile(r"^[0-9a-fA-F]{2}(-[0-9a-fA-F]{2}){5}$")
MAC_PLAIN_RE = re.compile(r"^[0-9a-fA-F]{12}$")

ALLOWED_DEVICE_ICONS = frozenset(
    {
        "computer",
        "storage",
        "dns",
        "router",
        "sports_esports",
        "desktop_windows",
        "laptop_mac",
        "tv",
        "memory",
        "cloud_queue",
    }
)


def validate_username(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Username must be a string")
    cleaned = value.strip()
    if not USERNAME_RE.fullmatch(cleaned):
        raise ValidationError("Username must be 2–32 characters (letters, numbers, '_', '.', '-')")
    return cleaned


def validate_client_id(value: Any) -> str:
    """Validate router client_id syntax: ^[a-z0-9][a-z0-9_-]{0,63}$."""
    if not isinstance(value, str):
        raise ValidationError("client_id must be a string")
    cleaned = value.strip()
    if not CLIENT_ID_RE.fullmatch(cleaned):
        raise ValidationError(
            "Invalid client_id format (must be 1–64 lowercase letters, digits, '_', or '-')"
        )
    return cleaned


def normalize_mac(value: Any) -> str:
    """Validate and normalize target MAC to lowercase colon format (non-zero unicast only)."""
    if not isinstance(value, str):
        raise ValidationError("MAC address must be a string")
    cleaned = value.strip()
    if MAC_COLON_RE.fullmatch(cleaned):
        hex_str = cleaned.replace(":", "")
    elif MAC_HYPHEN_RE.fullmatch(cleaned):
        hex_str = cleaned.replace("-", "")
    elif MAC_PLAIN_RE.fullmatch(cleaned):
        hex_str = cleaned
    else:
        raise ValidationError("Invalid MAC address format (expected AA:BB:CC:DD:EE:FF)")

    raw = bytes.fromhex(hex_str)
    if raw == b"\x00\x00\x00\x00\x00\x00":
        raise ValidationError("MAC address must not be all zeros")
    if raw[0] & 0x01:
        raise ValidationError("MAC address must be a unicast address (multicast bit is set)")

    return ":".join(f"{b:02x}" for b in raw)


def validate_broadcast_ipv4(value: Any) -> str:
    """Accept 255.255.255.255 or directed broadcast *.255; reject multicast/loopback/0.x/host."""
    if not isinstance(value, str):
        raise ValidationError("broadcast_ipv4 must be a string")
    cleaned = value.strip()
    try:
        addr = ipaddress.IPv4Address(cleaned)
    except ipaddress.AddressValueError as exc:
        raise ValidationError("Invalid IPv4 broadcast address") from exc

    canonical = str(addr)
    if canonical != cleaned:
        raise ValidationError("Non-canonical IPv4 address format")

    if canonical == "255.255.255.255":
        return canonical

    octets = addr.packed
    if octets[3] != 255:
        raise ValidationError("broadcast_ipv4 must be 255.255.255.255 or end with .255")
    if octets[0] == 0:
        raise ValidationError("broadcast_ipv4 must not be in 0.0.0.0/8")
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        raise ValidationError("broadcast_ipv4 must not be loopback, multicast, or reserved")

    return canonical


def validate_port(value: Any, *, default: int = 9) -> int:
    """Validate UDP port in 1..65535."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        raise ValidationError("Port must be an integer between 1 and 65535")
    try:
        port = int(str(value).strip())
    except ValueError as exc:
        raise ValidationError("Port must be an integer between 1 and 65535") from exc
    if not (1 <= port <= 65535):
        raise ValidationError("Port must be between 1 and 65535")
    return port


def validate_ttl_seconds(value: Any, *, default: int | None = 60) -> int | None:
    """Validate task TTL in 5..300 seconds."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        raise ValidationError("ttl_seconds must be an integer between 5 and 300")
    try:
        ttl = int(str(value).strip())
    except ValueError as exc:
        raise ValidationError("ttl_seconds must be an integer between 5 and 300") from exc
    if not (5 <= ttl <= 300):
        raise ValidationError("ttl_seconds must be between 5 and 300")
    return ttl


def validate_task_id(value: Any) -> str:
    if not isinstance(value, str) or not TASK_ID_RE.fullmatch(value.strip()):
        raise ValidationError("Invalid task_id format")
    return value.strip()


def generate_idempotency_key() -> str:
    """Generate a UUIDv4 Idempotency-Key satisfying ^[A-Za-z0-9._:-]{16,128}$."""
    return str(uuid.uuid4())

"""SSRF protection and outbound egress policy enforcement for user-supplied AegisWOL Server URLs."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Callable
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from aegiswol_webui.errors import EgressBlockedError

if TYPE_CHECKING:
    from aegiswol_webui.config import EgressConfig

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address

METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _default_resolve_ips(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressBlockedError(f"Unable to resolve target hostname: {hostname}") from exc
    ips: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%")[0]
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise EgressBlockedError(f"No IP addresses resolved for hostname: {hostname}")
    return ips


def _check_single_ip(ip: IPAddr, cfg: EgressConfig) -> None:
    # Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_unspecified or ip.is_multicast:
        raise EgressBlockedError(f"Target IP {ip} is unspecified or multicast")

    if cfg.block_metadata_ips or ip.is_link_local:
        for net in METADATA_NETWORKS:
            if ip in net:
                raise EgressBlockedError(
                    f"Target IP {ip} is blocked (link-local / cloud metadata range)"
                )

    if cfg.mode == "public" or not cfg.allow_private_networks:
        if ip.is_loopback or ip.is_private or ip.is_reserved:
            raise EgressBlockedError(
                f"Target IP {ip} is private/loopback and not allowed in current egress policy"
            )
        if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
            raise EgressBlockedError(f"Target IP {ip} is in CGNAT range and not allowed")


def _matches_allowlist(
    hostname: str, resolved_ips: list[IPAddr], allowed_hosts: tuple[str, ...]
) -> bool:
    host_l = hostname.lower()
    for entry in allowed_hosts:
        item = entry.strip().lower()
        if not item:
            continue
        if item == host_l:
            return True
        try:
            net = ipaddress.ip_network(item, strict=False)
            if resolved_ips and all(ip in net for ip in resolved_ips):
                return True
        except ValueError:
            pass
    return False


def validate_and_normalize_server_url_detailed(
    raw_url: str,
    cfg: EgressConfig,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, str, str]:
    """Validate URL and return ``(normalized_url, hostname, validated_ip)``.

    The returned IP is the first resolved address that passed all egress checks.
    Callers can pin their TCP connection to it via PinnedAsyncTransport to close
    the DNS-rebinding (validate-then-resolve-again) gap.
    """
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > 512:
        raise EgressBlockedError("Server URL must be non-empty and at most 512 characters")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise EgressBlockedError("Server URL scheme must be https:// (or http:// when enabled)")
    if scheme == "http" and not cfg.allow_insecure_http:
        raise EgressBlockedError(
            "Plain HTTP is disabled by security policy; use https:// (required by AegisWOL Server Admin API)"
        )
    if parsed.username or parsed.password:
        raise EgressBlockedError("Server URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise EgressBlockedError("Server URL must not contain query parameters or fragments")

    hostname = parsed.hostname
    if not hostname:
        raise EgressBlockedError("Server URL is missing a valid hostname")

    try:
        # urlparse already raises ValueError for out-of-range ports, so an
        # extra 1..65535 check here was unreachable dead code.
        port = parsed.port
    except ValueError as exc:
        raise EgressBlockedError("Server URL contains an invalid port") from exc

    resolved_objs: list[IPAddr] = []
    try:
        lit_ip = ipaddress.ip_address(hostname)
        resolved_objs.append(lit_ip)
    except ValueError:
        resolve_fn = resolver or _default_resolve_ips
        for ip_str in resolve_fn(hostname):
            try:
                resolved_objs.append(ipaddress.ip_address(ip_str))
            except ValueError as exc:
                raise EgressBlockedError(f"Invalid resolved IP address {ip_str!r}") from exc

    for ip_obj in resolved_objs:
        _check_single_ip(ip_obj, cfg)

    if cfg.mode == "allowlist" and not _matches_allowlist(
        hostname, resolved_objs, cfg.allowed_hosts
    ):
        raise EgressBlockedError(
            f"Target host {hostname!r} is not in egress.allowed_hosts allowlist"
        )

    path = parsed.path.rstrip("/")
    for suffix in ("/api/v1/admin", "/api/v1", "/api"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break

    host_fmt = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    norm_url = f"{scheme}://{netloc}{path}"
    validated_ip = str(resolved_objs[0])
    return norm_url, hostname, validated_ip


def validate_and_normalize_server_url(
    raw_url: str,
    cfg: EgressConfig,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Validate scheme, hostname, path, and resolved IPs against EgressConfig. Return normalized base URL."""
    norm_url, _, _ = validate_and_normalize_server_url_detailed(raw_url, cfg, resolver=resolver)
    return norm_url


async def async_validate_and_normalize_server_url_detailed(
    raw_url: str,
    cfg: EgressConfig,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, str, str]:
    """Async wrapper returning (normalized_url, hostname, validated_ip)."""
    return await asyncio.to_thread(
        validate_and_normalize_server_url_detailed, raw_url, cfg, resolver=resolver
    )


async def async_validate_and_normalize_server_url(
    raw_url: str,
    cfg: EgressConfig,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """Async wrapper around validate_and_normalize_server_url to avoid blocking the event loop on DNS."""
    norm_url, _, _ = await async_validate_and_normalize_server_url_detailed(
        raw_url, cfg, resolver=resolver
    )
    return norm_url

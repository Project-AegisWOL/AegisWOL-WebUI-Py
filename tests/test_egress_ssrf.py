"""Unit tests for SSRF egress protection, scheme enforcement, metadata blocking, and allowlist mode."""

from __future__ import annotations

import pytest

from aegiswol_webui.aegis_client.egress import validate_and_normalize_server_url
from aegiswol_webui.config import EgressConfig
from aegiswol_webui.errors import EgressBlockedError


def test_egress_homelab_mode_allows_https_lan_and_blocks_http_and_metadata() -> None:
    cfg = EgressConfig(
        mode="homelab",
        allow_insecure_http=False,
        allow_private_networks=True,
        block_metadata_ips=True,
    )

    # LAN HTTPS is allowed in homelab mode and trailing /api/v1/admin is stripped cleanly
    assert (
        validate_and_normalize_server_url("https://192.168.1.10:8443/api/v1/admin/", cfg)
        == "https://192.168.1.10:8443"
    )
    assert (
        validate_and_normalize_server_url(
            "https://wol.home.arpa",
            cfg,
            resolver=lambda _: ["10.0.0.5"],
        )
        == "https://wol.home.arpa"
    )

    # Plain HTTP rejected by default
    with pytest.raises(EgressBlockedError, match="Plain HTTP is disabled"):
        validate_and_normalize_server_url("http://192.168.1.10:8080", cfg)

    # Cloud metadata IPv4, IPv4-mapped IPv6, and link-local must always be blocked
    for bad_url in (
        "https://169.254.169.254",
        "https://[::ffff:169.254.169.254]",
        "https://100.100.100.200",
        "https://[fe80::1]",
        "https://0.0.0.0",
        "https://224.0.0.1",
    ):
        with pytest.raises(EgressBlockedError):
            validate_and_normalize_server_url(bad_url, cfg)

    # DNS rebinding to metadata IP must be blocked
    with pytest.raises(EgressBlockedError, match="metadata"):
        validate_and_normalize_server_url(
            "https://evil.example.com",
            cfg,
            resolver=lambda _: ["169.254.169.254"],
        )

    # Embedded userinfo and query strings rejected
    with pytest.raises(EgressBlockedError, match="credentials"):
        validate_and_normalize_server_url("https://admin:secret@192.168.1.10", cfg)
    with pytest.raises(EgressBlockedError, match="query"):
        validate_and_normalize_server_url("https://192.168.1.10?token=abc", cfg)


def test_egress_public_and_allowlist_modes() -> None:
    pub_cfg = EgressConfig(
        mode="public",
        allow_insecure_http=False,
        allow_private_networks=False,
        block_metadata_ips=True,
    )
    with pytest.raises(EgressBlockedError, match="private/loopback"):
        validate_and_normalize_server_url("https://192.168.1.10", pub_cfg)
    with pytest.raises(EgressBlockedError, match="private/loopback"):
        validate_and_normalize_server_url("https://127.0.0.1:8443", pub_cfg)
    assert (
        validate_and_normalize_server_url(
            "https://wol.example.com",
            pub_cfg,
            resolver=lambda _: ["93.184.216.34"],
        )
        == "https://wol.example.com"
    )

    allow_cfg = EgressConfig(
        mode="allowlist",
        allow_insecure_http=True,
        allow_private_networks=True,
        allowed_hosts=("192.168.50.0/24", "wol.trusted.lan"),
    )
    assert (
        validate_and_normalize_server_url("http://192.168.50.9:8080", allow_cfg)
        == "http://192.168.50.9:8080"
    )
    with pytest.raises(EgressBlockedError, match="allowlist"):
        validate_and_normalize_server_url("http://192.168.99.1:8080", allow_cfg)

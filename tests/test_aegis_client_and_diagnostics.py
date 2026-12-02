"""Unit tests for AegisServerClient, validators, redirect blocking, and 4-case EXPIRED diagnostics."""

from __future__ import annotations

import json

import httpx
import pytest

from aegiswol_webui.aegis_client.client import MAX_CLIENT_LIST_BYTES, AegisServerClient
from aegiswol_webui.aegis_client.diagnostics import TaskDiagnosis, diagnose_task
from aegiswol_webui.aegis_client.validators import (
    normalize_mac,
    validate_broadcast_ipv4,
    validate_client_id,
    validate_port,
)
from aegiswol_webui.config import EgressConfig
from aegiswol_webui.errors import UpstreamAegisError, ValidationError


def test_validators_match_aegiswol_server_rules() -> None:
    assert validate_client_id("home-router_01") == "home-router_01"
    with pytest.raises(ValidationError):
        validate_client_id("UPPERCASE-NOT-ALLOWED")

    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValidationError, match="all zeros"):
        normalize_mac("00:00:00:00:00:00")
    with pytest.raises(ValidationError, match="unicast"):
        normalize_mac("01:00:5e:00:00:01")

    assert validate_broadcast_ipv4("255.255.255.255") == "255.255.255.255"
    assert validate_broadcast_ipv4("192.168.1.255") == "192.168.1.255"
    with pytest.raises(ValidationError):
        validate_broadcast_ipv4("192.168.1.10")
    with pytest.raises(ValidationError):
        validate_broadcast_ipv4("127.0.0.255")

    assert validate_port("9") == 9
    with pytest.raises(ValidationError):
        validate_port(70000)


def test_four_case_expired_diagnostics() -> None:
    # Case 1: Never polled
    d1 = diagnose_task(
        {
            "status": "EXPIRED",
            "attempt_count": 0,
            "last_dispatched_at": None,
            "late_ack_at": None,
            "last_failure_code": None,
        }
    )
    assert d1.case_code == "expired_never_polled"

    # Case 2: Local UDP failure on router
    d2 = diagnose_task(
        {
            "status": "EXPIRED",
            "attempt_count": 2,
            "last_dispatched_at": "2026-11-26T10:00:05Z",
            "late_ack_at": None,
            "last_failure_code": "udp_send_failed",
        }
    )
    assert d2.case_code == "expired_local_udp_failure"
    assert "udp_send_failed" in d2.headline

    # Case 3: Late ACK arrived after TTL
    d3 = diagnose_task(
        {
            "status": "EXPIRED",
            "attempt_count": 1,
            "last_dispatched_at": "2026-11-26T10:00:05Z",
            "late_ack_at": "2026-11-26T10:01:02Z",
            "last_failure_code": None,
        }
    )
    assert d3.case_code == "expired_late_ack"

    # Case 4: Packet drop / proxy buffering
    d4 = diagnose_task(
        {
            "status": "EXPIRED",
            "attempt_count": 3,
            "last_dispatched_at": "2026-11-26T10:00:05Z",
            "late_ack_at": None,
            "last_failure_code": None,
        }
    )
    assert d4.case_code == "expired_dropped_or_proxy_buffered"

    # ACKED physical semantics reminder
    d_ack = diagnose_task({"status": "ACKED", "attempt_count": 1})
    assert d_ack.case_code == "acked_confirmed"


def test_late_ack_detail_carries_localizable_time() -> None:
    """The late-ACK timestamp is a <time> element so app.js rewrites it locally."""
    from markupsafe import Markup

    def late(value: str, locale: str = "zh-CN") -> TaskDiagnosis:
        return diagnose_task(
            {
                "status": "EXPIRED",
                "attempt_count": 1,
                "last_dispatched_at": "2026-11-26T10:00:05Z",
                "late_ack_at": value,
                "last_failure_code": None,
            },
            locale=locale,
        )

    d = late("2026-11-26T10:01:02Z")
    assert isinstance(d.detail, Markup)
    assert 'datetime="2026-11-26T10:01:02Z" data-aw-time' in d.detail
    assert "2026-11-26 10:01:02 UTC" in d.detail  # no-JS fallback text
    assert "data-aw-time" in late("2026-11-26T10:01:02Z", "en-US").detail

    # An unparseable / hostile upstream timestamp is escaped, never emitted as markup.
    assert "<img" not in late("<img onerror=1>").detail
    assert "&lt;img" in late("<img onerror=1>").detail

    # Branches with untrusted upstream values stay plain strings (Jinja autoescapes them).
    d_err = diagnose_task({"status": "PENDING", "poll_error": "<script>alert(1)</script>"})
    assert isinstance(d_err.detail, str) and not isinstance(d_err.detail, Markup)


async def test_aegis_server_client_wake_redirect_block_and_error_translation() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/readyz":
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/api/v1/admin/clients":
            if request.headers.get("authorization") != "Bearer valid-admin-token-123":
                return httpx.Response(
                    401,
                    json={"error": {"code": "unauthorized", "message": "authentication failed"}},
                )
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {
                            "client_id": "home-router-01",
                            "description": "Main OpenWrt",
                            "etag": '"00000000000000000000000000000000"',
                            "online": True,
                            "poll_in_progress": True,
                            "last_seen_at": "2026-11-26T12:00:00Z",
                            "last_ip": "1.2.3.4",
                            "pending_task_count": 0,
                        }
                    ]
                },
            )
        if request.url.path == "/api/v1/admin/wake":
            assert "idempotency-key" in request.headers
            payload = json.loads(request.content.decode("utf-8"))
            if payload["client_id"] == "redirect-me":
                return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})
            return httpx.Response(
                202,
                headers={"Idempotency-Replayed": "true"},
                json={
                    "task_id": "t-123",
                    "client_id": payload["client_id"],
                    "mac": payload["mac"],
                    "broadcast_ipv4": payload["broadcast_ipv4"],
                    "port": payload["port"],
                    "status": "PENDING",
                    "attempt_count": 0,
                    "created_at": "2026-11-26T12:00:00Z",
                    "expires_at": "2026-11-26T12:01:00Z",
                    "client_online": True,
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "not found"}})

    egress_cfg = EgressConfig(mode="homelab", allow_private_networks=True)
    client = AegisServerClient(egress_cfg, transport=httpx.MockTransport(handler))

    ok_res = await client.test_connection("https://192.168.1.10", "valid-admin-token-123")
    assert ok_res.ok is True
    assert ok_res.total_clients == 1
    assert ok_res.online_clients == 1

    bad_res = await client.test_connection("https://192.168.1.10", "wrong-token")
    assert bad_res.ok is False
    assert bad_res.error_code == "unauthorized"

    task, replayed, idem = await client.create_wake_task(
        "https://192.168.1.10",
        "valid-admin-token-123",
        client_id="home-router-01",
        mac="AA-BB-CC-DD-EE-FF",
        broadcast_ipv4="192.168.1.255",
        port=9,
        ttl_seconds=60,
    )
    assert task["task_id"] == "t-123"
    assert task["mac"] == "aa:bb:cc:dd:ee:ff"
    assert replayed is True
    assert len(idem) == 36

    # Redirect must be rejected immediately
    with pytest.raises(UpstreamAegisError, match="redirect"):
        await client.create_wake_task(
            "https://192.168.1.10",
            "valid-admin-token-123",
            client_id="redirect-me",
            mac="AA:BB:CC:DD:EE:FF",
            broadcast_ipv4="192.168.1.255",
        )


@pytest.mark.parametrize("ready_status", [403, 404])
async def test_connection_treats_proxy_hidden_readyz_as_skipped(ready_status: int) -> None:
    """Reference proxy hides /readyz; 403/404 must not fail an otherwise healthy server."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/readyz":
            return httpx.Response(ready_status)
        if request.url.path == "/api/v1/admin/clients":
            return httpx.Response(200, json={"clients": []})
        return httpx.Response(404)

    egress_cfg = EgressConfig(mode="homelab", allow_private_networks=True)
    client = AegisServerClient(egress_cfg, transport=httpx.MockTransport(handler))
    res = await client.test_connection("https://192.168.1.10", "valid-admin-token-123")

    assert res.ok is True
    assert res.health_ok is True
    assert res.ready_ok is False
    assert res.auth_ok is True
    assert res.error_code is None
    assert res.message == "连接成功：服务健康，已发现 0 台路由器（0 台在线）"


async def test_client_list_supports_full_capacity_and_rejects_oversize() -> None:
    entries = [
        {
            "client_id": f"{i:064d}",
            "description": "\0" * 256,
            "online": True,
            "etag": '"00000000000000000000000000000000"',
        }
        for i in range(8192)
    ]
    data = json.dumps({"clients": entries}).encode()
    assert 1024 * 1024 < len(data) < MAX_CLIENT_LIST_BYTES
    oversized = False

    class ResponseBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            if oversized:
                chunk = b"x" * (64 * 1024)
                for _ in range(MAX_CLIENT_LIST_BYTES // len(chunk) + 1):
                    yield chunk
                pytest.fail("oversized response was read to the end")
            else:
                yield data

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/clients"):
            assert request.headers["accept-encoding"] == "identity"
            return httpx.Response(200, stream=ResponseBody())
        return httpx.Response(200, json={"status": "ok"})

    client = AegisServerClient(EgressConfig(), transport=httpx.MockTransport(handler))
    args = ("https://192.168.1.10", "valid-admin-token-123")
    assert len(await client.list_clients(*args)) == 8192
    assert (await client.test_connection(*args)).total_clients == 8192
    oversized = True
    with pytest.raises(UpstreamAegisError) as exc:
        await client.list_clients(*args)
    assert exc.value.upstream_code == "oversized_response"


async def test_connection_still_fails_on_unready_server() -> None:
    """A genuine 503 from /readyz must remain a failure."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/healthz", "/api/v1/admin/clients"}:
            return httpx.Response(
                200, json={"clients": []} if "clients" in request.url.path else {}
            )
        if request.url.path == "/readyz":
            return httpx.Response(503)
        return httpx.Response(404)

    egress_cfg = EgressConfig(mode="homelab", allow_private_networks=True)
    client = AegisServerClient(egress_cfg, transport=httpx.MockTransport(handler))
    res = await client.test_connection("https://192.168.1.10", "valid-admin-token-123")

    assert res.ok is False
    assert res.error_code == "health_check_failed"
    assert "readyz" in res.message

"""Stateless BFF HTTP client for AegisWOL Server Admin and Health APIs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from aegiswol_webui.aegis_client.egress import async_validate_and_normalize_server_url_detailed
from aegiswol_webui.aegis_client.pinned_transport import PinnedAsyncTransport
from aegiswol_webui.aegis_client.validators import (
    generate_idempotency_key,
    normalize_mac,
    validate_broadcast_ipv4,
    validate_client_id,
    validate_port,
    validate_task_id,
    validate_ttl_seconds,
)
from aegiswol_webui.config import EgressConfig
from aegiswol_webui.errors import EgressBlockedError, UpstreamAegisError

MAX_UPSTREAM_RESPONSE_BYTES = 1024 * 1024  # 1 MiB


@dataclass(frozen=True, slots=True)
class ConnectionTestResult:
    ok: bool
    health_ok: bool
    ready_ok: bool
    auth_ok: bool
    total_clients: int
    online_clients: int
    status_code: int
    error_code: str | None
    message: str


def translate_upstream_error(
    status_code: int,
    code: str,
    raw_msg: str,
    *,
    retry_after: int | None = None,
    locale: str = "zh-CN",
) -> str:
    """Translate AegisWOL Server error codes into actionable user messages."""
    zh = locale != "en-US"
    if status_code == 401 or code == "unauthorized":
        return (
            "Admin Token 认证失败（401 Unauthorized），请检查或更新该服务器的 Admin Token。"
            if zh
            else "Admin Token authentication failed (401 Unauthorized). Please verify or update your token."
        )
    if status_code == 403 or code == "https_required":
        return (
            "AegisWOL Server 拒绝了非 HTTPS Admin 请求（403 https_required），请使用 https:// 并检查反向代理 X-Forwarded-Proto 配置。"
            if zh
            else "AegisWOL Server rejected plain HTTP on Admin API (403 https_required). Use https:// and check reverse proxy headers."
        )
    if status_code == 404 and code == "client_not_found":
        return (
            "目标路由器 client_id 未在该 AegisWOL Server 注册（404 client_not_found）。"
            if zh
            else "Target router client_id is not registered on this AegisWOL Server (404 client_not_found)."
        )
    if status_code == 404 and code == "task_not_found":
        return (
            "未找到该唤醒任务，可能已超过服务端保留期被清理（404 task_not_found）。"
            if zh
            else "Wake task not found; it may have passed server retention (404 task_not_found)."
        )
    if status_code == 409 and code == "client_disabled":
        return (
            "目标路由器已被服务器管理员禁用（409 client_disabled）。"
            if zh
            else "Target router client is disabled on the server (409 client_disabled)."
        )
    if status_code == 409 and code == "idempotency_conflict":
        return (
            "幂等键冲突（409 idempotency_conflict），请重新发起唤醒请求。"
            if zh
            else "Idempotency-Key conflict (409 idempotency_conflict). Please retry."
        )
    if status_code == 429 or code == "rate_limited":
        wait_str = (
            f"（建议等待 {retry_after} 秒）"
            if (zh and retry_after)
            else (f" (retry after {retry_after}s)" if retry_after else "")
        )
        return (
            f"触发 AegisWOL Server 速率限制（429 rate_limited）{wait_str}。"
            if zh
            else f"AegisWOL Server rate limit exceeded (429 rate_limited){wait_str}."
        )
    if status_code == 503:
        return (
            f"AegisWOL Server 暂时不可用或正在关闭（503 {code}）。"
            if zh
            else f"AegisWOL Server temporarily unavailable (503 {code})."
        )
    return f"[{status_code} {code}] {raw_msg}"


class AegisServerClient:
    """Async HTTP client talking strictly to AegisWOL Server's public Admin & Health APIs."""

    def __init__(
        self,
        egress_cfg: EgressConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.egress_cfg = egress_cfg
        self._transport = transport

    def _make_client(
        self,
        *,
        tls_verify: bool,
        timeout_seconds: float | None = None,
        pinned_host: str | None = None,
        pinned_ip: str | None = None,
    ) -> httpx.AsyncClient:
        effective = (
            float(timeout_seconds)
            if timeout_seconds is not None
            else float(self.egress_cfg.request_timeout_seconds)
        )
        timeout = httpx.Timeout(effective, connect=min(5.0, effective))
        transport = self._transport
        # Pin DNS only when no test transport is injected.  The IP has already
        # passed egress validation; this closes the DNS-rebinding TOCTOU window.
        if transport is None and pinned_host and pinned_ip:
            transport = PinnedAsyncTransport(host=pinned_host, ip=pinned_ip, tls_verify=tls_verify)
        return httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,  # Mandatory: never leak Bearer token or bypass SSRF via 3xx
            verify=tls_verify,
            transport=transport,
            headers={"User-Agent": "AegisWOL-WebUI-Py/0.1.0"},
        )

    def _admin_headers(
        self, admin_token: str, *, extra: dict[str, str] | None = None
    ) -> dict[str, str]:
        tok = admin_token.strip()
        if not tok or "\r" in tok or "\n" in tok:
            raise UpstreamAegisError(400, "invalid_token_format", "Invalid Admin Token characters")
        headers = {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/json",
        }
        if extra:
            headers.update(extra)
        return headers

    def _parse_json_or_raise(
        self, resp: httpx.Response, *, locale: str = "zh-CN"
    ) -> dict[str, Any]:
        if len(resp.content) > MAX_UPSTREAM_RESPONSE_BYTES:
            raise UpstreamAegisError(502, "oversized_response", "Upstream response exceeded 1 MiB")
        if 300 <= resp.status_code < 400:
            raise UpstreamAegisError(
                502,
                "redirect_rejected",
                "Upstream server returned HTTP redirect (3xx), which is forbidden for security",
            )
        try:
            payload = resp.json()
        except (ValueError, TypeError) as exc:
            if resp.status_code >= 400:
                raise UpstreamAegisError(
                    resp.status_code,
                    f"http_{resp.status_code}",
                    f"Upstream HTTP {resp.status_code} (non-JSON response)",
                ) from exc
            raise UpstreamAegisError(
                502, "invalid_json", "Upstream returned malformed JSON"
            ) from exc

        if not isinstance(payload, dict):
            raise UpstreamAegisError(
                502, "invalid_json_shape", "Upstream JSON root must be an object"
            )

        if resp.status_code >= 400:
            err_obj = payload.get("error")
            code = f"http_{resp.status_code}"
            msg = f"HTTP {resp.status_code}"
            if isinstance(err_obj, dict):
                code = str(err_obj.get("code") or code)
                msg = str(err_obj.get("message") or msg)
            retry_hdr = resp.headers.get("retry-after")
            retry_val = int(retry_hdr) if (retry_hdr and retry_hdr.isdigit()) else None
            friendly = translate_upstream_error(
                resp.status_code,
                code,
                msg,
                retry_after=retry_val,
                locale=locale,
            )
            raise UpstreamAegisError(resp.status_code, code, friendly, retry_after=retry_val)

        return payload

    async def test_connection(
        self,
        base_url: str,
        admin_token: str,
        *,
        tls_verify: bool = True,
        locale: str = "zh-CN",
    ) -> ConnectionTestResult:
        """Probe /healthz, /readyz, and /api/v1/admin/clients on the target AegisWOL Server.

        The reference reverse proxy deliberately does not expose /readyz publicly, so a
        403/404 there is treated as "not exposed" rather than a readiness failure when
        /healthz and the authenticated Admin API both succeed.
        """
        zh = locale != "en-US"
        try:
            (
                norm_url,
                target_host,
                validated_ip,
            ) = await async_validate_and_normalize_server_url_detailed(base_url, self.egress_cfg)
        except EgressBlockedError as exc:
            return ConnectionTestResult(
                ok=False,
                health_ok=False,
                ready_ok=False,
                auth_ok=False,
                total_clients=0,
                online_clients=0,
                status_code=400,
                error_code="egress_blocked",
                message=exc.message,
            )

        health_ok = False
        ready_ok = False
        ready_not_exposed = False
        async with self._make_client(
            tls_verify=tls_verify, pinned_host=target_host, pinned_ip=validated_ip
        ) as client:
            try:
                h_resp = await client.get(f"{norm_url}/healthz")
                health_ok = h_resp.status_code == 200
                r_resp = await client.get(f"{norm_url}/readyz")
                ready_ok = r_resp.status_code == 200
                ready_not_exposed = r_resp.status_code in (403, 404)
                c_resp = await client.get(
                    f"{norm_url}/api/v1/admin/clients",
                    headers=self._admin_headers(admin_token),
                )
            except httpx.HTTPError as exc:
                return ConnectionTestResult(
                    ok=False,
                    health_ok=health_ok,
                    ready_ok=ready_ok,
                    auth_ok=False,
                    total_clients=0,
                    online_clients=0,
                    status_code=502,
                    error_code="network_error",
                    message=(
                        f"无法连接到 AegisWOL Server：{exc}"
                        if zh
                        else f"Failed to connect to AegisWOL Server: {exc}"
                    ),
                )

            try:
                data = self._parse_json_or_raise(c_resp, locale=locale)
            except UpstreamAegisError as exc:
                return ConnectionTestResult(
                    ok=False,
                    health_ok=health_ok,
                    ready_ok=ready_ok,
                    auth_ok=False,
                    total_clients=0,
                    online_clients=0,
                    status_code=exc.status_code,
                    error_code=exc.upstream_code,
                    message=exc.message,
                )

            raw_clients = data.get("clients")
            clients_list = raw_clients if isinstance(raw_clients, list) else []
            total = len(clients_list)
            online = sum(1 for c in clients_list if isinstance(c, dict) and c.get("online") is True)
            # Auth succeeded (admin API returned 200), but health/ready probes are
            # part of the result and must be reflected in `ok` and the message.
            # A 403/404 on /readyz means the reverse proxy hides the endpoint by
            # design (see Server docs/deployment.md), not that the server is down.
            ok = health_ok and (ready_ok or ready_not_exposed)
            if ok and ready_ok:
                msg = (
                    f"连接成功：服务就绪，已发现 {total} 台路由器（{online} 台在线）"
                    if zh
                    else f"Connected: server ready, {total} routers discovered ({online} online)"
                )
            elif ok:
                msg = (
                    f"连接成功：服务健康，已发现 {total} 台路由器（{online} 台在线）"
                    if zh
                    else f"Connected: server healthy, {total} routers discovered ({online} online)"
                )
            else:
                failed = [
                    name
                    for name, good in (
                        ("healthz", health_ok),
                        ("readyz", ready_ok or ready_not_exposed),
                    )
                    if not good
                ]
                msg = (
                    f"Admin API 认证成功，但健康检查未通过：{', '.join(failed)}；已发现 {total} 台路由器"
                    if zh
                    else f"Admin API authenticated, but health probes failed: {', '.join(failed)}; {total} routers discovered"
                )
            return ConnectionTestResult(
                ok=ok,
                health_ok=health_ok,
                ready_ok=ready_ok,
                auth_ok=True,
                total_clients=total,
                online_clients=online,
                status_code=200,
                error_code=None if ok else "health_check_failed",
                message=msg,
            )

    async def list_clients(
        self,
        base_url: str,
        admin_token: str,
        *,
        tls_verify: bool = True,
        locale: str = "zh-CN",
        timeout_seconds: float | None = None,
    ) -> list[dict[str, Any]]:
        """Call GET /api/v1/admin/clients."""
        (
            norm_url,
            target_host,
            validated_ip,
        ) = await async_validate_and_normalize_server_url_detailed(base_url, self.egress_cfg)
        async with self._make_client(
            tls_verify=tls_verify,
            timeout_seconds=timeout_seconds,
            pinned_host=target_host,
            pinned_ip=validated_ip,
        ) as client:
            try:
                resp = await client.get(
                    f"{norm_url}/api/v1/admin/clients",
                    headers=self._admin_headers(admin_token),
                )
            except httpx.HTTPError as exc:
                raise UpstreamAegisError(502, "network_error", f"Network error: {exc}") from exc
            data = self._parse_json_or_raise(resp, locale=locale)
            raw = data.get("clients")
            return [c for c in raw if isinstance(c, dict)] if isinstance(raw, list) else []

    async def create_wake_task(
        self,
        base_url: str,
        admin_token: str,
        *,
        client_id: str,
        mac: str,
        broadcast_ipv4: str,
        port: int = 9,
        ttl_seconds: int = 60,
        idempotency_key: str | None = None,
        tls_verify: bool = True,
        locale: str = "zh-CN",
    ) -> tuple[dict[str, Any], bool, str]:
        """Call POST /api/v1/admin/wake. Return (task_dict, idempotency_replayed, idempotency_key)."""
        (
            norm_url,
            target_host,
            validated_ip,
        ) = await async_validate_and_normalize_server_url_detailed(base_url, self.egress_cfg)
        clean_cid = validate_client_id(client_id)
        clean_mac = normalize_mac(mac)
        clean_bcast = validate_broadcast_ipv4(broadcast_ipv4)
        clean_port = validate_port(port)
        clean_ttl = validate_ttl_seconds(ttl_seconds, default=60)
        idem = idempotency_key or generate_idempotency_key()

        body = {
            "client_id": clean_cid,
            "mac": clean_mac,
            "broadcast_ipv4": clean_bcast,
            "port": clean_port,
            "ttl_seconds": clean_ttl,
        }
        async with self._make_client(
            tls_verify=tls_verify, pinned_host=target_host, pinned_ip=validated_ip
        ) as client:
            try:
                resp = await client.post(
                    f"{norm_url}/api/v1/admin/wake",
                    headers=self._admin_headers(
                        admin_token,
                        extra={
                            "Idempotency-Key": idem,
                            "Content-Type": "application/json",
                        },
                    ),
                    json=body,
                )
            except httpx.HTTPError as exc:
                raise UpstreamAegisError(502, "network_error", f"Network error: {exc}") from exc

            task = self._parse_json_or_raise(resp, locale=locale)
            replayed = resp.headers.get("idempotency-replayed", "").lower() == "true"
            return task, replayed, idem

    async def get_task(
        self,
        base_url: str,
        admin_token: str,
        task_id: str,
        *,
        tls_verify: bool = True,
        locale: str = "zh-CN",
    ) -> dict[str, Any]:
        """Call GET /api/v1/admin/tasks/{task_id}."""
        (
            norm_url,
            target_host,
            validated_ip,
        ) = await async_validate_and_normalize_server_url_detailed(base_url, self.egress_cfg)
        clean_tid = validate_task_id(task_id)
        async with self._make_client(
            tls_verify=tls_verify, pinned_host=target_host, pinned_ip=validated_ip
        ) as client:
            try:
                resp = await client.get(
                    f"{norm_url}/api/v1/admin/tasks/{clean_tid}",
                    headers=self._admin_headers(admin_token),
                )
            except httpx.HTTPError as exc:
                raise UpstreamAegisError(502, "network_error", f"Network error: {exc}") from exc
            return self._parse_json_or_raise(resp, locale=locale)

    async def list_tasks(
        self,
        base_url: str,
        admin_token: str,
        *,
        client_id: str | None = None,
        status: str | None = None,
        limit: int = 20,
        cursor: str | None = None,
        tls_verify: bool = True,
        locale: str = "zh-CN",
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Call GET /api/v1/admin/tasks with optional filters and cursor pagination."""
        (
            norm_url,
            target_host,
            validated_ip,
        ) = await async_validate_and_normalize_server_url_detailed(base_url, self.egress_cfg)
        q: dict[str, str] = {"limit": str(max(1, min(100, int(limit))))}
        if client_id and client_id.strip():
            q["client_id"] = validate_client_id(client_id)
        if status and status.strip() in {"PENDING", "DISPATCHED", "ACKED", "EXPIRED"}:
            q["status"] = status.strip()
        if cursor and cursor.strip():
            q["cursor"] = cursor.strip()
        qs = urlencode(q)
        async with self._make_client(
            tls_verify=tls_verify, pinned_host=target_host, pinned_ip=validated_ip
        ) as client:
            try:
                resp = await client.get(
                    f"{norm_url}/api/v1/admin/tasks?{qs}",
                    headers=self._admin_headers(admin_token),
                )
            except httpx.HTTPError as exc:
                raise UpstreamAegisError(502, "network_error", f"Network error: {exc}") from exc
            data = self._parse_json_or_raise(resp, locale=locale)
            raw_tasks = data.get("tasks")
            tasks = (
                [t for t in raw_tasks if isinstance(t, dict)] if isinstance(raw_tasks, list) else []
            )
            next_cursor = str(data["next_cursor"]) if data.get("next_cursor") else None
            return tasks, next_cursor

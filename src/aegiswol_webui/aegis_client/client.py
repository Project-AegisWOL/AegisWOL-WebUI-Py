"""Stateless BFF HTTP client for AegisWOL Server Admin and Health APIs."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from aegiswol_webui.aegis_client.egress import async_validate_and_normalize_server_url_detailed
from aegiswol_webui.aegis_client.pinned_transport import PinnedAsyncTransport
from aegiswol_webui.aegis_client.validators import (
    CLIENT_ID_RE,
    TASK_ID_RE,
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
# The Server supports 8,192 clients with descriptions up to 256 characters.
MAX_CLIENT_LIST_BYTES = 16 * MAX_UPSTREAM_RESPONSE_BYTES
ADMIN_TOKEN_RE = re.compile(r"aw-admin-[0-9a-f]{64}")
CLIENT_ETAG = re.compile(r'"[0-9a-f]{32}"')


async def read_admin_response(
    client: httpx.AsyncClient,
    method: str,
    base_url: str,
    path: str,
    *,
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
    superadmin: bool = False,
) -> httpx.Response:
    api = "superadmin" if superadmin else "admin"
    async with client.stream(
        method,
        f"{base_url}/api/v1/{api}{path}",
        headers={**headers, "Accept-Encoding": "identity"},
        json=body,
    ) as resp:
        limit = (
            MAX_CLIENT_LIST_BYTES
            if method == "GET" and path in {"/clients", "/admin-tokens"} and resp.status_code == 200
            else MAX_UPSTREAM_RESPONSE_BYTES
        )
        if resp.headers.get("content-encoding", "identity").lower() != "identity":
            raise UpstreamAegisError(502, "unexpected_encoding", "Expected uncompressed response")
        content = bytearray()
        async for chunk in resp.aiter_bytes():
            if len(content) + len(chunk) > limit:
                raise UpstreamAegisError(502, "oversized_response", "Upstream response too large")
            content.extend(chunk)
        return httpx.Response(resp.status_code, headers=resp.headers, content=bytes(content))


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
            "凭据认证失败（401 Unauthorized），请检查或更新对应的 Token。"
            if zh
            else "Token authentication failed (401 Unauthorized). Please verify or update the token."
        )
    if status_code == 403 or code == "https_required":
        return (
            "AegisWOL Server 拒绝了非 HTTPS Admin 请求（403 https_required），请使用 https:// 并检查反向代理 X-Forwarded-Proto 配置。"
            if zh
            else "AegisWOL Server rejected plain HTTP on Admin API (403 https_required). Use https:// and check reverse proxy headers."
        )
    if status_code == 404 and code == "client_not_found":
        return (
            "找不到目标网关，或当前 Token 未获授权（404 client_not_found）。"
            if zh
            else "Gateway unavailable for this token (404 client_not_found)."
        )
    if status_code == 404 and code == "task_not_found":
        return (
            "未找到该唤醒任务，可能已超过服务端保留期被清理（404 task_not_found）。"
            if zh
            else "Wake task not found; it may have passed server retention (404 task_not_found)."
        )
    if status_code == 412 and code == "client_changed":
        return (
            "选中的网关注册已变更，请查看最新列表并重新选择。"
            if zh
            else "A selected gateway registration has changed. Review the current gateways and select again."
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
    """Async HTTP client talking strictly to AegisWOL Server's management and health APIs."""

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
        self,
        resp: httpx.Response,
        *,
        locale: str = "zh-CN",
    ) -> dict[str, Any]:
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
            retry_val = (
                int(retry_hdr) if retry_hdr and re.fullmatch(r"[0-9]{1,10}", retry_hdr) else None
            )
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
        superadmin: bool = False,
    ) -> ConnectionTestResult:
        """Probe /healthz, /readyz, and the appropriate gateway list.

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
                c_resp = await read_admin_response(
                    client,
                    "GET",
                    norm_url,
                    "/clients",
                    headers=self._admin_headers(admin_token),
                    superadmin=superadmin,
                )
                data = self._parse_json_or_raise(c_resp, locale=locale)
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
                    f"连接成功：服务健康（已跳过未公开的 readyz），已发现 {total} 台路由器（{online} 台在线）"
                    if zh
                    else f"Connected: server healthy (private readyz skipped), {total} routers discovered ({online} online)"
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
                    f"Token 认证成功，但健康检查未通过：{', '.join(failed)}；已发现 {total} 台路由器"
                    if zh
                    else f"Token authenticated, but health probes failed: {', '.join(failed)}; {total} routers discovered"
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

    async def _request_admin(
        self,
        method: str,
        path: str,
        base_url: str,
        admin_token: str,
        *,
        tls_verify: bool,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
        superadmin: bool = False,
    ) -> httpx.Response:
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
                return await read_admin_response(
                    client,
                    method,
                    norm_url,
                    path,
                    headers=self._admin_headers(admin_token, extra=headers),
                    body=body,
                    superadmin=superadmin,
                )
            except httpx.HTTPError as exc:
                raise UpstreamAegisError(502, "network_error", f"Network error: {exc}") from exc

    async def list_clients(
        self,
        base_url: str,
        admin_token: str,
        *,
        tls_verify: bool = True,
        locale: str = "zh-CN",
        timeout_seconds: float | None = None,
        superadmin: bool = False,
    ) -> list[dict[str, Any]]:
        resp = await self._request_admin(
            "GET",
            "/clients",
            base_url,
            admin_token,
            tls_verify=tls_verify,
            timeout_seconds=timeout_seconds,
            superadmin=superadmin,
        )
        raw = self._parse_json_or_raise(resp, locale=locale).get("clients")
        if not isinstance(raw, list):
            raise UpstreamAegisError(502, "invalid_client_list", "Invalid Server client list")
        for entry in raw:
            cid = entry.get("client_id") if isinstance(entry, dict) else None
            etag = entry.get("etag") if isinstance(entry, dict) else None
            if not (
                isinstance(cid, str)
                and CLIENT_ID_RE.fullmatch(cid)
                and isinstance(etag, str)
                and CLIENT_ETAG.fullmatch(etag)
            ):
                raise UpstreamAegisError(502, "invalid_client_list", "Invalid Server client list")
            entry.pop("psk", None)
        return raw

    async def create_client(
        self,
        base_url: str,
        admin_token: str,
        *,
        client_id: str,
        description: str,
        tls_verify: bool,
        locale: str,
    ) -> str:
        cid = validate_client_id(client_id)
        resp = await self._request_admin(
            "POST",
            "/clients",
            base_url,
            admin_token,
            tls_verify=tls_verify,
            body={"client_id": cid, "description": description},
            superadmin=True,
        )
        data = self._parse_json_or_raise(resp, locale=locale)
        psk = data.get("psk")
        if (
            resp.status_code == 201
            and data.get("client_id") == cid
            and isinstance(psk, str)
            and len(psk) == 44
        ):
            try:
                key = base64.b64decode(psk, validate=True)
            except ValueError:
                pass
            else:
                if len(key) == 32 and base64.b64encode(key).decode("ascii") == psk:
                    return psk
        raise UpstreamAegisError(502, "invalid_client_credentials", "Invalid Client credentials")

    async def delete_client(
        self,
        base_url: str,
        admin_token: str,
        *,
        client_id: str,
        etag: str,
        tls_verify: bool,
        locale: str,
    ) -> None:
        cid = validate_client_id(client_id)
        if not CLIENT_ETAG.fullmatch(etag):
            raise UpstreamAegisError(428, "client_etag_required", "Refresh the client list")
        resp = await self._request_admin(
            "DELETE",
            f"/clients/{cid}",
            base_url,
            admin_token,
            tls_verify=tls_verify,
            headers={"If-Match": etag},
            superadmin=True,
        )
        if resp.status_code != 204:
            self._parse_json_or_raise(resp, locale=locale)
            raise UpstreamAegisError(502, "unexpected_response", "Expected HTTP 204")

    async def list_admin_tokens(
        self, base_url: str, token: str, *, tls_verify: bool, locale: str
    ) -> list[dict[str, Any]]:
        resp = await self._request_admin(
            "GET", "/admin-tokens", base_url, token, tls_verify=tls_verify, superadmin=True
        )
        raw = self._parse_json_or_raise(resp, locale=locale).get("admin_tokens")
        if not isinstance(raw, list):
            raise UpstreamAegisError(502, "invalid_token_list", "Invalid Admin Token list")
        tokens = []
        for entry in raw:
            if not isinstance(entry, dict):
                raise UpstreamAegisError(502, "invalid_token_list", "Invalid Admin Token list")
            identifier, name, client_ids = (
                entry.get("id"),
                entry.get("name"),
                entry.get("client_ids"),
            )
            if (
                not isinstance(identifier, str)
                or not TASK_ID_RE.fullmatch(identifier)
                or not isinstance(name, str)
                or not isinstance(client_ids, list)
                or not all(
                    isinstance(cid, str) and CLIENT_ID_RE.fullmatch(cid) for cid in client_ids
                )
            ):
                raise UpstreamAegisError(502, "invalid_token_list", "Invalid Admin Token list")
            tokens.append({"id": identifier, "name": name, "client_ids": client_ids})
        return tokens

    async def issue_admin_token(
        self,
        base_url: str,
        superadmin_token: str,
        *,
        tls_verify: bool,
        locale: str,
        name: str = "",
        client_etags: dict[str, str] | None = None,
        rotate_id: str | None = None,
    ) -> str:
        path = "/admin-tokens"
        if rotate_id is not None:
            path += f"/{validate_task_id(rotate_id)}/rotate"
        resp = await self._request_admin(
            "POST",
            path,
            base_url,
            superadmin_token,
            tls_verify=tls_verify,
            body=(
                {
                    "name": name,
                    "client_ids": list(client_etags or {}),
                    "client_etags": client_etags or {},
                }
                if rotate_id is None
                else None
            ),
            superadmin=True,
        )
        data = self._parse_json_or_raise(resp, locale=locale)
        token = data.get("token")
        if (
            resp.status_code != (200 if rotate_id else 201)
            or not isinstance(token, str)
            or not ADMIN_TOKEN_RE.fullmatch(token)
        ):
            raise UpstreamAegisError(502, "invalid_admin_token", "Invalid issued Admin Token")
        return token

    async def update_admin_token(
        self,
        base_url: str,
        token: str,
        identifier: str,
        *,
        tls_verify: bool,
        locale: str,
        client_etags: dict[str, str] | None,
    ) -> None:
        path = f"/admin-tokens/{validate_task_id(identifier)}"
        resp = await self._request_admin(
            "PUT" if client_etags is not None else "DELETE",
            f"{path}/clients" if client_etags is not None else path,
            base_url,
            token,
            tls_verify=tls_verify,
            body={"client_ids": list(client_etags), "client_etags": client_etags}
            if client_etags is not None
            else None,
            superadmin=True,
        )
        if resp.status_code != 204:
            self._parse_json_or_raise(resp, locale=locale)
            raise UpstreamAegisError(502, "unexpected_response", "Expected HTTP 204")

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
        resp = await self._request_admin(
            "POST",
            "/wake",
            base_url,
            admin_token,
            tls_verify=tls_verify,
            headers={"Idempotency-Key": idem},
            body=body,
        )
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
        clean_tid = validate_task_id(task_id)
        resp = await self._request_admin(
            "GET", f"/tasks/{clean_tid}", base_url, admin_token, tls_verify=tls_verify
        )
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
        q: dict[str, str] = {"limit": str(max(1, min(100, int(limit))))}
        if client_id and client_id.strip():
            q["client_id"] = validate_client_id(client_id)
        if status and status.strip() in {"PENDING", "DISPATCHED", "ACKED", "EXPIRED"}:
            q["status"] = status.strip()
        if cursor and cursor.strip():
            q["cursor"] = cursor.strip()
        resp = await self._request_admin(
            "GET", f"/tasks?{urlencode(q)}", base_url, admin_token, tls_verify=tls_verify
        )
        data = self._parse_json_or_raise(resp, locale=locale)
        raw = data.get("tasks")
        tasks = [t for t in raw if isinstance(t, dict)] if isinstance(raw, list) else []
        next_cursor = str(data["next_cursor"]) if data.get("next_cursor") else None
        return tasks, next_cursor

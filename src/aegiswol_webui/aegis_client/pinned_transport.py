"""DNS-rebinding-resistant HTTP transport.

Egress validation resolves a hostname and checks every returned IP, but httpx's
default transport resolves the hostname *again* when opening a TCP connection.
A malicious DNS server can answer with a safe IP for the check and a private IP
for the actual connection (DNS rebinding / TOCTOU).

This module pins the TCP connection to an IP that was validated earlier.  The
original hostname is preserved for TLS SNI via the ``sni_hostname`` request
extension, so certificate verification still uses the real domain name.
"""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator
from typing import Any

import httpcore
import httpx
from httpcore import AsyncNetworkBackend, AsyncNetworkStream

# Map httpcore exceptions to httpx so callers can keep catching httpx.HTTPError.
HTTPCORE_EXC_MAP: dict[type[Exception], type[httpx.HTTPError]] = {
    httpcore.TimeoutException: httpx.TimeoutException,
    httpcore.ConnectTimeout: httpx.ConnectTimeout,
    httpcore.ReadTimeout: httpx.ReadTimeout,
    httpcore.WriteTimeout: httpx.WriteTimeout,
    httpcore.PoolTimeout: httpx.PoolTimeout,
    httpcore.NetworkError: httpx.NetworkError,
    httpcore.ConnectError: httpx.ConnectError,
    httpcore.ReadError: httpx.ReadError,
    httpcore.WriteError: httpx.WriteError,
    httpcore.ProxyError: httpx.ProxyError,
    httpcore.UnsupportedProtocol: httpx.UnsupportedProtocol,
    httpcore.ProtocolError: httpx.ProtocolError,
    httpcore.LocalProtocolError: httpx.LocalProtocolError,
    httpcore.RemoteProtocolError: httpx.RemoteProtocolError,
}


def _map_httpcore_exc(exc: Exception) -> Exception:
    """Choose the most specific mapping, not the first matching base class.

    Dict order used to map ConnectTimeout -> generic TimeoutException and
    ConnectError -> generic NetworkError, losing the diagnostic distinction.
    """
    best: type[Exception] | None = None
    for exc_type in HTTPCORE_EXC_MAP:
        if isinstance(exc, exc_type) and (best is None or issubclass(exc_type, best)):
            best = exc_type
    if best is None:
        return exc
    return HTTPCORE_EXC_MAP[best](str(exc))


class _AsyncResponseStream(httpx.AsyncByteStream):
    """Wrap an httpcore async response stream as an httpx.AsyncByteStream."""

    def __init__(self, httpcore_stream: Any) -> None:
        self._httpcore_stream = httpcore_stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for part in self._httpcore_stream:
                yield part
        except Exception as exc:  # pragma: no cover - mapped below
            mapped = _map_httpcore_exc(exc)
            if mapped is exc:
                raise
            raise mapped from exc

    async def aclose(self) -> None:
        if hasattr(self._httpcore_stream, "aclose"):
            await self._httpcore_stream.aclose()


class _PinnedNetworkBackend(AsyncNetworkBackend):
    """Network backend that ignores DNS results and dials a pre-validated IP."""

    def __init__(self, pinned_ip: str, delegate: AsyncNetworkBackend | None = None) -> None:
        self._pinned_ip = pinned_ip
        self._delegate: AsyncNetworkBackend = delegate or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - fixed by httpcore backend protocol
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> AsyncNetworkStream:
        # Deliberately dial the validated IP instead of re-resolving `host`.
        # `host` is still used by httpcore for TLS SNI (see sni_hostname below).
        return await self._delegate.connect_tcp(
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> AsyncNetworkStream:
        return await self._delegate.connect_unix_socket(*args, **kwargs)

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


class PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport that always connects to one validated IP.

    Construct one transport per validated upstream request.  ``host`` is the
    original hostname (for SNI/Host header) and ``ip`` is an IP that already
    passed egress validation.
    """

    def __init__(self, *, host: str, ip: str, tls_verify: bool = True) -> None:
        self._host = host
        self._ip = ip
        ssl_context = ssl.create_default_context()
        if not tls_verify:  # Explicit per-server setting, not a default.
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            network_backend=_PinnedNetworkBackend(ip),
            max_connections=2,
            max_keepalive_connections=1,
            keepalive_expiry=5.0,
        )

    async def __aenter__(self) -> PinnedAsyncTransport:
        await self._pool.__aenter__()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._pool.__aexit__(*args)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        extensions = dict(request.extensions)
        # Keep certificate verification bound to the original hostname, not the IP.
        extensions["sni_hostname"] = self._host
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=extensions,
        )
        try:
            resp = await self._pool.handle_async_request(req)
        except Exception as exc:  # pragma: no cover - mapped below
            mapped = _map_httpcore_exc(exc)
            if mapped is exc:
                raise
            raise mapped from exc
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_AsyncResponseStream(resp.stream),
            extensions=resp.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()

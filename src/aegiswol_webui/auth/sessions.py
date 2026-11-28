"""Opaque session tokens, cookie helpers, CSRF token verification, and trusted proxy IP resolution."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
from urllib.parse import urlparse

from fastapi import Request, Response

from aegiswol_webui.config import IPNetwork
from aegiswol_webui.db.repositories import Repository, SessionRecord, UserRecord
from aegiswol_webui.errors import CsrfError

SESSION_COOKIE_NAME = "aegiswol_webui_session"
LOCALE_COOKIE_NAME = "aegiswol_webui_locale"
ANON_CSRF_COOKIE_NAME = "aegiswol_webui_anon_csrf"
CSRF_HEADER_NAME = "x-csrf-token"
CSRF_FORM_FIELD = "csrf_token"
ANON_CSRF_FORM_FIELD = "anon_csrf_token"


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a high-entropy URL-safe opaque token."""
    return base64.urlsafe_b64encode(os.urandom(nbytes)).decode("ascii").rstrip("=")


def derive_csrf_token(csrf_secret: str, session_id: str) -> str:
    """Derive a deterministic per-session CSRF token using HMAC-SHA256."""
    mac = hmac.new(
        csrf_secret.encode("utf-8"),
        f"aegiswol-webui-csrf:{session_id}".encode(),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(mac).decode("ascii").rstrip("=")


def verify_csrf_token(
    candidate: str | None,
    *,
    csrf_secret: str,
    session_id: str,
) -> None:
    """Verify candidate CSRF token in constant time or raise CsrfError."""
    if not candidate or not isinstance(candidate, str) or len(candidate) > 256:
        raise CsrfError("Missing or invalid CSRF token")
    expected = derive_csrf_token(csrf_secret, session_id)
    if not hmac.compare_digest(candidate, expected):
        raise CsrfError("CSRF token mismatch")


def _normalize_origin(value: str) -> str | None:
    parsed = urlparse(value.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None
    if parsed.username or parsed.password or parsed.path not in {"", "/"}:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def verify_same_origin(
    request: Request,
    public_base_url: str,
    *,
    allowed_origins: tuple[str, ...] = (),
    require_header: bool = False,
) -> None:
    """Check Origin/Referer against configured origins only; never trust Host header.

    ``allowed_origins`` is an explicit allowlist for multi-domain deployments.  When
    ``require_header`` is set, a missing Origin/Referer is rejected instead of
    silently allowed.  It is opt-in via ``security.require_origin_header`` because
    the auth form endpoints are also usable by scripted clients that send neither
    header; browser-originated requests always carry Origin on a POST.
    """
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    source = origin or referer
    if not source:
        if require_header:
            raise CsrfError("Missing Origin or Referer header")
        return
    parsed_source = _normalize_origin(source)
    if parsed_source is None:
        raise CsrfError("Malformed Origin or Referer header")
    allowed = {_normalize_origin(public_base_url)}
    allowed.update(o for o in (_normalize_origin(v) for v in allowed_origins) if o is not None)
    if parsed_source not in allowed:
        raise CsrfError("Cross-origin request rejected")


def issue_anon_csrf_cookie(response: Response, *, secure: bool, token: str | None = None) -> str:
    """Create or refresh an anonymous double-submit CSRF token for unauthenticated forms."""
    token = token or generate_opaque_token(24)
    response.set_cookie(
        key=ANON_CSRF_COOKIE_NAME,
        value=token,
        max_age=3600,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    return token


def verify_anon_csrf(request: Request, candidate: str | None) -> None:
    """Verify the anonymous double-submit token when a cookie is present.

    Browsers always send the cookie for same-site form posts.  Cross-site posts
    cannot read it and (with SameSite=Lax) do not send it, so a present cookie
    with a mismatched form value is a reliable CSRF signal.  Requests without a
    cookie (e.g. scripted clients) are covered by the caller's Origin/Referer
    check; ``verify_same_origin`` only *requires* that header when the opt-in
    ``security.require_origin_header`` setting is enabled (off by default so
    scripted form clients keep working).
    """
    expected = request.cookies.get(ANON_CSRF_COOKIE_NAME)
    if not expected:
        return
    if not candidate or not isinstance(candidate, str) or len(candidate) > 256:
        raise CsrfError("Missing or invalid anonymous CSRF token")
    if not hmac.compare_digest(candidate, expected):
        raise CsrfError("Anonymous CSRF token mismatch")


def resolve_client_ip(request: Request, trusted_proxies: tuple[IPNetwork, ...]) -> str:
    """Resolve client IP honoring X-Forwarded-For only from trusted reverse proxies."""
    peer_host = request.client.host if request.client else "127.0.0.1"
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return peer_host

    if any(peer_ip in net for net in trusted_proxies):
        xff = request.headers.get("x-forwarded-for")
        if xff:
            # nginx's $proxy_add_x_forwarded_for APPENDS the peer address, so the
            # left-most hop is fully attacker-controlled.  Walk right-to-left and
            # skip trusted proxies to find the first untrusted address.
            for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
                try:
                    hop_ip = ipaddress.ip_address(hop.split("%")[0])
                except ValueError:
                    continue
                if not any(hop_ip in net for net in trusted_proxies):
                    return str(hop_ip)
    return str(peer_ip)


def set_session_cookie(
    response: Response,
    raw_token: str,
    *,
    ttl_hours: int,
    secure: bool,
) -> None:
    """Set HttpOnly, SameSite=Lax opaque session cookie."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=ttl_hours * 3600,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, *, secure: bool) -> None:
    """Clear the session cookie on logout."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=secure,
        samesite="lax",
    )


async def issue_new_session(
    repo: Repository,
    *,
    user_id: str,
    ip_address: str,
    user_agent: str,
    ttl_hours: int,
    old_session_id: str | None = None,
) -> tuple[str, SessionRecord]:
    """Rotate (revoke old_session_id if provided) and create a fresh session."""
    if old_session_id:
        await repo.revoke_session(old_session_id)
    raw_token = generate_opaque_token(32)
    csrf_secret = generate_opaque_token(32)
    session = await repo.create_session(
        user_id=user_id,
        raw_token=raw_token,
        csrf_secret=csrf_secret,
        ip_address=ip_address,
        user_agent=user_agent,
        ttl_hours=ttl_hours,
    )
    return raw_token, session


async def authenticate_request_cookie(
    request: Request,
    repo: Repository,
) -> tuple[SessionRecord, UserRecord] | None:
    """Authenticate an incoming request using the opaque session cookie."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token or len(raw_token) > 256:
        return None
    return await repo.get_active_session_by_token(raw_token)

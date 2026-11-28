"""GitHub OAuth2 client with PKCE (S256), state verification, and anti-hijacking rules."""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from aegiswol_webui.config import GitHubOAuthConfig
from aegiswol_webui.errors import ValidationError, WebUIError


@dataclass(frozen=True, slots=True)
class GitHubProfile:
    provider_user_id: str
    username: str
    display_name: str
    email: str | None
    avatar_url: str | None


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE (code_verifier, code_challenge_s256)."""
    verifier = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def build_github_authorize_url(
    cfg: GitHubOAuthConfig,
    *,
    redirect_uri: str,
    state: str,
    code_challenge: str,
) -> str:
    """Build the GitHub OAuth2 authorization redirect URL with state and PKCE S256."""
    if not cfg.enabled or not cfg.client_id:
        raise ValidationError("GitHub OAuth is not enabled")
    params = {
        "client_id": cfg.client_id,
        "redirect_uri": redirect_uri,
        "scope": "read:user user:email",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{cfg.authorize_url}?{urlencode(params)}"


def _decode_json_object(resp: httpx.Response, *, context: str) -> dict[str, Any]:
    """Decode a JSON object response, turning malformed payloads into a WebUIError."""
    try:
        data = resp.json()
    except (ValueError, TypeError) as exc:
        raise WebUIError(
            502, "oauth_bad_response", f"GitHub returned invalid JSON for {context}"
        ) from exc
    if not isinstance(data, dict):
        raise WebUIError(
            502, "oauth_bad_response", f"GitHub returned an unexpected {context} payload"
        )
    return data


async def exchange_github_code_for_profile(
    cfg: GitHubOAuthConfig,
    *,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    http_client: httpx.AsyncClient | None = None,
) -> GitHubProfile:
    """Exchange OAuth2 authorization code for access token and fetch GitHub user profile.

    Every network failure and malformed payload is normalised to ``WebUIError`` so
    an upstream outage or a bad JSON body becomes a clean redirect instead of an
    unhandled 500 on the OAuth callback.
    """
    if not cfg.enabled or not cfg.client_id or not cfg.client_secret:
        raise ValidationError("GitHub OAuth is not configured")

    close_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=5.0),
        follow_redirects=False,
    )
    try:
        try:
            token_resp = await client.post(
                cfg.token_url,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "AegisWOL-WebUI-Py/0.1.0",
                },
                data={
                    "client_id": cfg.client_id,
                    "client_secret": cfg.client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": code_verifier,
                },
            )
        except httpx.HTTPError as exc:
            raise WebUIError(
                502, "oauth_unavailable", "GitHub token exchange is temporarily unavailable"
            ) from exc
        if token_resp.status_code != 200:
            raise WebUIError(400, "oauth_exchange_failed", "GitHub token exchange failed")

        token_data = _decode_json_object(token_resp, context="token exchange")
        access_token = str(token_data.get("access_token") or "").strip()
        if not access_token:
            err_desc = str(
                token_data.get("error_description")
                or token_data.get("error")
                or "missing access_token"
            )
            raise WebUIError(400, "oauth_exchange_failed", f"GitHub OAuth error: {err_desc}")

        auth_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "AegisWOL-WebUI-Py/0.1.0",
        }
        try:
            user_resp = await client.get(cfg.user_api_url, headers=auth_headers)
        except httpx.HTTPError as exc:
            raise WebUIError(
                502, "oauth_unavailable", "Could not fetch GitHub user profile"
            ) from exc
        if user_resp.status_code != 200:
            raise WebUIError(400, "oauth_profile_failed", "Failed to fetch GitHub user profile")

        u = _decode_json_object(user_resp, context="user profile")
        gh_id = str(u.get("id") or "").strip()
        login = str(u.get("login") or "").strip()
        if not gh_id or not login:
            raise WebUIError(400, "oauth_profile_failed", "Invalid GitHub user payload")

        display_name = str(u.get("name") or login).strip() or login
        email: str | None = str(u["email"]).strip() if u.get("email") else None
        avatar_url: str | None = str(u["avatar_url"]).strip() if u.get("avatar_url") else None

        # If public profile email is empty, query /user/emails for primary verified email.
        # This lookup is best-effort: a network/JSON failure must not abort sign-in.
        if not email:
            emails_url = f"{cfg.user_api_url.rstrip('/')}/emails"
            try:
                emails_resp = await client.get(emails_url, headers=auth_headers)
                emails_list = emails_resp.json() if emails_resp.status_code == 200 else None
            except (httpx.HTTPError, ValueError, TypeError):
                emails_list = None
            if isinstance(emails_list, list):
                for item in emails_list:
                    if (
                        isinstance(item, dict)
                        and item.get("verified") is True
                        and item.get("primary") is True
                        and item.get("email")
                    ):
                        email = str(item["email"]).strip()
                        break

        return GitHubProfile(
            provider_user_id=gh_id,
            username=login,
            display_name=display_name,
            email=email,
            avatar_url=avatar_url,
        )
    finally:
        if close_client:
            await client.aclose()

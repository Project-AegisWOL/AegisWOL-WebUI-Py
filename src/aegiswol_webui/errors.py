"""Domain, security, and upstream HTTP errors for AegisWOL WebUI.Py."""

from __future__ import annotations


class ConfigError(Exception):
    """Raised when configuration or file permission validation fails."""


class VaultError(Exception):
    """Raised when vault encryption, decryption, or key loading fails."""


class WebUIError(Exception):
    """Base error mapped cleanly to HTTP responses."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers or {}

    def to_payload(self) -> dict[str, dict[str, str]]:
        return {"error": {"code": self.code, "message": self.message}}


class ValidationError(WebUIError):
    def __init__(self, message: str = "Invalid request parameters") -> None:
        super().__init__(400, "invalid_request", message)


class UnauthorizedError(WebUIError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(401, "unauthorized", message)


class ForbiddenError(WebUIError):
    def __init__(self, message: str = "Permission denied") -> None:
        super().__init__(403, "forbidden", message)


class CsrfError(WebUIError):
    def __init__(self, message: str = "CSRF token verification failed") -> None:
        super().__init__(403, "csrf_failed", message)


class RateLimitedError(WebUIError):
    def __init__(self, retry_after: int, message: str = "Rate limit exceeded") -> None:
        bounded = max(1, min(60, int(retry_after)))
        super().__init__(
            429,
            "rate_limited",
            message,
            headers={"Retry-After": str(bounded)},
        )


class EgressBlockedError(WebUIError):
    def __init__(self, message: str = "Outbound target blocked by security policy") -> None:
        super().__init__(400, "egress_blocked", message)


class UpstreamAegisError(WebUIError):
    """Error returned by or encountered when calling an upstream AegisWOL Server."""

    def __init__(
        self,
        status_code: int,
        upstream_code: str,
        message: str,
        *,
        retry_after: int | None = None,
    ) -> None:
        headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
        super().__init__(status_code, upstream_code, message, headers=headers)
        self.upstream_code = upstream_code
        self.retry_after = retry_after

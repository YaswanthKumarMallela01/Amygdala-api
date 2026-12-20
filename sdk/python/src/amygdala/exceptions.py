"""Typed exceptions raised by the Amygdala Python SDK."""

from typing import Optional


class AmygdalaError(Exception):
    """Base error for all Amygdala SDK failures."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class AmygdalaConfigError(AmygdalaError):
    """Raised when required configuration such as API key or base URL is missing/invalid."""


class AmygdalaTokenError(AmygdalaError):
    """Raised when an access token fails RS256 signature, issuer, or expiry verification."""


class AmygdalaAPIError(AmygdalaError):
    """Raised when the Amygdala API returns a non-2xx HTTP response."""

    def __init__(
        self,
        message: str,
        status_code: int,
        payload: Optional[dict] = None,
    ) -> None:
        super().__init__(message, status_code=status_code)
        self.payload = payload or {}


class AmygdalaAuthError(AmygdalaAPIError):
    """Raised on 401/403 authentication or authorization failures."""

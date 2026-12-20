"""Typed data models for Amygdala responses and verified JWT claims."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class VerifiedUser:
    """Decoded and cryptographically verified RS256 JWT user payload."""

    sub: str
    email: str
    name: Optional[str] = None
    mfa_verified: bool = False
    iss: Optional[str] = None
    iat: Optional[int] = None
    exp: Optional[int] = None
    claims: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_claims(cls, claims: Dict[str, Any]) -> "VerifiedUser":
        return cls(
            sub=str(claims.get("sub", "")),
            email=str(claims.get("email", "")),
            name=claims.get("name"),
            mfa_verified=bool(claims.get("mfa_verified", False)),
            iss=claims.get("iss"),
            iat=claims.get("iat"),
            exp=claims.get("exp"),
            claims=dict(claims),
        )


@dataclass(frozen=True)
class TokenPair:
    """Access/refresh token pair returned by auth endpoints."""

    access_token: str
    refresh_token: str
    user: Optional[Dict[str, Any]] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TenantUser:
    """User record scoped to a specific project/API client tenant."""

    id: str
    email: str
    name: Optional[str]
    created_at: str


@dataclass(frozen=True)
class TenantSession:
    """Active or historical login session recorded for a tenant project."""

    id: str
    client_id: str
    user_id: str
    user_email: str
    user_name: Optional[str]
    ip_address: Optional[str]
    device_info: Optional[str]
    logged_in_at: str
    last_active_at: str
    status: str


@dataclass(frozen=True)
class PastUser:
    """Archived account retained in Amygdala when deleted from a client app."""

    id: str
    original_user_id: str
    email: str
    name: Optional[str]
    oauth_providers: List[str]
    original_created_at: Optional[str]
    deleted_at: str
    deletion_reason: str = "user_requested"
    deleted_from_origin: Optional[str] = None


@dataclass(frozen=True)
class ProjectStats:
    """Aggregate metrics for a tenant project."""

    total_users: int
    active_sessions: int
    logins_today: int
    total_past_users: int = 0


@dataclass(frozen=True)
class Project:
    """Multi-tenant project workspace metadata."""

    id: str
    name: str
    allowed_origins: List[str]
    created_at: str
    description: Optional[str] = None
    environment: str = "production"

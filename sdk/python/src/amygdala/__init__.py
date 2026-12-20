"""Official Python SDK for Amygdala Auth-as-a-Service."""

from .client import AmygdalaClient, DEFAULT_BASE_URL
from .exceptions import (
    AmygdalaAPIError,
    AmygdalaAuthError,
    AmygdalaConfigError,
    AmygdalaError,
    AmygdalaTokenError,
)
from .jwks import DEFAULT_ISSUER, JWKSCache
from .models import (
    PastUser,
    Project,
    ProjectStats,
    TenantSession,
    TenantUser,
    TokenPair,
    VerifiedUser,
)

__version__ = "0.1.0"

__all__ = [
    "AmygdalaClient",
    "DEFAULT_BASE_URL",
    "DEFAULT_ISSUER",
    "JWKSCache",
    "AmygdalaError",
    "AmygdalaConfigError",
    "AmygdalaTokenError",
    "AmygdalaAPIError",
    "AmygdalaAuthError",
    "VerifiedUser",
    "TokenPair",
    "TenantUser",
    "PastUser",
    "TenantSession",
    "ProjectStats",
    "Project",
    "__version__",
]

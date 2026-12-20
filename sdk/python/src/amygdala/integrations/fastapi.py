"""FastAPI dependency helpers for Amygdala RS256 JWT authentication."""

from typing import Callable, Optional

from ..client import AmygdalaClient
from ..exceptions import AmygdalaTokenError
from ..models import VerifiedUser


def create_auth_dependency(
    client: AmygdalaClient,
    *,
    audience: Optional[str] = None,
    leeway: int = 0,
) -> Callable[..., VerifiedUser]:
    """Return a FastAPI dependency that verifies Bearer JWTs via cached JWKS.

    Usage:
        auth = AmygdalaClient()
        get_current_user = create_auth_dependency(auth)

        @app.get("/protected")
        def protected(user: VerifiedUser = Depends(get_current_user)):
            return {"user_id": user.sub, "email": user.email}
    """
    from fastapi import Depends, HTTPException, status
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    bearer = HTTPBearer(auto_error=False)

    def _dependency(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    ) -> VerifiedUser:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer access token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return client.verify_token(
                credentials.credentials,
                audience=audience,
                leeway=leeway,
            )
        except AmygdalaTokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=exc.message,
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    return _dependency

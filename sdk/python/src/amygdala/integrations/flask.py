"""Flask route decorator for Amygdala RS256 JWT authentication."""

from functools import wraps
from typing import Any, Callable, Optional, TypeVar

from ..client import AmygdalaClient
from ..exceptions import AmygdalaTokenError

F = TypeVar("F", bound=Callable[..., Any])


def require_auth(
    client: AmygdalaClient,
    *,
    audience: Optional[str] = None,
    leeway: int = 0,
) -> Callable[[F], F]:
    """Protect a Flask route using Amygdala's cached RS256 JWKS verifier.

    Attaches the decoded VerifiedUser to ``flask.g.amygdala_user``.
    """
    from flask import g, jsonify, request

    def _decorator(fn: F) -> F:
        @wraps(fn)
        def _wrapper(*args: Any, **kwargs: Any) -> Any:
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return jsonify({"error": "Missing Bearer access token"}), 401
            token = auth_header.split(" ", 1)[1].strip()
            try:
                g.amygdala_user = client.verify_token(
                    token,
                    audience=audience,
                    leeway=leeway,
                )
            except AmygdalaTokenError as exc:
                return jsonify({"error": exc.message}), 401
            return fn(*args, **kwargs)

        return _wrapper  # type: ignore[return-value]

    return _decorator

"""Thread-safe TTL-cached JWKS fetcher and RS256 JWT verifier."""

import threading
import time
from typing import Any, Dict, List, Optional

import jwt
from jwt.algorithms import RSAAlgorithm
import requests

from .exceptions import AmygdalaTokenError

DEFAULT_ISSUER = "amygdala"


class JWKSCache:
    """Caches public RSA keys from Amygdala's JWKS endpoint and verifies RS256 JWTs."""

    def __init__(
        self,
        jwks_url: str,
        issuer: str = DEFAULT_ISSUER,
        ttl_seconds: int = 3600,
        timeout: float = 10.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.jwks_url = jwks_url
        self.issuer = issuer
        self.ttl_seconds = ttl_seconds
        self.timeout = timeout
        self._session = session or requests.Session()
        self._lock = threading.Lock()
        self._keys: Dict[str, Any] = {}
        self._fetched_at: float = 0.0

    def _is_expired(self) -> bool:
        return not self._keys or (time.monotonic() - self._fetched_at) >= self.ttl_seconds

    def refresh(self) -> Dict[str, Any]:
        """Force-fetch JWKS keys from the remote endpoint."""
        try:
            response = self._session.get(self.jwks_url, timeout=self.timeout)
            response.raise_for_status()
            body = response.json()
        except Exception as exc:  # pragma: no cover - network wrapper
            raise AmygdalaTokenError(f"Failed to fetch JWKS from {self.jwks_url}: {exc}") from exc

        raw_keys: List[Dict[str, Any]] = body.get("keys", []) if isinstance(body, dict) else []
        parsed: Dict[str, Any] = {}
        for jwk in raw_keys:
            if jwk.get("kty") != "RSA":
                continue
            kid = str(jwk.get("kid") or "__default__")
            parsed[kid] = RSAAlgorithm.from_jwk(jwk)

        if not parsed:
            raise AmygdalaTokenError("JWKS endpoint returned no usable RSA signing keys.")

        with self._lock:
            self._keys = parsed
            self._fetched_at = time.monotonic()
        return dict(parsed)

    def _get_signing_key(self, token: str) -> Any:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AmygdalaTokenError(f"Malformed JWT header: {exc}") from exc

        kid = str(header.get("kid") or "")

        with self._lock:
            expired = self._is_expired()
            keys = dict(self._keys)

        if expired:
            keys = self.refresh()

        if kid and kid in keys:
            return keys[kid]

        # Key rotation fallback: if kid not found in cache, refresh once
        if kid and not expired:
            keys = self.refresh()
            if kid in keys:
                return keys[kid]

        # Amygdala signs access tokens with a single active RSA key (kid may be omitted in JWT header)
        if not kid:
            if len(keys) == 1:
                return next(iter(keys.values()))
            if "amygdala-key-1" in keys:
                return keys["amygdala-key-1"]

        raise AmygdalaTokenError(f"No matching JWKS signing key found for kid='{kid}'.")

    def verify(
        self,
        token: str,
        audience: Optional[str] = None,
        leeway: int = 0,
        expected_typ: str = "at+jwt",
    ) -> Dict[str, Any]:
        """Verify an RS256 access token locally using cached JWKS public keys."""
        if not token or not isinstance(token, str):
            raise AmygdalaTokenError("Access token must be a non-empty string.")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AmygdalaTokenError(f"Malformed JWT header: {exc}") from exc

        token_typ = header.get("typ")
        if token_typ and token_typ not in (expected_typ, "JWT"):
            raise AmygdalaTokenError(
                f"Invalid token type '{token_typ}' (expected '{expected_typ}')."
            )

        signing_key = self._get_signing_key(token)
        options: Dict[str, Any] = {"verify_aud": audience is not None}

        try:
            claims = jwt.decode(
                token,
                key=signing_key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=audience,
                leeway=leeway,
                options=options,
            )
            return dict(claims)
        except jwt.ExpiredSignatureError as exc:
            raise AmygdalaTokenError("Access token has expired.") from exc
        except jwt.InvalidIssuerError as exc:
            raise AmygdalaTokenError(f"Invalid token issuer (expected '{self.issuer}').") from exc
        except jwt.InvalidAudienceError as exc:
            raise AmygdalaTokenError(
                f"Invalid token audience (expected '{audience}')."
            ) from exc
        except jwt.PyJWTError as exc:
            raise AmygdalaTokenError(f"Invalid access token: {exc}") from exc

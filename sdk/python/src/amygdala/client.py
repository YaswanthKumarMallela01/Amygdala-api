"""Core HTTP & JWKS client for Amygdala Auth-as-a-Service."""

import os
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import requests

from .exceptions import AmygdalaAPIError, AmygdalaAuthError, AmygdalaConfigError
from .jwks import DEFAULT_ISSUER, JWKSCache
from .models import PastUser, Project, ProjectStats, TenantSession, TenantUser, TokenPair, VerifiedUser

DEFAULT_BASE_URL = "https://amygdala-api-37nt.onrender.com"


class AmygdalaClient:
    """Client for verifying Amygdala RS256 JWTs and calling /v1/auth endpoints."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        issuer: str = DEFAULT_ISSUER,
        jwks_ttl_seconds: int = 3600,
        timeout: float = 15.0,
        session: Optional[requests.Session] = None,
        require_api_key: bool = False,
    ) -> None:
        resolved_key = api_key if api_key is not None else os.getenv("AMYGDALA_API_KEY", "")
        if require_api_key and not resolved_key:
            raise AmygdalaConfigError(
                "Missing API key. Pass api_key=... or set the AMYGDALA_API_KEY environment variable."
            )

        resolved_url = (base_url or os.getenv("AMYGDALA_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.api_key: str = resolved_key
        self.base_url: str = resolved_url
        self.jwks_url: str = f"{self.base_url}/v1/auth/.well-known/jwks.json"
        self.issuer: str = issuer
        self.timeout: float = timeout
        self._session: requests.Session = session or requests.Session()
        self._jwks = JWKSCache(
            jwks_url=self.jwks_url,
            issuer=issuer,
            ttl_seconds=jwks_ttl_seconds,
            timeout=timeout,
            session=self._session,
        )

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self._session.close()

    def __enter__(self) -> "AmygdalaClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _headers(
        self,
        access_token: Optional[str] = None,
        include_api_key: bool = True,
    ) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if include_api_key:
            if not self.api_key:
                raise AmygdalaConfigError(
                    "An API key is required for this operation. Pass api_key=... or set AMYGDALA_API_KEY."
                )
            headers["x-api-key"] = self.api_key
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Dict[str, Any]] = None,
        access_token: Optional[str] = None,
        include_api_key: bool = True,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        response = self._session.request(
            method,
            url,
            json=json,
            headers=self._headers(access_token=access_token, include_api_key=include_api_key),
            timeout=self.timeout,
        )

        try:
            body: Dict[str, Any] = response.json() if response.content else {}
        except ValueError:
            body = {"error": response.text or response.reason}

        if not response.ok:
            msg = str(body.get("error") or body.get("message") or response.reason)
            if response.status_code in (401, 403):
                raise AmygdalaAuthError(msg, status_code=response.status_code, payload=body)
            raise AmygdalaAPIError(msg, status_code=response.status_code, payload=body)

        return body

    # ------------------------------------------------------------------
    # Local RS256 JWT Verification
    # ------------------------------------------------------------------
    def verify_token(
        self,
        token: str,
        audience: Optional[str] = None,
        leeway: int = 0,
    ) -> VerifiedUser:
        """Verify an Amygdala RS256 access token locally via cached JWKS."""
        claims = self._jwks.verify(token, audience=audience, leeway=leeway)
        return VerifiedUser.from_claims(claims)

    def refresh_jwks(self) -> Dict[str, Any]:
        """Force-refresh the cached public RSA keys from the JWKS endpoint."""
        return self._jwks.refresh()

    # ------------------------------------------------------------------
    # Authentication Endpoints
    # ------------------------------------------------------------------
    def signup(
        self,
        email: str,
        password: str,
        turnstile_token: str,
        name: Optional[str] = None,
    ) -> TokenPair:
        payload: Dict[str, Any] = {
            "email": email,
            "password": password,
            "turnstileToken": turnstile_token,
        }
        if name is not None:
            payload["name"] = name
        data = self._request("POST", "/v1/auth/signup", json=payload)
        return TokenPair(
            access_token=data["accessToken"],
            refresh_token=data["refreshToken"],
            user=data.get("user"),
            raw=data,
        )

    def login(
        self,
        email: str,
        password: str,
        turnstile_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Log in with email/password. Returns either token pair dict or {mfaRequired, mfaToken}."""
        payload: Dict[str, Any] = {"email": email, "password": password}
        if turnstile_token is not None:
            payload["turnstileToken"] = turnstile_token
        return self._request("POST", "/v1/auth/login", json=payload)

    def refresh(self, refresh_token: str) -> TokenPair:
        data = self._request("POST", "/v1/auth/refresh", json={"refreshToken": refresh_token})
        return TokenPair(
            access_token=data["accessToken"],
            refresh_token=data["refreshToken"],
            raw=data,
        )

    def logout(self, refresh_token: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/auth/logout", json={"refreshToken": refresh_token})

    def forgot_password(self, email: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/auth/forgot-password", json={"email": email})

    def reset_password(self, token: str, new_password: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/auth/reset-password",
            json={"token": token, "newPassword": new_password},
        )

    # ------------------------------------------------------------------
    # Profile & MFA
    # ------------------------------------------------------------------
    def get_me(self, access_token: str) -> Dict[str, Any]:
        return self._request("GET", "/v1/auth/me", access_token=access_token)

    def update_me(self, access_token: str, name: str) -> Dict[str, Any]:
        return self._request("PATCH", "/v1/auth/me", json={"name": name}, access_token=access_token)

    def delete_me(self, access_token: str) -> Dict[str, Any]:
        return self._request("DELETE", "/v1/auth/me", access_token=access_token)

    def enroll_mfa(self, access_token: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/auth/mfa/enroll", access_token=access_token)

    def verify_mfa(self, token: str, code: str) -> Dict[str, Any]:
        return self._request("POST", "/v1/auth/mfa/verify", json={"code": code}, access_token=token)

    def disable_mfa(self, access_token: str) -> Dict[str, Any]:
        return self._request("DELETE", "/v1/auth/mfa/enroll", access_token=access_token)

    # ------------------------------------------------------------------
    # OAuth 2.1 URL Builder
    # ------------------------------------------------------------------
    def get_oauth_url(self, provider: str, redirect_uri: Optional[str] = None) -> str:
        """Build the Google or GitHub OAuth initiation URL for browser redirection."""
        if provider not in ("google", "github"):
            raise ValueError("provider must be 'google' or 'github'")
        if not self.api_key:
            raise AmygdalaConfigError("An API key is required to build OAuth URLs.")
        params: Dict[str, str] = {"api_key": self.api_key}
        if redirect_uri:
            params["redirect_uri"] = redirect_uri
        return f"{self.base_url}/v1/auth/oauth/{provider}?{urlencode(params)}"

    # ------------------------------------------------------------------
    # Multi-Tenant Project & Session Management
    # ------------------------------------------------------------------
    def list_projects(self, access_token: str) -> List[Project]:
        data = self._request("GET", "/v1/auth/projects", access_token=access_token)
        return [
            Project(
                id=p["id"],
                name=p["name"],
                allowed_origins=list(p.get("allowed_origins") or []),
                created_at=str(p.get("created_at", "")),
                description=p.get("description"),
                environment=str(p.get("environment") or "production"),
            )
            for p in data.get("projects", [])
        ]

    def create_project(
        self,
        access_token: str,
        name: str,
        *,
        description: Optional[str] = None,
        environment: str = "production",
        allowed_origins: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": name,
            "environment": environment,
            "allowedOrigins": allowed_origins or ["*"],
        }
        if description is not None:
            payload["description"] = description
        return self._request("POST", "/v1/auth/projects", json=payload, access_token=access_token)

    def get_tenant_users(self, project_id: str, access_token: str) -> List[TenantUser]:
        data = self._request(
            "GET", f"/v1/auth/projects/{project_id}/users", access_token=access_token
        )
        return [
            TenantUser(
                id=u["id"],
                email=u["email"],
                name=u.get("name"),
                created_at=str(u.get("created_at", "")),
            )
            for u in data.get("users", [])
        ]

    def get_tenant_sessions(self, project_id: str, access_token: str) -> List[TenantSession]:
        data = self._request(
            "GET", f"/v1/auth/projects/{project_id}/sessions", access_token=access_token
        )
        return [
            TenantSession(
                id=s["id"],
                client_id=s["client_id"],
                user_id=s["user_id"],
                user_email=s["user_email"],
                user_name=s.get("user_name"),
                ip_address=s.get("ip_address"),
                device_info=s.get("device_info"),
                logged_in_at=str(s.get("logged_in_at", "")),
                last_active_at=str(s.get("last_active_at", "")),
                status=str(s.get("status", "")),
            )
            for s in data.get("sessions", [])
        ]

    def revoke_tenant_session(
        self, project_id: str, session_id: str, access_token: str
    ) -> Dict[str, Any]:
        return self._request(
            "DELETE",
            f"/v1/auth/projects/{project_id}/sessions/{session_id}",
            access_token=access_token,
        )

    def get_tenant_past_users(self, project_id: str, access_token: str) -> List[PastUser]:
        data = self._request(
            "GET", f"/v1/auth/projects/{project_id}/past-users", access_token=access_token
        )
        return [
            PastUser(
                id=u["id"],
                original_user_id=u["original_user_id"],
                email=u["email"],
                name=u.get("name"),
                oauth_providers=list(u.get("oauth_providers") or []),
                original_created_at=u.get("original_created_at"),
                deleted_at=str(u.get("deleted_at", "")),
                deletion_reason=str(u.get("deletion_reason") or "user_requested"),
                deleted_from_origin=u.get("deleted_from_origin"),
            )
            for u in data.get("pastUsers", [])
        ]

    def get_tenant_stats(self, project_id: str, access_token: str) -> ProjectStats:
        data = self._request(
            "GET", f"/v1/auth/projects/{project_id}/stats", access_token=access_token
        )
        return ProjectStats(
            total_users=int(data.get("totalUsers", 0)),
            active_sessions=int(data.get("activeSessions", 0)),
            logins_today=int(data.get("loginsToday", 0)),
            total_past_users=int(data.get("totalPastUsers", 0)),
        )

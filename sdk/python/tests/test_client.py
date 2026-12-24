"""Unit and integration tests for the Amygdala Python SDK."""

import json
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from amygdala import (  # noqa: E402
    AmygdalaAuthError,
    AmygdalaClient,
    AmygdalaConfigError,
    AmygdalaTokenError,
    VerifiedUser,
)
from amygdala.integrations.fastapi import create_auth_dependency  # noqa: E402
from amygdala.integrations.flask import require_auth  # noqa: E402


def _make_rsa_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"alg": "RS256", "use": "sig", "kid": "amygdala-key-1"})
    return private_key, {"keys": [public_jwk]}


def _mock_response(status_code: int, payload: dict):
    resp = MagicMock()
    resp.status_code = status_code
    resp.ok = 200 <= status_code < 300
    resp.content = json.dumps(payload).encode("utf-8")
    resp.json.return_value = payload
    resp.text = json.dumps(payload)
    resp.reason = "OK" if resp.ok else "ERROR"
    resp.raise_for_status.return_value = None
    return resp


def test_jwks_verify_caches_keys_and_validates_claims():
    private_key, jwks = _make_rsa_pair()
    session = MagicMock()
    session.get.return_value = _mock_response(200, jwks)

    client = AmygdalaClient(api_key="test-key", base_url="https://example.test", session=session)
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "user-123",
            "email": "dev@example.com",
            "name": "Dev",
            "mfa_verified": True,
            "iss": "amygdala",
            "iat": now,
            "exp": now + 900,
        },
        private_key,
        algorithm="RS256",
    )

    user1 = client.verify_token(token)
    user2 = client.verify_token(token)

    assert isinstance(user1, VerifiedUser)
    assert user1.sub == "user-123"
    assert user1.email == "dev@example.com"
    assert user1.mfa_verified is True
    assert user2.sub == "user-123"
    # JWKS fetched only once due to caching
    assert session.get.call_count == 1


def test_jwks_rejects_expired_and_wrong_issuer():
    private_key, jwks = _make_rsa_pair()
    session = MagicMock()
    session.get.return_value = _mock_response(200, jwks)
    client = AmygdalaClient(session=session)
    now = int(time.time())

    expired = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "amygdala", "exp": now - 60},
        private_key,
        algorithm="RS256",
    )
    with pytest.raises(AmygdalaTokenError, match="expired"):
        client.verify_token(expired)

    wrong_iss = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "other-issuer", "exp": now + 60},
        private_key,
        algorithm="RS256",
    )
    with pytest.raises(AmygdalaTokenError, match="issuer"):
        client.verify_token(wrong_iss)


def test_client_api_methods_and_headers():
    session = MagicMock()
    session.request.side_effect = [
        _mock_response(200, {"sessions": [{"id": "s1", "client_id": "p1", "user_id": "u1", "user_email": "a@b.com", "user_name": "Alice", "ip_address": "127.0.0.1", "device_info": "pytest", "logged_in_at": "2026-12-20T00:00:00Z", "last_active_at": "2026-12-20T00:00:00Z", "status": "active"}]}),
        _mock_response(200, {"totalUsers": 5, "activeSessions": 2, "loginsToday": 3}),
        _mock_response(401, {"error": "Invalid API key"}),
    ]
    client = AmygdalaClient(api_key="demo-key", base_url="https://api.example.com", session=session)

    sessions = client.get_tenant_sessions("p1", "tok")
    assert len(sessions) == 1 and sessions[0].user_email == "a@b.com"
    stats = client.get_tenant_stats("p1", "tok")
    assert stats.total_users == 5 and stats.active_sessions == 2

    with pytest.raises(AmygdalaAuthError) as exc_info:
        client.get_me("bad")
    assert exc_info.value.status_code == 401

    oauth_url = client.get_oauth_url("google", redirect_uri="https://myapp.com/cb")
    assert oauth_url.startswith("https://api.example.com/v1/auth/oauth/google?")
    assert "redirect_uri=https%3A%2F%2Fmyapp.com%2Fcb" in oauth_url


def test_missing_api_key_raises_config_error():
    client = AmygdalaClient(api_key="")
    with pytest.raises(AmygdalaConfigError):
        client.get_me("tok")


def test_fastapi_and_flask_helpers():
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient
    from flask import Flask, g, jsonify

    private_key, jwks = _make_rsa_pair()
    session = MagicMock()
    session.get.return_value = _mock_response(200, jwks)
    client = AmygdalaClient(session=session)
    now = int(time.time())
    token = jwt.encode(
        {"sub": "u42", "email": "sdk@example.com", "iss": "amygdala", "exp": now + 600},
        private_key,
        algorithm="RS256",
    )

    fa = FastAPI()
    dep = create_auth_dependency(client)

    @fa.get("/me")
    def fa_me(user: VerifiedUser = Depends(dep)):
        return {"sub": user.sub, "email": user.email}

    tc = TestClient(fa)
    assert tc.get("/me").status_code == 401
    ok = tc.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200 and ok.json()["sub"] == "u42"

    fl = Flask(__name__)

    @fl.get("/me")
    @require_auth(client)
    def fl_me():
        return jsonify({"sub": g.amygdala_user.sub, "email": g.amygdala_user.email})

    fc = fl.test_client()
    assert fc.get("/me").status_code == 401
    fl_ok = fc.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert fl_ok.status_code == 200 and fl_ok.get_json()["email"] == "sdk@example.com"


def test_jwks_rejects_wrong_typ_and_wrong_audience():
    private_key, jwks = _make_rsa_pair()
    session = MagicMock()
    session.get.return_value = _mock_response(200, jwks)
    client = AmygdalaClient(session=session)
    now = int(time.time())

    # Reject MFA/OTP challenge token typ headers
    mfa_tok = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "amygdala", "aud": "proj-1", "exp": now + 300},
        private_key,
        algorithm="RS256",
        headers={"typ": "mfa+jwt"},
    )
    with pytest.raises(AmygdalaTokenError, match="type"):
        client.verify_token(mfa_tok, audience="proj-1")

    otp_tok = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "amygdala", "aud": "proj-1", "exp": now + 300},
        private_key,
        algorithm="RS256",
        headers={"typ": "otp+jwt"},
    )
    with pytest.raises(AmygdalaTokenError, match="type"):
        client.verify_token(otp_tok, audience="proj-1")

    # Reject wrong audience
    wrong_aud = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "amygdala", "aud": "proj-1", "exp": now + 300},
        private_key,
        algorithm="RS256",
        headers={"typ": "at+jwt"},
    )
    with pytest.raises(AmygdalaTokenError, match="audience"):
        client.verify_token(wrong_aud, audience="proj-2")

    # Accept matching typ + audience
    ok_tok = jwt.encode(
        {"sub": "u1", "email": "a@b.com", "iss": "amygdala", "aud": "proj-1", "exp": now + 300},
        private_key,
        algorithm="RS256",
        headers={"typ": "at+jwt"},
    )
    verified = client.verify_token(ok_tok, audience="proj-1")
    assert verified.sub == "u1"

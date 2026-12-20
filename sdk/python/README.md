# `amygdala-auth` — Official Python SDK for Amygdala

Lightweight, type-safe Python SDK for [Amygdala Auth-as-a-Service](https://github.com/YaswanthKumarMallela01/Amygdala-api). Includes thread-safe TTL-cached **RS256 JWKS verification**, multi-tenant project/session APIs, and drop-in **FastAPI** and **Flask** helpers.

## Installation

Once published to PyPI:

```bash
pip install amygdala-auth
# With framework extras:
pip install "amygdala-auth[fastapi]"
pip install "amygdala-auth[flask]"
```

From this repository before publishing:

```bash
pip install ./sdk/python
```

## Quick Start

```python
import os
from amygdala import AmygdalaClient

auth = AmygdalaClient(
    api_key=os.environ["AMYGDALA_API_KEY"],  # optional when only verifying JWTs
    base_url=os.getenv("AMYGDALA_BASE_URL", "https://amygdala-api-37nt.onrender.com"),
)

# Verify RS256 access tokens locally with cached JWKS (issuer="amygdala")
user = auth.verify_token(access_token)
print(user.sub, user.email, user.mfa_verified)

# Manage multi-tenant projects & sessions
projects = auth.list_projects(access_token)
users = auth.get_tenant_users(project_id, access_token)
sessions = auth.get_tenant_sessions(project_id, access_token)
stats = auth.get_tenant_stats(project_id, access_token)
```

## FastAPI Integration

```python
from fastapi import Depends, FastAPI
from amygdala import AmygdalaClient, VerifiedUser
from amygdala.integrations.fastapi import create_auth_dependency

app = FastAPI()
auth = AmygdalaClient()  # Reads AMYGDALA_API_KEY & AMYGDALA_BASE_URL if set
get_current_user = create_auth_dependency(auth)

@app.get("/api/me")
def me(user: VerifiedUser = Depends(get_current_user)):
    return {"id": user.sub, "email": user.email, "name": user.name}
```

## Flask Integration

```python
from flask import Flask, g, jsonify
from amygdala import AmygdalaClient
from amygdala.integrations.flask import require_auth

app = Flask(__name__)
auth = AmygdalaClient()

@app.get("/api/me")
@require_auth(auth)
def me():
    user = g.amygdala_user
    return jsonify({"id": user.sub, "email": user.email, "name": user.name})
```

## Publishing to PyPI

This repository includes `.github/workflows/publish-python-sdk.yml`.
1. On [pypi.org](https://pypi.org), register a **Trusted Publisher** (or add a `PYPI_API_TOKEN` repository secret in GitHub).
2. Push a tag matching `sdk-v*` (e.g. `git tag sdk-v0.1.0 && git push origin sdk-v0.1.0`) or trigger the workflow manually from GitHub Actions.

import time
import uuid
from typing import Annotated

import jwt
from fastapi import FastAPI, Form, HTTPException

from svc_auth_demo.auth_service.keys import signing_key
from svc_auth_demo.auth_service.registry import authenticate
from svc_auth_demo.config import settings

app = FastAPI(title="auth-service")


@app.get("/.well-known/jwks.json")
def jwks() -> dict:
    """Public keys only. Anyone may read this, which is the point."""
    return {"keys": [signing_key.public_jwk()]}


@app.post("/oauth/token")
def issue_token(
    grant_type: Annotated[str, Form()],
    client_id: Annotated[str, Form()],
    client_secret: Annotated[str, Form()],
    audience: Annotated[str, Form()],
    scope: Annotated[str, Form()] = "",
) -> dict:
    if grant_type != "client_credentials":
        raise HTTPException(400, {"error": "unsupported_grant_type"})

    # --- AuthN: is this really svc-order? ---
    account = authenticate(client_id, client_secret)
    if account is None:
        raise HTTPException(401, {"error": "invalid_client"})

    # --- AuthZ at issuance: may this account talk to this audience / get these scopes? ---
    allowed = account.grants.get(audience)
    if allowed is None:
        raise HTTPException(
            403, {"error": "access_denied", "reason": f"no grant for {audience}"}
        )

    requested = set(scope.split()) if scope else set(allowed)
    if not requested <= allowed:  # <= on sets means "is subset of"
        raise HTTPException(
            400, {"error": "invalid_scope", "not_allowed": sorted(requested - allowed)}
        )

    now = int(time.time())
    claims = {
        "iss": settings.issuer,  # who issued it
        "sub": account.client_id,  # who it's about (the service account)
        "aud": audience,  # who it's FOR
        "scope": " ".join(sorted(requested)),
        "iat": now,
        "exp": now + settings.token_ttl_seconds,
        "jti": uuid.uuid4().hex,  # unique token id (audit / revocation lists)
    }
    token = jwt.encode(
        claims,
        signing_key.private_key,
        algorithm="RS256",
        headers={"kid": signing_key.kid},
    )
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": settings.token_ttl_seconds,
        "scope": claims["scope"],
    }

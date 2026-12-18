from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from svc_auth_demo.config import settings

_bearer = HTTPBearer(
    auto_error=False
)  # we return our own 401 instead of FastAPI's default


@dataclass(frozen=True)
class Principal:
    """The verified caller, i.e. who is making this request."""

    subject: str
    scopes: frozenset[str]


class TokenVerifier:
    def __init__(self, audience: str) -> None:
        self.audience = audience
        # Downloads JWKS lazily, caches keys, re-fetches if it sees an unknown `kid` (key rotation)
        self._jwks = jwt.PyJWKClient(settings.jwks_url)

    def key_for(self, token: str):
        return self._jwks.get_signing_key_from_jwt(token).key

    def verify(self, token: str) -> Principal:
        claims = jwt.decode(
            token,
            self.key_for(token),
            algorithms=["RS256"],  # NEVER let the token choose the algorithm
            audience=self.audience,  # reject tokens minted for other services
            issuer=settings.issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
        return Principal(
            subject=claims["sub"], scopes=frozenset(claims.get("scope", "").split())
        )

    def require(self, *needed_scopes: str):
        """Returns a FastAPI dependency: AuthN (401) then AuthZ (403)."""

        def dependency(
            creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
        ) -> Principal:
            if creds is None:
                raise HTTPException(
                    401, "Missing bearer token", headers={"WWW-Authenticate": "Bearer"}
                )
            try:
                principal = self.verify(creds.credentials)
            except jwt.PyJWTError as exc:
                raise HTTPException(
                    401, f"Invalid token: {exc}", headers={"WWW-Authenticate": "Bearer"}
                )

            missing = set(needed_scopes) - principal.scopes
            if missing:
                raise HTTPException(403, f"Missing scopes: {sorted(missing)}")
            return principal

        return dependency

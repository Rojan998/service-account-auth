import asyncio
import time

import httpx


class ServiceAccountTokenProvider:
    """Gets client-credentials tokens and caches one per (audience, scopes) until near expiry."""

    def __init__(
        self, client_id: str, client_secret: str, token_url: str, refresh_skew: int = 30
    ):
        self._client_id = client_id
        self._client_secret = client_secret
        self._token_url = token_url
        self._skew = (
            refresh_skew  # refresh 30s early: avoid using a token as it expires
        )
        self._cache: dict[str, tuple[str, float]] = {}  # key -> (token, expires_at)
        self._lock = (
            asyncio.Lock()
        )  # stop concurrent requests all fetching a token at once

    async def get_token(self, audience: str, scopes: list[str]) -> str:
        key = f"{audience}|{' '.join(sorted(scopes))}"
        async with self._lock:
            cached = self._cache.get(key)
            if cached and cached[1] - self._skew > time.time():
                return cached[0]

            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.post(
                    self._token_url,
                    data={  # data= sends form-encoded, as OAuth expects
                        "grant_type": "client_credentials",
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "audience": audience,
                        "scope": " ".join(scopes),
                    },
                )
            resp.raise_for_status()
            body = resp.json()
            self._cache[key] = (body["access_token"], time.time() + body["expires_in"])
            return body["access_token"]

    def invalidate(self, audience: str, scopes: list[str]) -> None:
        self._cache.pop(f"{audience}|{' '.join(sorted(scopes))}", None)

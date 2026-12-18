import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    auth_url: str = os.getenv("AUTH_URL", "http://127.0.0.1:8000")
    inventory_url: str = os.getenv("INVENTORY_URL", "http://127.0.0.1:8001")
    notification_url: str = os.getenv("NOTIFICATION_URL", "http://127.0.0.1:8002")
    token_ttl_seconds: int = int(os.getenv("TOKEN_TTL_SECONDS", 300))  # 5min

    @property
    def issuer(self) -> str:
        return self.auth_url

    @property
    def jwks_url(self) -> str:
        return f"{self.auth_url}/.well-known/jwks.json"

    @property
    def token_url(self) -> str:
        return f"{self.auth_url}/oauth/token"


settings = Settings()

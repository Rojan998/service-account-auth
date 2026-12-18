import hashlib
import hmac
import os
from dataclasses import dataclass


def _hash(secret: str) -> str:
    return hashlib.sha3_256(secret.encode()).hexdigest()


@dataclass(frozen=True)
class ServiceAccount:
    client_id: str
    secret_hash: str
    # audience -> scopes this account may request for that audience
    grants: dict[str, frozenset[str]]


SERVICE_ACCOUNTS: dict[str, ServiceAccount] = {
    # ONE Identity, granted access to TWO services with different scopes
    "svc-order": ServiceAccount(
        client_id="svc-order",
        secret_hash=_hash(os.getenv("SVC_ORDER_SECRET", "order-secret-change-me")),
        grants={
            "inventory-service": frozenset({"inventory:read", "inventory:reserve"}),
            "notification-service": frozenset({"notify:send"}),
        },
    ),
    "svc-reporting": ServiceAccount(
        client_id="svc-reporting",
        secret_hash=_hash(
            os.getenv("SVC_REPORTING_SECRET", "reporting-secret-change-me")
        ),
        grants={
            "inventory-service": frozenset(
                {
                    "inventory:read",
                }
            ),
        },
    ),
}


def authenticate(client_id: str, client_secret: str) -> ServiceAccount | None:
    account = SERVICE_ACCOUNTS.get(client_id)
    if account is None:
        return None
    # compare_digest = constant-time comapre, prevents timing attacks
    if not hmac.compare_digest(account.secret_hash, _hash(client_secret)):
        return None
    return account

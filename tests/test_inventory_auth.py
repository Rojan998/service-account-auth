import time

import jwt
import pytest
from fastapi.testclient import TestClient

from svc_auth_demo.auth_service.keys import signing_key
from svc_auth_demo.config import settings
from svc_auth_demo.inventory_service import main as inventory


@pytest.fixture
def client(monkeypatch):
    # Skip the network JWKS fetch: hand the verifier the public key directly
    monkeypatch.setattr(
        inventory.verifier, "key_for", lambda token: signing_key.public_key
    )
    return TestClient(inventory.app)


def make_token(scope: str, aud: str = "inventory-service", exp_in: int = 60) -> str:
    now = int(time.time())
    claims = {
        "iss": settings.issuer,
        "sub": "svc-test",
        "aud": aud,
        "scope": scope,
        "iat": now,
        "exp": now + exp_in,
    }
    return jwt.encode(
        claims,
        signing_key.private_key,
        algorithm="RS256",
        headers={"kid": signing_key.kid},
    )


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_no_token_is_401(client):
    assert client.get("/items/apple").status_code == 401


def test_wrong_audience_is_401(client):
    token = make_token("inventory:read", aud="notification-service")
    assert client.get("/items/apple", headers=auth(token)).status_code == 401


def test_expired_token_is_401(client):
    token = make_token("inventory:read", exp_in=-10)
    assert client.get("/items/apple", headers=auth(token)).status_code == 401


def test_missing_scope_is_403(client):
    token = make_token("inventory:read")
    resp = client.post("/items/apple/reserve", json={"qty": 1}, headers=auth(token))
    assert resp.status_code == 403


def test_valid_read(client):
    resp = client.get("/items/apple", headers=auth(make_token("inventory:read")))
    assert resp.status_code == 200
    assert resp.json()["checked_by"] == "svc-test"

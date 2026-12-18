import os

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from svc_auth_demo.common.token_client import ServiceAccountTokenProvider
from svc_auth_demo.config import settings

app = FastAPI(title="order-service")

# This service RUNS AS svc-order. Credentials come from env (in prod: secrets manager / workload identity).
tokens = ServiceAccountTokenProvider(
    client_id=os.getenv("SVC_CLIENT_ID", "svc-order"),
    client_secret=os.getenv("SVC_CLIENT_SECRET", "order-secret-change-me"),
    token_url=settings.token_url,
)

INVENTORY = ("inventory-service", ["inventory:read", "inventory:reserve"])
NOTIFICATION = ("notification-service", ["notify:send"])


class OrderIn(BaseModel):
    sku: str
    qty: int = Field(gt=0)


async def call(
    method: str, url: str, target: tuple[str, list[str]], json: dict | None = None
) -> dict:
    audience, scopes = target
    for attempt in range(2):  # at most one retry
        token = await tokens.get_token(audience, scopes)
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.request(
                method, url, json=json, headers={"Authorization": f"Bearer {token}"}
            )
        if resp.status_code == 401 and attempt == 0:
            tokens.invalidate(audience, scopes)  # drop stale token, fetch fresh one
            continue
        break
    if resp.status_code >= 400:
        raise HTTPException(
            502, {"downstream": url, "status": resp.status_code, "body": resp.text}
        )
    return resp.json()


@app.post("/orders", status_code=201)
async def create_order(order: OrderIn) -> dict:
    item = await call("GET", f"{settings.inventory_url}/items/{order.sku}", INVENTORY)
    if item["stock"] < order.qty:
        raise HTTPException(409, "Insufficient stock")

    reservation = await call(
        "POST",
        f"{settings.inventory_url}/items/{order.sku}/reserve",
        INVENTORY,
        json={"qty": order.qty},
    )
    await call(
        "POST",
        f"{settings.notification_url}/notifications",
        NOTIFICATION,
        json={"message": f"Order placed: {order.qty} x {order.sku}"},
    )
    return {"status": "confirmed", "reservation": reservation}

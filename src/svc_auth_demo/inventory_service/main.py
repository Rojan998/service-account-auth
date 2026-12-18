from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from svc_auth_demo.common.security import Principal, TokenVerifier

app = FastAPI(title="inventory-service")
verifier = TokenVerifier(audience="inventory-service")

STOCK: dict[str, int] = {"apple": 10, "banana": 5}


class ReserveIn(BaseModel):
    qty: int = Field(gt=0)


@app.get("/items/{sku}")
def get_item(
    sku: str,
    principal: Annotated[Principal, Depends(verifier.require("inventory:read"))],
) -> dict:
    if sku not in STOCK:
        raise HTTPException(404, "Unknown SKU")
    return {"sku": sku, "stock": STOCK[sku], "checked_by": principal.subject}


@app.post("/items/{sku}/reserve")
def reserve(
    sku: str,
    body: ReserveIn,
    principal: Annotated[Principal, Depends(verifier.require("inventory:reserve"))],
) -> dict:
    if STOCK.get(sku, 0) < body.qty:
        raise HTTPException(409, "Insufficient stock")
    STOCK[sku] -= body.qty
    print(
        f"[audit] {principal.subject} reserved {body.qty} x {sku}"
    )  # audit log names the service account
    return {"sku": sku, "reserved": body.qty, "remaining": STOCK[sku]}

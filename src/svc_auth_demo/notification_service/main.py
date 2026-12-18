from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from svc_auth_demo.common.security import Principal, TokenVerifier

app = FastAPI(title="notification-service")
verifier = TokenVerifier(audience="notification-service")

# Defense in depth: scope check AND an explicit allow-list of caller identities
ALLOWED_CALLERS = {"svc-order"}
SENT: list[dict] = []


class NotificationIn(BaseModel):
    message: str


@app.post("/notifications", status_code=202)
def send(
    body: NotificationIn,
    principal: Annotated[Principal, Depends(verifier.require("notify:send"))],
) -> dict:
    if principal.subject not in ALLOWED_CALLERS:
        raise HTTPException(403, f"{principal.subject} is not an allowed caller")
    SENT.append({"from": principal.subject, "message": body.message})
    print(f"[notify] from={principal.subject}: {body.message}")
    return {"queued": True, "total_sent": len(SENT)}

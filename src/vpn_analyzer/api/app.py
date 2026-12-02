"""Loopback-only local diagnostic API with an explicit bearer token."""
from __future__ import annotations

import hmac
import ipaddress

from fastapi import FastAPI, Header, HTTPException, Request

from vpn_analyzer.config import Settings
from vpn_analyzer.services.factory import create_diagnostic_service
from vpn_analyzer.storage.repository import NodeNotFoundError

app = FastAPI(title="VPN Subscription Analyzer", version="0.1.0")


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok", "database": "initialized_on_demand"}


@app.post("/nodes/{node_id}/diagnostics", tags=["diagnostics"])
def diagnose_node(
    node_id: int,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, object]:
    """Run one stored-node diagnostic; require loopback and a bearer token."""
    client = request.client
    try:
        remote = ipaddress.ip_address(client.host) if client is not None else None
    except ValueError:
        remote = None
    if remote is None or not remote.is_loopback:
        raise HTTPException(status_code=403, detail="loopback access required")

    settings = Settings()
    expected_token = (
        settings.api_token.get_secret_value()
        if settings.api_token is not None else ""
    )
    if not expected_token:
        raise HTTPException(
            status_code=503, detail="diagnostic API token is not configured"
        )
    expected_header = f"Bearer {expected_token}"
    if authorization is None or not hmac.compare_digest(
        authorization, expected_header
    ):
        raise HTTPException(status_code=401, detail="invalid bearer token")

    try:
        service = create_diagnostic_service(settings)
        result = service.diagnose_node(node_id)
    except NodeNotFoundError:
        raise HTTPException(status_code=404, detail="node not found") from None
    except (RuntimeError, ValueError, OSError):
        # Configuration and storage details may contain local paths; keep the
        # remote API response intentionally generic.
        raise HTTPException(
            status_code=503, detail="diagnostic service is not available"
        ) from None
    return result.to_dict()

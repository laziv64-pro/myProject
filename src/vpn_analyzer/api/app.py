"""Local API application."""

from fastapi import FastAPI

app = FastAPI(title="VPN Subscription Analyzer", version="0.1.0")


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "scaffold", "checks": "not_configured"}

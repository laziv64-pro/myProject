"""Composition helpers for the CLI and local HTTP API."""
from __future__ import annotations

from vpn_analyzer.config import Settings
from vpn_analyzer.runners.xray import XrayCoreRunner
from vpn_analyzer.security.secrets import SecretCipher
from vpn_analyzer.services.diagnostics import DiagnosticService
from vpn_analyzer.storage.database import initialize_database


def database_path_from_url(database_url: str) -> str:
    """Translate the project's supported SQLite URL form to a filesystem path."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        raise ValueError("only SQLite database URLs are supported")
    path = database_url[len(prefix):]
    if not path:
        raise ValueError("SQLite database path is empty")
    return path


def create_diagnostic_service(settings: Settings | None = None) -> DiagnosticService:
    """Build the configured service and initialize the local database schema."""
    current = settings or Settings()
    database_path = database_path_from_url(current.database_url)
    if current.encryption_key is not None:
        cipher = SecretCipher(current.encryption_key.get_secret_value())
    else:
        cipher = SecretCipher.from_environment()
    initialize_database(database_path)
    runner = XrayCoreRunner(
        binary_path=current.xray_path,
        startup_timeout=min(float(current.check_timeout_seconds), 30.0),
    )
    return DiagnosticService(
        database_path,
        cipher,
        xray_runner=runner,
        probe_url=current.http_probe_url,
        probe_timeout=min(float(current.check_timeout_seconds), 60.0),
    )

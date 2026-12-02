"""Unified persisted diagnostics for nodes stored in SQLite."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vpn_analyzer.domain.models import Node, Protocol
from vpn_analyzer.runners.xray import (
    XrayCoreRunner,
    XrayPolicyError,
    XrayProbeResult,
    XrayRunError,
)
from vpn_analyzer.security.secrets import SecretCipher, SecretEncryptionError
from vpn_analyzer.storage.database import connect
from vpn_analyzer.storage.repository import (
    NodeNotFoundError,
    Repository,
    StoredNodeError,
)


@dataclass(frozen=True, slots=True)
class DiagnosticResult:
    """Protocol-neutral result persisted for every diagnostic attempt."""

    result_id: int
    scan_run_id: int
    node_id: int
    protocol: str
    endpoint: str
    state: str
    runner: str
    tunnel_handshake_ok: bool | None
    tls_handshake_ok: bool | None
    http_ok: bool | None
    http_status: int | None
    latency_ms: float | None
    ip_family: str | None
    error_category: str
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation without credentials."""
        return asdict(self)


class DiagnosticService:
    """Load encrypted node records, run the correct engine and persist one result.

    One diagnostic uses a short-lived SQLite connection. The DB transaction is
    committed before a network probe starts, so a slow VPN does not hold a
    write lock. VLESS and Trojan are currently routed to Xray-core. Hysteria2
    is reported as partial until the sing-box runner is integrated.
    """

    def __init__(
        self,
        database_path: str | Path,
        cipher: SecretCipher,
        *,
        xray_runner: XrayCoreRunner | None = None,
        probe_url: str = "https://www.example.com/",
        probe_timeout: float = 12.0,
    ) -> None:
        if not 1 <= probe_timeout <= 60:
            raise ValueError("probe_timeout must be between 1 and 60 seconds")
        self.database_path = str(database_path)
        self.cipher = cipher
        self.xray_runner = xray_runner or XrayCoreRunner()
        self.probe_url = probe_url
        self.probe_timeout = probe_timeout

    def diagnose_node(self, node_id: int) -> DiagnosticResult:
        """Run a single diagnostic and store its normalized result."""
        if node_id < 1:
            raise ValueError("node_id must be a positive integer")
        connection = connect(self.database_path)
        try:
            repository = Repository(connection)
            try:
                node = repository.load_node_secret(node_id, self.cipher)
            except NodeNotFoundError:
                raise
            except SecretEncryptionError:
                return self._persist_without_node(
                    connection, repository, node_id,
                    state="failed", runner="storage",
                    error_category="secret_decryption_failed",
                )
            except StoredNodeError:
                return self._persist_without_node(
                    connection, repository, node_id,
                    state="blocked", runner="storage",
                    error_category="stored_node_invalid",
                )

            scan_run_id = repository.start_scan_run(nodes_total=1)
            connection.commit()

            result = self._run_node(node_id, node, scan_run_id)
            result_id = repository.add_probe_result(
                scan_run_id=scan_run_id,
                node_id=node_id,
                state=result.state,
                runner=result.runner,
                latency_ms=result.latency_ms,
                http_status=result.http_status,
                tunnel_handshake_ok=result.tunnel_handshake_ok,
                tls_handshake_ok=result.tls_handshake_ok,
                http_ok=result.http_ok,
                ip_family=result.ip_family,
                error_category=result.error_category,
            )
            repository.finish_scan_run(
                scan_run_id,
                state="completed",
                error_summary=result.error_category,
            )
            connection.commit()
            return replace(result, result_id=result_id)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _persist_without_node(
        self,
        connection: Any,
        repository: Repository,
        node_id: int,
        *,
        state: str,
        runner: str,
        error_category: str,
    ) -> DiagnosticResult:
        scan_run_id = repository.start_scan_run(nodes_total=1)
        connection.commit()
        checked_at = datetime.now(timezone.utc).isoformat()
        result_id = repository.add_probe_result(
            scan_run_id=scan_run_id,
            node_id=node_id,
            state=state,
            runner=runner,
            error_category=error_category,
        )
        repository.finish_scan_run(
            scan_run_id, state="completed", error_summary=error_category
        )
        connection.commit()
        return DiagnosticResult(
            result_id=result_id,
            scan_run_id=scan_run_id,
            node_id=node_id,
            protocol="unknown",
            endpoint=f"node:{node_id}",
            state=state,
            runner=runner,
            tunnel_handshake_ok=None,
            tls_handshake_ok=None,
            http_ok=None,
            http_status=None,
            latency_ms=None,
            ip_family=None,
            error_category=error_category,
            checked_at=checked_at,
        )

    def _run_node(
        self, node_id: int, node: Node, scan_run_id: int
    ) -> DiagnosticResult:
        checked_at = datetime.now(timezone.utc).isoformat()
        endpoint = node.safe_endpoint
        protocol = node.protocol.value

        if node.protocol is Protocol.HYSTERIA2:
            return DiagnosticResult(
                result_id=0,
                scan_run_id=scan_run_id,
                node_id=node_id,
                protocol=protocol,
                endpoint=endpoint,
                state="partial",
                runner="sing-box",
                tunnel_handshake_ok=None,
                tls_handshake_ok=None,
                http_ok=None,
                http_status=None,
                latency_ms=None,
                ip_family=None,
                error_category="runner_not_implemented",
                checked_at=checked_at,
            )

        try:
            with self.xray_runner.session(node) as session:
                probe: XrayProbeResult = session.probe(
                    self.probe_url, timeout=self.probe_timeout
                )
                ip_family = getattr(session, "server_ip_family", None)
        except XrayPolicyError:
            return DiagnosticResult(
                result_id=0,
                scan_run_id=scan_run_id,
                node_id=node_id,
                protocol=protocol,
                endpoint=endpoint,
                state="blocked",
                runner="xray",
                tunnel_handshake_ok=None,
                tls_handshake_ok=None,
                http_ok=None,
                http_status=None,
                latency_ms=None,
                ip_family=None,
                error_category="policy_blocked",
                checked_at=checked_at,
            )
        except XrayRunError:
            return DiagnosticResult(
                result_id=0,
                scan_run_id=scan_run_id,
                node_id=node_id,
                protocol=protocol,
                endpoint=endpoint,
                state="failed",
                runner="xray",
                tunnel_handshake_ok=False,
                tls_handshake_ok=False,
                http_ok=False,
                http_status=None,
                latency_ms=None,
                ip_family=None,
                error_category="xray_runtime_error",
                checked_at=checked_at,
            )
        except Exception:
            # Never propagate exception text: it could contain user-supplied
            # configuration values or engine diagnostics.
            return DiagnosticResult(
                result_id=0,
                scan_run_id=scan_run_id,
                node_id=node_id,
                protocol=protocol,
                endpoint=endpoint,
                state="failed",
                runner="xray",
                tunnel_handshake_ok=None,
                tls_handshake_ok=None,
                http_ok=None,
                http_status=None,
                latency_ms=None,
                ip_family=None,
                error_category="diagnostic_internal_error",
                checked_at=checked_at,
            )

        passed = (
            probe.tunnel_handshake_ok
            and probe.tls_handshake_ok
            and probe.http_ok
            and probe.http_status is not None
            and 200 <= probe.http_status < 300
        )
        blocked = probe.error_code == "probe_policy_blocked"
        state = "passed" if passed else "blocked" if blocked else "failed"
        return DiagnosticResult(
            result_id=0,
            scan_run_id=scan_run_id,
            node_id=node_id,
            protocol=protocol,
            endpoint=endpoint,
            state=state,
            runner="xray",
            tunnel_handshake_ok=probe.tunnel_handshake_ok,
            tls_handshake_ok=probe.tls_handshake_ok,
            http_ok=probe.http_ok,
            http_status=probe.http_status,
            latency_ms=probe.latency_ms,
            ip_family=ip_family,
            error_category="" if passed else (
                "probe_policy_blocked" if blocked
                else probe.error_code or "probe_failed"
            ),
            checked_at=checked_at,
        )

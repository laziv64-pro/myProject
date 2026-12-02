"""Persistence operations; plaintext secrets are encrypted at the repository boundary."""
from __future__ import annotations

import json
import sqlite3
from typing import Any, TYPE_CHECKING

from vpn_analyzer.domain.models import Node, Protocol

if TYPE_CHECKING:
    from vpn_analyzer.security.secrets import SecretCipher


class NodeNotFoundError(LookupError):
    """Raised when a node identifier does not exist."""


class StoredNodeError(ValueError):
    """Raised when a stored node record is malformed or unsupported."""


class Repository:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def add_source(self, label: str, url_ciphertext: bytes) -> int:
        """Store a pre-encrypted URL. Prefer add_source_secret at application boundaries."""
        if not label.strip() or not url_ciphertext:
            raise ValueError("source label and encrypted URL are required")
        cursor = self.connection.execute(
            "INSERT INTO sources(label, url_ciphertext) VALUES (?, ?)",
            (label.strip(), sqlite3.Binary(url_ciphertext)),
        )
        return int(cursor.lastrowid)

    def add_source_secret(self, label: str, url: str, cipher: "SecretCipher") -> int:
        """Encrypt a subscription URL before it reaches SQLite."""
        if not url.strip():
            raise ValueError("subscription URL is required")
        return self.add_source(label, cipher.encrypt(url))

    def add_node(
        self, *, source_id: int | None, protocol: str, host: str, port: int,
        credential_ciphertext: bytes, name: str, fingerprint: str,
        parameters: dict[str, str] | None = None,
    ) -> int:
        """Store a node with encrypted credentials and its non-secret URI settings."""
        if protocol not in {item.value for item in Protocol}:
            raise ValueError("unsupported protocol")
        if not host or not 1 <= port <= 65535 or not credential_ciphertext or not fingerprint:
            raise ValueError("invalid node data")
        values = parameters or {}
        if not isinstance(values, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in values.items()
        ):
            raise ValueError("node parameters must be a string mapping")
        parameters_json = json.dumps(
            values, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        cursor = self.connection.execute(
            """INSERT INTO nodes
               (source_id, protocol, host, port, credential_ciphertext, name,
                fingerprint, parameters_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (source_id, protocol, host, port, sqlite3.Binary(credential_ciphertext),
             name, fingerprint, parameters_json),
        )
        return int(cursor.lastrowid)

    def add_node_secret(
        self, node: Node, *, source_id: int | None, fingerprint: str,
        cipher: "SecretCipher",
    ) -> int:
        """Encrypt the node credential before persisting its non-secret metadata."""
        return self.add_node(
            source_id=source_id, protocol=node.protocol.value, host=node.host,
            port=node.port, credential_ciphertext=cipher.encrypt(node.credential),
            name=node.name, fingerprint=fingerprint, parameters=node.parameters,
        )

    def load_node_secret(self, node_id: int, cipher: "SecretCipher") -> Node:
        """Load a node and decrypt its credential only for in-memory diagnostics."""
        if node_id < 1:
            raise ValueError("node_id must be a positive integer")
        row = self.connection.execute(
            """SELECT protocol, host, port, credential_ciphertext, name, parameters_json
               FROM nodes WHERE id = ?""",
            (node_id,),
        ).fetchone()
        if row is None:
            raise NodeNotFoundError(f"node {node_id} was not found")
        try:
            protocol = Protocol(row["protocol"])
            parameters = json.loads(row["parameters_json"])
        except (ValueError, TypeError, json.JSONDecodeError):
            raise StoredNodeError("stored node metadata is invalid") from None
        if not isinstance(parameters, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in parameters.items()
        ):
            raise StoredNodeError("stored node parameters are invalid")
        credential = cipher.decrypt_text(bytes(row["credential_ciphertext"]))
        try:
            return Node(
                protocol=protocol,
                host=str(row["host"]),
                port=int(row["port"]),
                credential=credential,
                name=str(row["name"]),
                parameters=parameters,
            )
        except (ValueError, TypeError):
            raise StoredNodeError("stored node record is invalid") from None

    def start_scan_run(self, nodes_total: int = 1) -> int:
        if nodes_total < 0:
            raise ValueError("nodes_total cannot be negative")
        cursor = self.connection.execute(
            "INSERT INTO scan_runs(state, nodes_total) VALUES ('running', ?)",
            (nodes_total,),
        )
        return int(cursor.lastrowid)

    def finish_scan_run(
        self, scan_run_id: int, *, state: str = "completed", error_summary: str = ""
    ) -> None:
        if state not in {"completed", "failed", "cancelled"}:
            raise ValueError("invalid terminal scan state")
        if len(error_summary) > 256:
            raise ValueError("error_summary exceeds 256 characters")
        cursor = self.connection.execute(
            """UPDATE scan_runs SET state = ?, finished_at = CURRENT_TIMESTAMP,
                      error_summary = ? WHERE id = ? AND state = 'running'""",
            (state, error_summary, scan_run_id),
        )
        if cursor.rowcount != 1:
            raise ValueError("scan run does not exist or is not running")

    def add_probe_result(
        self, *, scan_run_id: int, node_id: int, state: str, runner: str,
        latency_ms: float | None = None, http_status: int | None = None,
        tunnel_handshake_ok: bool | None = None,
        tls_handshake_ok: bool | None = None, http_ok: bool | None = None,
        ip_family: str | None = None, error_category: str = "",
    ) -> int:
        if state not in {"queued", "partial", "passed", "failed", "blocked"}:
            raise ValueError("invalid probe state")
        if ip_family not in {None, "ipv4", "ipv6"}:
            raise ValueError("invalid IP family")
        if not runner or len(runner) > 32 or len(error_category) > 96:
            raise ValueError("invalid probe metadata")
        for flag in (tunnel_handshake_ok, tls_handshake_ok, http_ok):
            if flag not in {None, True, False}:
                raise ValueError("probe flags must be boolean or null")
        if latency_ms is not None and latency_ms < 0:
            raise ValueError("latency_ms cannot be negative")
        if http_status is not None and not 100 <= http_status <= 599:
            raise ValueError("invalid HTTP status")
        cursor = self.connection.execute(
            """INSERT INTO probe_results
               (scan_run_id, node_id, state, runner, latency_ms, http_status,
                tunnel_handshake_ok, tls_handshake_ok, http_ok, ip_family, error_category)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_run_id, node_id, state, runner, latency_ms, http_status,
                None if tunnel_handshake_ok is None else int(tunnel_handshake_ok),
                None if tls_handshake_ok is None else int(tls_handshake_ok),
                None if http_ok is None else int(http_ok),
                ip_family, error_category,
            ),
        )
        return int(cursor.lastrowid)

    def add_audit_event(self, action: str, details: dict[str, Any], actor: str = "system") -> int:
        if not action.strip():
            raise ValueError("audit action is required")
        payload = json.dumps(details, ensure_ascii=True, separators=(",", ":"))
        cursor = self.connection.execute(
            "INSERT INTO audit_events(actor, action, details_json) VALUES (?, ?, ?)",
            (actor, action, payload),
        )
        return int(cursor.lastrowid)

    def list_nodes(self, limit: int = 100) -> list[sqlite3.Row]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        return list(self.connection.execute(
            """SELECT id, source_id, protocol, host, port, name, fingerprint,
                      created_at, last_seen_at
               FROM nodes ORDER BY id LIMIT ?""",
            (limit,),
        ))

    def list_probe_results(self, node_id: int, limit: int = 20) -> list[sqlite3.Row]:
        if node_id < 1 or not 1 <= limit <= 1000:
            raise ValueError("invalid node_id or limit")
        return list(self.connection.execute(
            """SELECT * FROM probe_results
               WHERE node_id = ? ORDER BY id DESC LIMIT ?""",
            (node_id, limit),
        ))

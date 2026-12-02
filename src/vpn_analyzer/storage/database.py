"""SQLite database initialization and connection helpers."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    url_ciphertext BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY,
    source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'trojan', 'hysteria2')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    credential_ciphertext BLOB NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL UNIQUE,
    parameters_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_nodes_source ON nodes(source_id);
CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'failed', 'cancelled')),
    nodes_total INTEGER NOT NULL DEFAULT 0 CHECK (nodes_total >= 0),
    error_summary TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('queued', 'partial', 'passed', 'failed', 'blocked')),
    runner TEXT NOT NULL DEFAULT 'unknown',
    dns_ms REAL,
    tcp_ms REAL,
    handshake_ms REAL,
    latency_ms REAL,
    http_status INTEGER,
    tunnel_handshake_ok INTEGER CHECK (tunnel_handshake_ok IN (0, 1) OR tunnel_handshake_ok IS NULL),
    tls_handshake_ok INTEGER CHECK (tls_handshake_ok IN (0, 1) OR tls_handshake_ok IS NULL),
    http_ok INTEGER CHECK (http_ok IN (0, 1) OR http_ok IS NULL),
    download_bps INTEGER,
    ip_family TEXT CHECK (ip_family IN ('ipv4', 'ipv6') OR ip_family IS NULL),
    error_category TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_probe_node_created ON probe_results(node_id, created_at);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def connect(database_path: str | Path) -> sqlite3.Connection:
    """Open a connection with foreign keys and a bounded lock wait."""
    raw_path = str(database_path)
    path = Path(raw_path)
    if raw_path != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(raw_path, timeout=10.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


def initialize_database(database_path: str | Path) -> None:
    """Create or migrate the schema; reject database versions newer than this app."""
    connection = connect(database_path)
    try:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"database schema {version} is newer than supported {SCHEMA_VERSION}"
            )
        if version == 0:
            connection.executescript(_SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
            return
        if version == 1:
            # SQLite ALTER TABLE ADD COLUMN preserves existing rows and defaults.
            with connection:
                connection.execute(
                    "ALTER TABLE nodes ADD COLUMN parameters_json TEXT NOT NULL DEFAULT '{}'"
                )
                connection.execute(
                    "ALTER TABLE probe_results ADD COLUMN runner TEXT NOT NULL DEFAULT 'unknown'"
                )
                connection.execute("ALTER TABLE probe_results ADD COLUMN latency_ms REAL")
                connection.execute(
                    "ALTER TABLE probe_results ADD COLUMN tunnel_handshake_ok INTEGER "
                    "CHECK (tunnel_handshake_ok IN (0, 1) OR tunnel_handshake_ok IS NULL)"
                )
                connection.execute(
                    "ALTER TABLE probe_results ADD COLUMN tls_handshake_ok INTEGER "
                    "CHECK (tls_handshake_ok IN (0, 1) OR tls_handshake_ok IS NULL)"
                )
                connection.execute(
                    "ALTER TABLE probe_results ADD COLUMN http_ok INTEGER "
                    "CHECK (http_ok IN (0, 1) OR http_ok IS NULL)"
                )
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    finally:
        connection.close()

"""Persistence operations; plaintext secrets are encrypted at the repository boundary."""
from __future__ import annotations

import json
import sqlite3
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from vpn_analyzer.domain.models import Node
    from vpn_analyzer.security.secrets import SecretCipher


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
    ) -> int:
        """Store a node whose credential has already been encrypted."""
        if protocol not in {"vless", "trojan", "hysteria2"}:
            raise ValueError("unsupported protocol")
        if not 1 <= port <= 65535 or not credential_ciphertext or not fingerprint:
            raise ValueError("invalid node data")
        cursor = self.connection.execute(
            """INSERT INTO nodes
               (source_id, protocol, host, port, credential_ciphertext, name, fingerprint)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (source_id, protocol, host, port, sqlite3.Binary(credential_ciphertext),
             name, fingerprint),
        )
        return int(cursor.lastrowid)

    def add_node_secret(
        self, node: "Node", *, source_id: int | None, fingerprint: str,
        cipher: "SecretCipher",
    ) -> int:
        """Encrypt the node credential before persisting its non-secret metadata."""
        return self.add_node(
            source_id=source_id, protocol=node.protocol.value, host=node.host,
            port=node.port, credential_ciphertext=cipher.encrypt(node.credential),
            name=node.name, fingerprint=fingerprint,
        )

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

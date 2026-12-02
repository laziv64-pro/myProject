import json
import sqlite3

import pytest

from vpn_analyzer.ingestion.uri_parser import parse_node_uri
from vpn_analyzer.security.secrets import SecretCipher
from vpn_analyzer.storage.database import SCHEMA_VERSION, connect, initialize_database
from vpn_analyzer.storage.repository import Repository


def test_database_initializes_and_secure_repository_encrypts_secrets(tmp_path):
    path = tmp_path / "state" / "analyzer.sqlite3"
    initialize_database(path)
    cipher = SecretCipher(SecretCipher.generate_key())
    with connect(path) as db:
        repo = Repository(db)
        source_id = repo.add_source_secret(
            "primary", "https://feed.example/sub?token=secret", cipher
        )
        node = parse_node_uri(
            "vless://example-uuid@example.net:443?type=ws&security=tls"
            "&sni=cdn.example.org&host=cdn.example.org&path=%2Fvpn"
        )
        node_id = repo.add_node_secret(
            node, source_id=source_id, fingerprint="sha256:unique-test", cipher=cipher,
        )
        row = db.execute(
            "SELECT url_ciphertext FROM sources WHERE id=?", (source_id,)
        ).fetchone()
        assert cipher.decrypt_text(bytes(row[0])) == "https://feed.example/sub?token=secret"
        stored = db.execute(
            "SELECT credential_ciphertext, parameters_json FROM nodes WHERE id=?",
            (node_id,),
        ).fetchone()
        assert cipher.decrypt_text(bytes(stored["credential_ciphertext"])) == "example-uuid"
        assert b"example-uuid" not in bytes(stored["credential_ciphertext"])
        assert json.loads(stored["parameters_json"])["security"] == "tls"
        restored = repo.load_node_secret(node_id, cipher)
        assert restored.credential == "example-uuid"
        assert restored.parameters["path"] == "/vpn"
        assert repo.list_nodes()[0]["name"] == ""


def test_repository_rejects_unsupported_protocol(tmp_path):
    path = tmp_path / "db.sqlite3"
    initialize_database(path)
    with connect(path) as db:
        repo = Repository(db)
        with pytest.raises(ValueError):
            repo.add_node(
                source_id=None, protocol="shadowsocks", host="host", port=443,
                credential_ciphertext=b"x", name="", fingerprint="x",
            )


def test_schema_rejects_newer_version(tmp_path):
    path = tmp_path / "db.sqlite3"
    with connect(path) as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(RuntimeError):
        initialize_database(path)


def test_schema_migrates_v1_to_v2_without_losing_rows(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(path)
    connection.executescript("""
        CREATE TABLE nodes (
            id INTEGER PRIMARY KEY,
            protocol TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            credential_ciphertext BLOB NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            fingerprint TEXT NOT NULL UNIQUE
        );
        CREATE TABLE probe_results (
            id INTEGER PRIMARY KEY,
            scan_run_id INTEGER NOT NULL,
            node_id INTEGER NOT NULL,
            state TEXT NOT NULL,
            dns_ms REAL,
            tcp_ms REAL,
            handshake_ms REAL,
            http_status INTEGER,
            download_bps INTEGER,
            ip_family TEXT,
            error_category TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO nodes(protocol, host, port, credential_ciphertext, fingerprint)
        VALUES ('trojan', 'example.net', 443, x'0102', 'legacy-node');
        PRAGMA user_version = 1;
    """)
    connection.close()

    initialize_database(path)

    with connect(path) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        node = db.execute("SELECT * FROM nodes WHERE fingerprint='legacy-node'").fetchone()
        columns = {
            row["name"] for row in db.execute("PRAGMA table_info(probe_results)")
        }
    assert version == SCHEMA_VERSION == 2
    assert node["parameters_json"] == "{}"
    assert {"runner", "latency_ms", "tunnel_handshake_ok", "tls_handshake_ok",
            "http_ok", "ip_family"} <= columns
    assert bytes(node["credential_ciphertext"]) == b"\x01\x02"

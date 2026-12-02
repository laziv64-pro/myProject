import pytest

from vpn_analyzer.domain.models import Protocol
from vpn_analyzer.ingestion.uri_parser import parse_node_uri
from vpn_analyzer.security.secrets import SecretCipher
from vpn_analyzer.storage.database import connect, initialize_database
from vpn_analyzer.storage.repository import Repository


def test_database_initializes_and_secure_repository_encrypts_secrets(tmp_path):
    path = tmp_path / "state" / "analyzer.sqlite3"
    initialize_database(path)
    cipher = SecretCipher(SecretCipher.generate_key())
    with connect(path) as db:
        repo = Repository(db)
        source_id = repo.add_source_secret("primary", "https://feed.example/sub?token=secret", cipher)
        node = parse_node_uri("trojan://node-password@example.net:8443#edge")
        node_id = repo.add_node_secret(
            node, source_id=source_id, fingerprint="sha256:unique-test", cipher=cipher,
        )
        row = db.execute("SELECT url_ciphertext FROM sources WHERE id=?", (source_id,)).fetchone()
        assert cipher.decrypt_text(bytes(row[0])) == "https://feed.example/sub?token=secret"
        stored = db.execute(
            "SELECT credential_ciphertext FROM nodes WHERE id=?", (node_id,)
        ).fetchone()
        assert cipher.decrypt_text(bytes(stored[0])) == "node-password"
        assert b"node-password" not in bytes(stored[0])
        assert repo.list_nodes()[0]["name"] == "edge"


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

import pytest

from vpn_analyzer.storage.database import connect, initialize_database
from vpn_analyzer.storage.repository import Repository


def test_database_initializes_and_persists_without_plaintext_secrets(tmp_path):
    path = tmp_path / "state" / "analyzer.sqlite3"
    initialize_database(path)
    with connect(path) as db:
        repo = Repository(db)
        source_id = repo.add_source("primary", b"encrypted-subscription")
        node_id = repo.add_node(
            source_id=source_id, protocol="vless", host="example.net", port=443,
            credential_ciphertext=b"encrypted-credential", name="edge",
            fingerprint="sha256:unique-test",
        )
        assert repo.list_nodes()[0]["id"] == node_id
        assert repo.list_nodes()[0]["name"] == "edge"
        row = db.execute("SELECT credential_ciphertext FROM nodes WHERE id=?", (node_id,)).fetchone()
        assert bytes(row[0]) == b"encrypted-credential"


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

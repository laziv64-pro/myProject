import json

import pytest

from vpn_analyzer.ingestion.uri_parser import parse_node_uri
from vpn_analyzer.runners.xray import (
    XrayPolicyError,
    XrayProbeResult,
    XrayRunError,
)
from vpn_analyzer.security.secrets import SecretCipher
from vpn_analyzer.services.diagnostics import DiagnosticService
from vpn_analyzer.storage.database import connect, initialize_database
from vpn_analyzer.storage.repository import NodeNotFoundError, Repository


class FakeSession:
    server_ip_family = "ipv4"

    def __init__(self, probe_result):
        self.probe_result = probe_result

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def probe(self, url, *, timeout):
        assert url.startswith("https://")
        assert 1 <= timeout <= 60
        return self.probe_result


class FakeXrayRunner:
    def __init__(self, probe_result=None, error=None):
        self.probe_result = probe_result
        self.error = error
        self.received_node = None

    def session(self, node):
        self.received_node = node
        if self.error:
            raise self.error
        return FakeSession(self.probe_result)


def _create_node(db_path, cipher, uri, fingerprint):
    initialize_database(db_path)
    node = parse_node_uri(uri)
    with connect(db_path) as connection:
        repository = Repository(connection)
        return repository.add_node_secret(
            node, source_id=None, fingerprint=fingerprint, cipher=cipher
        )


def test_service_loads_decrypted_node_runs_xray_and_persists_result(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path,
        cipher,
        "vless://custom-user@example.net:443?type=ws&security=tls"
        "&sni=cdn.example.org&host=cdn.example.org&path=%2Fvpn",
        "node-fingerprint-1",
    )
    fake_runner = FakeXrayRunner(
        probe_result=XrayProbeResult(True, True, True, 204, 123.4)
    )
    service = DiagnosticService(
        db_path, cipher, xray_runner=fake_runner,
        probe_url="https://probe.example/", probe_timeout=5,
    )

    result = service.diagnose_node(node_id)

    assert result.state == "passed"
    assert result.runner == "xray"
    assert result.protocol == "vless"
    assert result.endpoint == "vless://example.net:443"
    assert result.tunnel_handshake_ok is True
    assert result.tls_handshake_ok is True
    assert result.http_ok is True
    assert result.http_status == 204
    assert result.latency_ms == 123.4
    assert result.ip_family == "ipv4"
    assert result.error_category == ""
    assert result.result_id > 0
    assert fake_runner.received_node.credential == "custom-user"
    assert fake_runner.received_node.parameters == {
        "type": "ws",
        "security": "tls",
        "sni": "cdn.example.org",
        "host": "cdn.example.org",
        "path": "/vpn",
    }

    with connect(db_path) as connection:
        stored_node = connection.execute(
            "SELECT credential_ciphertext, parameters_json FROM nodes WHERE id = ?",
            (node_id,),
        ).fetchone()
        assert b"custom-user" not in bytes(stored_node["credential_ciphertext"])
        assert json.loads(stored_node["parameters_json"])["security"] == "tls"
        stored_result = connection.execute(
            "SELECT * FROM probe_results WHERE id = ?", (result.result_id,)
        ).fetchone()
        assert stored_result["state"] == "passed"
        assert stored_result["runner"] == "xray"
        assert stored_result["tunnel_handshake_ok"] == 1
        assert stored_result["tls_handshake_ok"] == 1
        assert stored_result["http_ok"] == 1
        assert stored_result["http_status"] == 204
        assert stored_result["latency_ms"] == 123.4
        scan = connection.execute(
            "SELECT state, nodes_total FROM scan_runs WHERE id = ?",
            (result.scan_run_id,),
        ).fetchone()
        assert scan["state"] == "completed"
        assert scan["nodes_total"] == 1


def test_hysteria2_returns_partial_without_calling_xray(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path, cipher, "hy2://hy2-password@example.net:443?sni=example.net",
        "node-fingerprint-2",
    )
    fake_runner = FakeXrayRunner(
        error=AssertionError("Hysteria2 must not be sent to Xray")
    )
    result = DiagnosticService(
        db_path, cipher, xray_runner=fake_runner
    ).diagnose_node(node_id)

    assert result.state == "partial"
    assert result.runner == "sing-box"
    assert result.error_category == "runner_not_implemented"
    assert fake_runner.received_node is None


def test_policy_rejected_node_is_persisted_as_blocked(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path, cipher,
        "vless://user@example.net:443?security=tls",
        "node-fingerprint-3",
    )
    runner = FakeXrayRunner(error=XrayPolicyError("rejected"))
    result = DiagnosticService(db_path, cipher, xray_runner=runner).diagnose_node(node_id)

    assert result.state == "blocked"
    assert result.error_category == "policy_blocked"
    with connect(db_path) as connection:
        row = connection.execute(
            "SELECT state, error_category FROM probe_results WHERE id = ?",
            (result.result_id,),
        ).fetchone()
    assert row["state"] == "blocked"
    assert row["error_category"] == "policy_blocked"


def test_xray_process_error_is_persisted_without_exception_details(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path, cipher, "trojan://password@example.net:443",
        "node-fingerprint-4",
    )
    runner = FakeXrayRunner(error=XrayRunError("secret-bearing internal detail"))
    result = DiagnosticService(db_path, cipher, xray_runner=runner).diagnose_node(node_id)

    assert result.state == "failed"
    assert result.error_category == "xray_runtime_error"
    assert "secret-bearing" not in result.error_category


def test_probe_http_failure_is_not_marked_passed(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path, cipher, "trojan://password@example.net:443",
        "node-fingerprint-5",
    )
    runner = FakeXrayRunner(
        probe_result=XrayProbeResult(True, True, False, 503, 99.0, "http_status_not_2xx")
    )
    result = DiagnosticService(db_path, cipher, xray_runner=runner).diagnose_node(node_id)

    assert result.state == "failed"
    assert result.http_status == 503
    assert result.error_category == "http_status_not_2xx"


def test_wrong_encryption_key_is_recorded_without_revealing_secret(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    cipher = SecretCipher(SecretCipher.generate_key())
    wrong_cipher = SecretCipher(SecretCipher.generate_key())
    node_id = _create_node(
        db_path, cipher, "trojan://do-not-expose@example.net:443",
        "node-fingerprint-6",
    )
    result = DiagnosticService(
        db_path, wrong_cipher, xray_runner=FakeXrayRunner()
    ).diagnose_node(node_id)

    assert result.state == "failed"
    assert result.runner == "storage"
    assert result.error_category == "secret_decryption_failed"


def test_unknown_node_id_raises_not_found(tmp_path):
    db_path = tmp_path / "analyzer.sqlite3"
    initialize_database(db_path)
    cipher = SecretCipher(SecretCipher.generate_key())
    with pytest.raises(NodeNotFoundError):
        DiagnosticService(db_path, cipher, xray_runner=FakeXrayRunner()).diagnose_node(999)

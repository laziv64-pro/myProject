import pytest
from fastapi import HTTPException
from starlette.requests import Request

from vpn_analyzer.api import app as api_module
from vpn_analyzer.services.factory import database_path_from_url


def _request(client_host="127.0.0.1"):
    return Request({
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/nodes/1/diagnostics",
        "raw_path": b"/nodes/1/diagnostics",
        "query_string": b"",
        "headers": [],
        "client": (client_host, 50000),
        "server": ("127.0.0.1", 8765),
    })


def test_diagnostic_api_rejects_non_loopback_before_auth():
    with pytest.raises(HTTPException) as exc:
        api_module.diagnose_node(1, _request("198.51.100.10"), "Bearer token")
    assert exc.value.status_code == 403


def test_diagnostic_api_disabled_without_token(monkeypatch):
    class SettingsWithoutToken:
        api_token = None

    monkeypatch.setattr(api_module, "Settings", SettingsWithoutToken)
    with pytest.raises(HTTPException) as exc:
        api_module.diagnose_node(1, _request(), None)
    assert exc.value.status_code == 503


def test_diagnostic_api_requires_valid_bearer_token(monkeypatch):
    class FakeSecret:
        def get_secret_value(self):
            return "test-api-token"

    class SettingsWithToken:
        api_token = FakeSecret()

    monkeypatch.setattr(api_module, "Settings", SettingsWithToken)
    with pytest.raises(HTTPException) as exc:
        api_module.diagnose_node(1, _request(), "Bearer wrong-token")
    assert exc.value.status_code == 401


def test_diagnostic_api_returns_safe_result(monkeypatch):
    class FakeSecret:
        def get_secret_value(self):
            return "test-api-token"

    class SettingsWithToken:
        api_token = FakeSecret()

    class FakeResult:
        def to_dict(self):
            return {
                "node_id": 1,
                "state": "passed",
                "endpoint": "vless://node.example:443",
            }

    class FakeService:
        def diagnose_node(self, node_id):
            assert node_id == 1
            return FakeResult()

    monkeypatch.setattr(api_module, "Settings", SettingsWithToken)
    monkeypatch.setattr(
        api_module, "create_diagnostic_service", lambda settings: FakeService()
    )
    result = api_module.diagnose_node(
        1, _request(), "Bearer test-api-token"
    )
    assert result["state"] == "passed"
    assert "credential" not in result


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("sqlite:///./data/state.sqlite3", "./data/state.sqlite3"),
        ("sqlite:////var/lib/vpn-analyzer/state.sqlite3", "/var/lib/vpn-analyzer/state.sqlite3"),
        ("sqlite:///:memory:", ":memory:"),
    ],
)
def test_database_path_from_url(url, expected):
    assert database_path_from_url(url) == expected


def test_database_path_rejects_other_backends():
    with pytest.raises(ValueError):
        database_path_from_url("postgresql://localhost/db")

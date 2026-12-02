import base64
import socket
import threading

import pytest

from vpn_analyzer.domain.models import Protocol
from vpn_analyzer.ingestion.uri_parser import parse_node_uri
from vpn_analyzer.runners import xray
from vpn_analyzer.runners.xray import (
    ProcessLimits, XrayRunError, _open_socks_tunnel, _probe_target,
    _public_ip, _read_http_status, _safe_host, build_xray_config,
    resolve_public_host,
)


def test_build_vless_tls_config():
    node = parse_node_uri(
        "vless://custom-user@example.net:443?type=tcp&security=tls&sni=cdn.example.org&fp=chrome"
    )
    config = build_xray_config(node, 23001, server_address="203.0.113.9")
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "vless"
    assert outbound["settings"]["address"] == "203.0.113.9"
    assert outbound["settings"]["id"] == "custom-user"
    assert outbound["streamSettings"]["tlsSettings"]["serverName"] == "cdn.example.org"
    assert outbound["streamSettings"]["tlsSettings"]["allowInsecure"] is False
    assert config["inbounds"][0]["listen"] == "127.0.0.1"


def test_local_socks_requires_random_credentials():
    node = parse_node_uri("trojan://secret@example.net:443")
    config = build_xray_config(node, 23009, server_address="203.0.113.21")
    settings = config["inbounds"][0]["settings"]
    assert config["inbounds"][0]["listen"] == "127.0.0.1"
    assert settings["auth"] == "password"
    assert len(settings["users"]) == 1
    assert settings["accounts"][0]["user"]
    assert settings["accounts"][0]["pass"]
    assert settings["udp"] is False


def test_build_trojan_defaults_to_verified_tls():
    node = parse_node_uri("trojan://secret@example.net:443")
    config = build_xray_config(node, 23002, server_address="203.0.113.10")
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "trojan"
    assert outbound["settings"]["password"] == "secret"
    assert outbound["streamSettings"]["security"] == "tls"
    assert outbound["streamSettings"]["tlsSettings"]["allowInsecure"] is False


def test_build_websocket_transport():
    node = parse_node_uri(
        "vless://id@example.net:443?type=ws&security=tls&host=cdn.example.org&path=%2Fedge"
    )
    config = build_xray_config(node, 23003, server_address="203.0.113.11")
    stream = config["outbounds"][0]["streamSettings"]
    assert stream["method"] == "websocket"
    assert stream["wsSettings"] == {
        "path": "/edge", "headers": {"Host": "cdn.example.org"}
    }


def test_build_grpc_transport():
    node = parse_node_uri(
        "trojan://secret@example.net:443?type=grpc&security=tls&serviceName=private-api&mode=multi"
    )
    config = build_xray_config(node, 23004, server_address="203.0.113.12")
    assert config["outbounds"][0]["streamSettings"]["grpcSettings"] == {
        "serviceName": "private-api", "multiMode": True
    }


def test_build_reality_transport():
    key = base64.urlsafe_b64encode(b"x" * 32).decode().rstrip("=")
    node = parse_node_uri(
        "vless://custom@example.net:443?type=tcp&security=reality&sni=example.org"
        f"&pbk={key}&sid=0123456789abcdef&fp=chrome&flow=xtls-rprx-vision"
    )
    stream = build_xray_config(node, 23005, server_address="203.0.113.13")[
        "outbounds"
    ][0]["streamSettings"]
    assert stream["security"] == "reality"
    assert stream["realitySettings"]["password"] == key
    assert stream["realitySettings"]["shortId"] == "0123456789abcdef"
    assert "publicKey" not in stream["realitySettings"]


@pytest.mark.parametrize("uri", [
    "vless://id@example.net:443",
    "vless://id@example.net:443?security=none",
    "trojan://pw@example.net:443?security=none",
    "vless://id@example.net:443?security=reality&type=ws&pbk=invalid",
    "vless://id@example.net:443?security=tls&type=quic",
    "trojan://pw@example.net:443?security=tls&unknown=value",
    "trojan://pw@example.net:443?security=tls&flow=xtls-rprx-vision",
])
def test_rejects_unsafe_or_unsupported_configs(uri):
    with pytest.raises(XrayRunError):
        build_xray_config(parse_node_uri(uri), 23006, server_address="203.0.113.14")


def test_hysteria2_is_not_sent_to_xray():
    node = parse_node_uri("hy2://password@example.net:443")
    with pytest.raises(XrayRunError, match="VLESS and Trojan"):
        build_xray_config(node, 23007, server_address="203.0.113.15")


def test_supported_vision_udp443_flow():
    node = parse_node_uri(
        "vless://custom@example.net:443?security=tls&flow=xtls-rprx-vision-udp443"
    )
    config = build_xray_config(node, 23008, server_address="203.0.113.20")
    assert config["outbounds"][0]["settings"]["flow"] == "xtls-rprx-vision-udp443"


def test_private_addresses_are_rejected():
    with pytest.raises(XrayRunError):
        resolve_public_host("127.0.0.1", 443)
    with pytest.raises(XrayRunError):
        _public_ip("10.0.0.1")


def test_host_normalization_and_validation():
    assert _safe_host("EXAMPLE.NET.", field_name="host") == "example.net"
    with pytest.raises(XrayRunError):
        _safe_host("example.net/path", field_name="host")


def test_process_limits_are_bounded():
    assert ProcessLimits().memory_limit_mb == 768
    with pytest.raises(ValueError):
        ProcessLimits(memory_limit_mb=64)


def test_socks5_connect_handshake():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received = {}

    def recv_exact(connection, length):
        data = bytearray()
        while len(data) < length:
            data.extend(connection.recv(length - len(data)))
        return bytes(data)

    def server():
        connection, _ = listener.accept()
        with connection:
            received["greeting"] = recv_exact(connection, 3)
            connection.sendall(b"\x05\x02")
            auth_version = recv_exact(connection, 1)
            user_length = recv_exact(connection, 1)[0]
            username = recv_exact(connection, user_length)
            password_length = recv_exact(connection, 1)[0]
            password = recv_exact(connection, password_length)
            received["auth"] = (auth_version, username, password)
            connection.sendall(b"\x01\x00")
            received["request"] = recv_exact(connection, 10)
            connection.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    tunnel = _open_socks_tunnel(port, "1.1.1.1", 443, 2, ("testuser", "testpass"))
    tunnel.close()
    thread.join(timeout=2)
    listener.close()
    assert received["greeting"] == b"\x05\x01\x02"
    assert received["auth"] == (b"\x01", b"testuser", b"testpass")
    assert received["request"][:4] == b"\x05\x01\x00\x01"



def test_public_resolver_rejects_mixed_public_and_private_answers(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]

    monkeypatch.setattr(xray.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(XrayRunError):
        resolve_public_host("mixed.example", 443)


def test_probe_target_requires_https_and_public_target(monkeypatch):
    monkeypatch.setattr(xray, "resolve_public_host", lambda host, port: "1.1.1.1")
    target = _probe_target("https://example.com/check?q=one")
    assert target.address == "1.1.1.1"
    assert target.request_target == "/check?q=one"
    with pytest.raises(XrayRunError, match="probe_url_not_allowed"):
        _probe_target("http://example.com/")
    with pytest.raises(XrayRunError, match="probe_url_not_allowed"):
        _probe_target("https://user:password@example.com/")


def test_http_status_parser_is_bounded_and_strict():
    class FakeTLS:
        def __init__(self, data):
            self.data = data

        def recv(self, length):
            part, self.data = self.data[:length], self.data[length:]
            return part

    assert _read_http_status(FakeTLS(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")) == 204
    with pytest.raises(XrayRunError, match="http_response_invalid"):
        _read_http_status(FakeTLS(b"malformed response\r\n\r\n"))

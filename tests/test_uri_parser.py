import pytest

from vpn_analyzer.domain.models import Protocol
from vpn_analyzer.ingestion.uri_parser import NodeParseError, parse_node_uri


def test_parse_vless_uri():
    node = parse_node_uri("vless://uuid-123@example.net:443?type=tcp#node-one")
    assert node.protocol is Protocol.VLESS
    assert node.host == "example.net"
    assert node.port == 443
    assert node.credential == "uuid-123"
    assert node.name == "node-one"


def test_parse_trojan_uri():
    node = parse_node_uri("trojan://secret@example.net:8443#edge")
    assert node.protocol is Protocol.TROJAN
    assert node.credential == "secret"


def test_parse_hy2_alias():
    node = parse_node_uri("hy2://password@example.net:443")
    assert node.protocol is Protocol.HYSTERIA2


def test_ipv6_endpoint_is_bracketed():
    node = parse_node_uri("vless://id@[2001:db8::1]:443")
    assert node.host == "2001:db8::1"
    assert node.safe_endpoint == "vless://[2001:db8::1]:443"


def test_hostname_is_normalized():
    node = parse_node_uri("trojan://secret@EXAMPLE.NET.:443")
    assert node.host == "example.net"


@pytest.mark.parametrize("uri", [
    "ss://secret@example.net:443",
    "vless://id@example.net",
    "vless://id@example.net:0",
    "vless://id@example.net:65536",
    "vless://@example.net:443",
    "vless://id@example.net:443?type=tcp&type=ws",
    "vless://id@bad_host:443",
    "vless://id@127.0.0.1:99999",
    "vless://id:password@example.net:443",
])
def test_reject_invalid_or_unsupported_uri(uri):
    with pytest.raises(NodeParseError):
        parse_node_uri(uri)


def test_credentials_are_not_in_repr():
    node = parse_node_uri("trojan://do-not-log@example.net:443")
    assert "do-not-log" not in repr(node)

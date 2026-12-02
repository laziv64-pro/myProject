"""Strict parser for supported subscription URI schemes."""

from urllib.parse import parse_qsl, unquote, urlsplit

from vpn_analyzer.domain.models import Node, Protocol

SUPPORTED = {
    "vless": Protocol.VLESS,
    "trojan": Protocol.TROJAN,
    "hysteria2": Protocol.HYSTERIA2,
    "hy2": Protocol.HYSTERIA2,
}


class NodeParseError(ValueError):
    """Raised when a supported URI is malformed."""


def parse_node_uri(value: str) -> Node:
    raw = value.strip()
    try:
        parts = urlsplit(raw)
        protocol = SUPPORTED.get(parts.scheme.lower())
        if protocol is None:
            raise NodeParseError("unsupported scheme")
        if not parts.hostname or parts.port is None:
            raise NodeParseError("host and port are required")
        if not 1 <= parts.port <= 65535:
            raise NodeParseError("port out of range")
        credential = unquote(parts.username or "")
        if protocol is Protocol.TROJAN or protocol is Protocol.HYSTERIA2:
            credential = unquote(parts.username or "")
        if not credential:
            raise NodeParseError("credential is required")
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        name = unquote(parts.fragment) if parts.fragment else ""
        return Node(protocol, parts.hostname, parts.port, credential, name, params)
    except (ValueError, UnicodeError) as exc:
        if isinstance(exc, NodeParseError):
            raise
        raise NodeParseError("malformed node URI") from None

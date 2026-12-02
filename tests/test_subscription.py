import base64

import pytest

from vpn_analyzer.ingestion.subscription import decode_subscription, parse_subscription


def test_decode_plain_text():
    assert decode_subscription(b"vless://id@host:443") == "vless://id@host:443"


def test_decode_base64():
    raw = b"trojan://pass@host:443"
    assert decode_subscription(base64.b64encode(raw)) == raw.decode()


def test_filter_unsupported_schemes():
    nodes, skipped = parse_subscription(
        "vless://id@host:443\nss://pass@host:443\nhy2://pass@host:443"
    )
    assert len(nodes) == 2
    assert skipped == 1


def test_size_limit():
    with pytest.raises(ValueError):
        decode_subscription(b"x" * (2 * 1024 * 1024 + 1))

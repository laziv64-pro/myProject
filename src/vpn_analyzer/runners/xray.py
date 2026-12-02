"""Hardened Xray-core runner for VLESS and Trojan.

Process hardening is not a full OS sandbox. Deploy under a dedicated,
unprivileged system account with filesystem and egress restrictions.
"""
from __future__ import annotations

import base64
import sys
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from vpn_analyzer.domain.models import Node, Protocol


class XrayRunError(RuntimeError):
    """Safe-to-display runner or probe error."""


class XrayPolicyError(XrayRunError):
    """Configuration or destination rejected by the runner safety policy."""


@dataclass(frozen=True, slots=True)
class ProcessLimits:
    memory_limit_mb: int = 768
    cpu_seconds: int = 60
    open_files: int = 128
    file_size_mb: int = 2

    def __post_init__(self) -> None:
        if not 128 <= self.memory_limit_mb <= 2048:
            raise ValueError("memory_limit_mb must be between 128 and 2048")
        if not 1 <= self.cpu_seconds <= 300:
            raise ValueError("cpu_seconds must be between 1 and 300")
        if not 16 <= self.open_files <= 512:
            raise ValueError("open_files must be between 16 and 512")
        if not 1 <= self.file_size_mb <= 16:
            raise ValueError("file_size_mb must be between 1 and 16")


@dataclass(frozen=True, slots=True)
class XrayProbeResult:
    tunnel_handshake_ok: bool
    tls_handshake_ok: bool
    http_ok: bool
    http_status: int | None
    latency_ms: float | None
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class _ProbeTarget:
    hostname: str
    address: str
    port: int
    request_target: str
    host_header: str


_ALLOWED_PARAMS = {
    "type", "security", "sni", "fp", "pbk", "sid", "spx", "flow",
    "host", "path", "serviceName", "service_name", "mode", "alpn",
    "headerType", "encryption", "allowInsecure",
}
_FINGERPRINT = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_ALPN = re.compile(r"^[A-Za-z0-9._/-]{1,32}$")


def _error(message: str) -> XrayPolicyError:
    return XrayPolicyError(message)


def _safe_host(value: str, *, field_name: str) -> str:
    if not value or any(ord(ch) < 33 or ord(ch) == 127 for ch in value):
        raise _error(f"invalid {field_name}")
    if any(ch in value for ch in "/\\\\@?#%"):
        raise _error(f"invalid {field_name}")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        try:
            host = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise _error(f"invalid {field_name}") from None
        if not host or len(host) > 253:
            raise _error(f"invalid {field_name}")
        for label in host.split("."):
            if (not label or len(label) > 63 or label.startswith("-")
                    or label.endswith("-")
                    or not re.fullmatch(r"[a-z0-9-]+", label)):
                raise _error(f"invalid {field_name}")
        return host


def _public_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise _error("invalid resolved address") from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if not address.is_global:
        raise _error("destination did not resolve exclusively to public IP addresses")
    return address


def resolve_public_host(host: str, port: int) -> str:
    """Resolve a host, reject any non-public answer and return a pinned IP."""
    normalized = _safe_host(host, field_name="host")
    if not 1 <= port <= 65535:
        raise _error("invalid destination port")
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if literal is not None:
        return str(_public_ip(str(literal)))
    try:
        records = socket.getaddrinfo(
            normalized, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except OSError:
        raise _error("destination DNS resolution failed") from None
    addresses: list[str] = []
    for record in records:
        candidate = str(record[4][0]).split("%", 1)[0]
        public = str(_public_ip(candidate))
        if public not in addresses:
            addresses.append(public)
    if not addresses:
        raise _error("destination has no usable public address")
    return addresses[0]


def _validate_path(value: str) -> str:
    if len(value) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise _error("invalid transport path")
    if not value.startswith("/"):
        raise _error("transport path must start with '/'")
    return value


def _credential(node: Node) -> str:
    secret = node.credential
    if not isinstance(secret, str) or not secret:
        raise _error("node credential is missing")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in secret):
        raise _error("node credential contains control characters")
    if node.protocol is Protocol.VLESS and len(secret.encode("utf-8")) > 30:
        import uuid
        try:
            uuid.UUID(secret)
        except (ValueError, AttributeError):
            raise _error("VLESS ID must be a UUID or a custom value shorter than 30 bytes") from None
    if node.protocol is Protocol.TROJAN and len(secret.encode("utf-8")) > 512:
        raise _error("Trojan password is too long")
    return secret


def build_xray_config(
    node: Node,
    socks_port: int,
    *,
    server_address: str | None = None,
    socks_credentials: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Build a one-node client config; caller must pin DNS before real launch."""
    if node.protocol not in {Protocol.VLESS, Protocol.TROJAN}:
        raise _error("Xray runner supports VLESS and Trojan only")
    if not 1 <= socks_port <= 65535:
        raise _error("invalid local SOCKS port")
    if not 1 <= node.port <= 65535:
        raise _error("invalid node port")
    secret = _credential(node)
    params = dict(node.parameters or {})
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in params.items()):
        raise _error("invalid URI parameters")
    unknown = set(params) - _ALLOWED_PARAMS
    if unknown:
        raise _error("unsupported URI parameters: " + ", ".join(sorted(unknown)))

    address = _safe_host(server_address or node.host, field_name="server address")
    credentials = socks_credentials or (
        secrets.token_urlsafe(18), secrets.token_urlsafe(32)
    )
    if (
        len(credentials) != 2
        or not all(isinstance(item, str) and item.isascii() and 1 <= len(item) <= 255
                   and all(32 <= ord(char) <= 126 for char in item) for item in credentials)
    ):
        raise _error("invalid local SOCKS credentials")
    if "allowInsecure" in params and params["allowInsecure"].lower() not in {"0", "false", "no"}:
        raise _error("insecure TLS certificate verification is forbidden")
    type_value = params.get("type", "tcp").lower()
    networks = {
        "tcp": "raw", "raw": "raw", "ws": "websocket", "websocket": "websocket",
        "grpc": "grpc", "httpupgrade": "httpupgrade",
    }
    network = networks.get(type_value)
    if network is None:
        raise _error("unsupported Xray transport")
    if "headerType" in params and network != "raw":
        raise _error("headerType is only valid with raw TCP transport")
    if params.get("headerType", "none").lower() != "none":
        raise _error("legacy TCP header obfuscation is not supported")

    # Trojan URIs conventionally imply TLS; VLESS must declare TLS/REALITY.
    security = params.get(
        "security", "tls" if node.protocol is Protocol.TROJAN else "none"
    ).lower()
    if security not in {"tls", "reality"}:
        raise _error("unencrypted public VLESS/Trojan connections are not allowed")
    if security == "reality" and network not in {"raw", "grpc"}:
        raise _error("REALITY is supported here only with TCP or gRPC")

    sni = params.get("sni", "")
    sni = _safe_host(sni, field_name="SNI") if sni else ""
    if not sni:
        try:
            ipaddress.ip_address(node.host)
        except ValueError:
            sni = _safe_host(node.host, field_name="SNI")

    fingerprint = params.get("fp", "")
    if fingerprint and (
        not _FINGERPRINT.fullmatch(fingerprint)
        or fingerprint.lower() not in {
            "chrome", "firefox", "safari", "ios", "android", "edge",
            "360", "qq", "random", "randomized",
        }
    ):
        raise _error("unsupported TLS fingerprint")
    alpn: list[str] = []
    if "alpn" in params:
        alpn = [part.strip() for part in params["alpn"].split(",")]
        if not alpn or any(not _ALPN.fullmatch(part) for part in alpn):
            raise _error("invalid ALPN list")
        if security != "tls":
            raise _error("ALPN is accepted only with TLS")

    flow = params.get("flow", "")
    if flow and (
        node.protocol is not Protocol.VLESS
        or flow not in {"xtls-rprx-vision", "xtls-rprx-vision-udp443"}
        or network != "raw"
    ):
        raise _error("unsupported proxy flow")

    if node.protocol is Protocol.VLESS:
        if params.get("encryption", "none") != "none":
            raise _error("VLESS Encryption modes other than 'none' are not supported")
        protocol_name = "vless"
        outbound_settings: dict[str, Any] = {
            "address": address,
            "port": node.port,
            "id": secret,
            "encryption": "none",
        }
        if flow:
            outbound_settings["flow"] = flow
    else:
        if flow or "encryption" in params:
            raise _error("VLESS-only parameters were supplied for Trojan")
        protocol_name = "trojan"
        outbound_settings = {
            "address": address,
            "port": node.port,
            "password": secret,
        }

    stream: dict[str, Any] = {"method": network, "security": security}
    if security == "tls":
        tls: dict[str, Any] = {"allowInsecure": False}
        if sni:
            tls["serverName"] = sni
        if fingerprint:
            tls["fingerprint"] = fingerprint
        if alpn:
            tls["alpn"] = alpn
        stream["tlsSettings"] = tls
    else:
        if not sni:
            try:
                ipaddress.ip_address(node.host)
            except ValueError:
                sni = _safe_host(node.host, field_name="SNI")
            else:
                raise _error("REALITY requires an explicit SNI for IP-literal nodes")
        public_key = params.get("pbk", "")
        if not public_key:
            raise _error("REALITY public key (pbk) is required")
        if not fingerprint:
            raise _error("REALITY fingerprint (fp) is required")
        if fingerprint.lower() not in {"chrome", "firefox", "safari"}:
            raise _error("REALITY fingerprint must be chrome, firefox or safari")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}=?", public_key):
            raise _error("invalid REALITY public key")
        try:
            decoded = base64.urlsafe_b64decode(public_key + "=" * (-len(public_key) % 4))
        except (ValueError, TypeError):
            raise _error("invalid REALITY public key") from None
        if len(decoded) != 32:
            raise _error("REALITY public key must decode to 32 bytes")
        short_id = params.get("sid", "")
        if (len(short_id) > 16 or len(short_id) % 2
                or not re.fullmatch(r"[0-9a-fA-F]*", short_id)):
            raise _error("REALITY short ID must be up to 16 hexadecimal characters")
        reality: dict[str, Any] = {
            "serverName": sni or node.host,
            "password": public_key,
            "shortId": short_id,
        }
        if fingerprint:
            reality["fingerprint"] = fingerprint
        if params.get("spx"):
            reality["spiderX"] = _validate_path(params["spx"])
        stream["realitySettings"] = reality

    transport_keys = {"host", "path", "serviceName", "service_name", "mode"}
    allowed_transport_keys = (
        {"host", "path"} if network in {"websocket", "httpupgrade"}
        else {"path", "serviceName", "service_name", "mode"} if network == "grpc"
        else set()
    )
    if set(params) & (transport_keys - allowed_transport_keys):
        raise _error("transport-specific parameters do not match the selected transport")
    if security != "reality" and ({"pbk", "sid", "spx"} & set(params)):
        raise _error("REALITY-only parameters were supplied for another security mode")
    host_header = params.get("host", "")
    if host_header:
        host_header = _safe_host(host_header, field_name="transport host")
    elif network in {"websocket", "httpupgrade"}:
        host_header = _safe_host(node.host, field_name="transport host")
    path = params.get("path", "")

    if network in {"websocket", "httpupgrade"}:
        path = _validate_path(path or "/")
        if network == "websocket":
            ws: dict[str, Any] = {"path": path}
            if host_header:
                ws["headers"] = {"Host": host_header}
            stream["wsSettings"] = ws
        else:
            upgrade: dict[str, Any] = {"path": path}
            if host_header:
                upgrade["host"] = host_header
            stream["httpupgradeSettings"] = upgrade
    elif network == "grpc":
        service = (
            params.get("serviceName") or params.get("service_name")
            or path.lstrip("/")
        )
        if len(service) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in service) or service.startswith("/"):
            raise _error("invalid gRPC service name")
        mode = params.get("mode", "gun").lower()
        if mode not in {"gun", "multi"}:
            raise _error("unsupported gRPC mode")
        stream["grpcSettings"] = {
            "serviceName": service,
            "multiMode": mode == "multi",
        }
    elif path or host_header or "mode" in params or "serviceName" in params or "service_name" in params:
        raise _error("transport-specific parameters do not match the selected transport")

    if security == "tls" and "fp" in params and not fingerprint:
        raise _error("invalid TLS fingerprint")
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "analyzer-socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "users": [{"user": credentials[0], "pass": credentials[1]}],
                "udp": False,
                "ip": "127.0.0.1",
            },
            "sniffing": {"enabled": False},
        }],
        "outbounds": [{
            "tag": "analyzer-proxy",
            "protocol": protocol_name,
            "settings": outbound_settings,
            "streamSettings": stream,
        }],
    }


_CHILD_LAUNCHER = r"""
import ctypes
import os
import resource
import sys

memory_mb, cpu_seconds, open_files, file_size_mb, binary, mode, config = sys.argv[1:]
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CPU, (int(cpu_seconds), int(cpu_seconds) + 2))
resource.setrlimit(resource.RLIMIT_NOFILE, (int(open_files), int(open_files)))
resource.setrlimit(resource.RLIMIT_FSIZE, (
    int(file_size_mb) * 1024 * 1024, int(file_size_mb) * 1024 * 1024
))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
    raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
home = os.path.dirname(config)
env = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": home,
    "TMPDIR": home,
    "LANG": "C",
    "LC_ALL": "C",
    "GOMEMLIMIT": str(memory_mb) + "MiB",
    "GOMAXPROCS": "1",
}
args = [binary, "run"]
if mode == "test":
    args.append("-test")
args.extend(["-c", config])
os.execve(binary, args, env)
"""


def _launcher_command(
    binary: str, config_path: Path, temp_dir: str, limits: ProcessLimits, *, test: bool
) -> list[str]:
    return [
        sys.executable, "-I", "-c", _CHILD_LAUNCHER,
        str(limits.memory_limit_mb), str(limits.cpu_seconds),
        str(limits.open_files), str(limits.file_size_mb),
        binary, "test" if test else "run", str(config_path),
    ]


def _safe_environment(temp_dir: str) -> dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": temp_dir,
        "TMPDIR": temp_dir,
        "LANG": "C",
        "LC_ALL": "C",
    }


def _validate_binary(path: str) -> str:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise _error("Xray binary path must be absolute")
    try:
        binary = candidate.resolve(strict=True)
        info = binary.stat()
    except OSError:
        raise _error("Xray binary was not found") from None
    if not stat.S_ISREG(info.st_mode) or not os.access(binary, os.X_OK):
        raise _error("Xray binary is not an executable regular file")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID):
        raise _error("Xray binary has unsafe write or privilege bits")
    if info.st_uid not in {0, os.geteuid()}:
        raise _error("Xray binary has an untrusted owner")
    return str(binary)


def _reserve_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise OSError("connection closed")
        chunks.extend(part)
    return bytes(chunks)


def _socks_greeting(sock: socket.socket, credentials: tuple[str, str]) -> None:
    username, password = (item.encode("ascii") for item in credentials)
    sock.sendall(b"\x05\x01\x02")
    if _recv_exact(sock, 2) != b"\x05\x02":
        raise XrayRunError("local SOCKS listener rejected authentication method")
    sock.sendall(
        b"\x01" + bytes([len(username)]) + username
        + bytes([len(password)]) + password
    )
    if _recv_exact(sock, 2) != b"\x01\x00":
        raise XrayRunError("local SOCKS authentication failed")


def _wait_for_socks(
    process: subprocess.Popen[bytes],
    port: int,
    credentials: tuple[str, str],
    timeout: float,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise XrayRunError("Xray exited during startup")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25) as sock:
                sock.settimeout(0.5)
                _socks_greeting(sock, credentials)
                return
        except (OSError, XrayRunError):
            time.sleep(0.05)
    raise XrayRunError("Xray SOCKS listener did not become ready")


def _probe_target(url: str) -> _ProbeTarget:
    if (
        not isinstance(url, str)
        or not url
        or len(url) > 4096
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in url)
    ):
        raise XrayRunError("probe_url_invalid")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port if parsed.port is not None else 443
    except ValueError:
        raise XrayRunError("probe_url_invalid") from None
    if (parsed.scheme.lower() != "https" or not hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or port != 443):
        raise XrayRunError("probe_url_not_allowed")
    hostname = _safe_host(hostname, field_name="probe host")
    address = resolve_public_host(hostname, port)
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="?/%:@!$&'()*+,;=-._~")
    request_target = path + (f"?{query}" if query else "")
    host_header = f"[{hostname}]" if ":" in hostname else hostname
    return _ProbeTarget(hostname, address, port, request_target, host_header)


def _open_socks_tunnel(
    proxy_port: int,
    target_ip: str,
    target_port: int,
    timeout: float,
    credentials: tuple[str, str],
) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        _socks_greeting(sock, credentials)
        address = ipaddress.ip_address(target_ip)
        if isinstance(address, ipaddress.IPv4Address):
            address_field = b"\x01" + address.packed
        else:
            address_field = b"\x04" + address.packed
        sock.sendall(b"\x05\x01\x00" + address_field + target_port.to_bytes(2, "big"))
        response = _recv_exact(sock, 4)
        if response[0] != 5 or response[2] != 0:
            raise XrayRunError("socks_protocol_error")
        if response[1] != 0:
            raise XrayRunError("proxy_tunnel_rejected")
        if response[3] == 1:
            _recv_exact(sock, 4)
        elif response[3] == 4:
            _recv_exact(sock, 16)
        elif response[3] == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        else:
            raise XrayRunError("socks_protocol_error")
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _read_http_status(sock: ssl.SSLSocket, max_bytes: int = 16384) -> int:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) >= max_bytes:
            raise XrayRunError("http_headers_too_large")
        block = sock.recv(min(4096, max_bytes - len(data)))
        if not block:
            raise XrayRunError("http_response_incomplete")
        data.extend(block)
    first_line = bytes(data).split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: .*)?", first_line)
    if not match:
        raise XrayRunError("http_response_invalid")
    return int(match.group(1))


class XraySession:
    """One short-lived Xray process and its private configuration directory."""

    def __init__(self, node: Node, binary_path: str, startup_timeout: float,
                 limits: ProcessLimits) -> None:
        self.node = node
        self.binary_path = binary_path
        self.startup_timeout = startup_timeout
        self.limits = limits
        self.socks_port: int | None = None
        self.server_ip_family: str | None = None
        self._socks_credentials = (
            secrets.token_urlsafe(18), secrets.token_urlsafe(32)
        )
        self._temp: tempfile.TemporaryDirectory[str] | None = None
        self._process: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "XraySession":
        if sys.platform != "linux" or os.name != "posix" or not hasattr(os, "geteuid"):
            raise XrayRunError("Xray runner requires Linux")
        if os.geteuid() == 0:
            raise XrayRunError("Xray must never be started as root")
        binary = _validate_binary(self.binary_path)
        pinned = resolve_public_host(self.node.host, self.node.port)
        self.server_ip_family = (
            "ipv6" if ipaddress.ip_address(pinned).version == 6 else "ipv4"
        )
        self.socks_port = _reserve_local_port()
        config = build_xray_config(
            self.node,
            self.socks_port,
            server_address=pinned,
            socks_credentials=self._socks_credentials,
        )
        self._temp = tempfile.TemporaryDirectory(prefix="vpn-analyzer-xray-")
        temp_dir = self._temp.name
        os.chmod(temp_dir, 0o700)
        config_path = Path(temp_dir) / "config.json"
        encoded = json.dumps(config, ensure_ascii=True, separators=(",", ":")).encode()
        if len(encoded) > 64 * 1024:
            self._cleanup()
            raise XrayRunError("generated Xray config exceeds the size limit")
        try:
            fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as config_file:
                config_file.write(encoded)
                config_file.flush()
                os.fsync(config_file.fileno())
        except OSError:
            self._cleanup()
            raise XrayRunError("could not write temporary Xray config") from None

        env = _safe_environment(temp_dir)
        try:
            checked = subprocess.run(
                _launcher_command(binary, config_path, temp_dir, self.limits, test=True),
                cwd=temp_dir, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, timeout=self.startup_timeout, check=False,
            )
        except subprocess.TimeoutExpired:
            self._cleanup()
            raise XrayRunError("Xray configuration validation timed out") from None
        except OSError:
            self._cleanup()
            raise XrayRunError("Xray configuration validation could not start") from None
        if checked.returncode != 0:
            self._cleanup()
            raise XrayRunError("Xray rejected the generated configuration")

        try:
            self._process = subprocess.Popen(
                _launcher_command(binary, config_path, temp_dir, self.limits, test=False),
                cwd=temp_dir, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True,
            )
            _wait_for_socks(
                self._process, self.socks_port, self._socks_credentials,
                self.startup_timeout,
            )
        except (OSError, subprocess.SubprocessError, XrayRunError):
            self.stop()
            self._cleanup()
            raise XrayRunError("Xray failed to start its local SOCKS listener") from None
        return self

    def probe(self, url: str, *, timeout: float = 12.0) -> XrayProbeResult:
        """Run SOCKS CONNECT, verified TLS and GET over the local tunnel."""
        if (self.socks_port is None or self._process is None
                or self._process.poll() is not None):
            raise XrayRunError("Xray session is not running")
        if not 1 <= timeout <= 60:
            raise ValueError("probe timeout must be between 1 and 60 seconds")
        started = time.monotonic()
        try:
            target = _probe_target(url)
            raw = _open_socks_tunnel(
                self.socks_port, target.address, target.port, timeout,
                self._socks_credentials,
            )
        except XrayPolicyError:
            return XrayProbeResult(
                False, False, False, None, None, "probe_policy_blocked"
            )
        except XrayRunError:
            return XrayProbeResult(
                False, False, False, None, None, "probe_precondition_failed"
            )
        except (OSError, socket.timeout):
            return XrayProbeResult(False, False, False, None, None, "proxy_connect_failed")

        tunnel_ok = True
        tls_ok = False
        try:
            context = ssl.create_default_context()
            # Passing an IP literal as server_hostname suppresses SNI but
            # retains certificate IP-SAN verification in Python's TLS stack.
            server_name = target.hostname
            with raw:
                with context.wrap_socket(raw, server_hostname=server_name) as tls:
                    tls_ok = True
                    tls.settimeout(timeout)
                    request = (
                        f"GET {target.request_target} HTTP/1.1\r\n"
                        f"Host: {target.host_header}\r\n"
                        "User-Agent: VPN-Subscription-Analyzer/0.1\r\n"
                        "Accept: */*\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    tls.sendall(request)
                    status = _read_http_status(tls)
            latency = round((time.monotonic() - started) * 1000, 2)
            ok = 200 <= status < 300
            return XrayProbeResult(tunnel_ok, tls_ok, ok, status, latency,
                                   None if ok else "http_status_not_2xx")
        except ssl.SSLCertVerificationError:
            code = "tls_certificate_invalid"
        except ssl.SSLError:
            code = "tls_handshake_failed"
        except socket.timeout:
            code = "probe_timeout"
        except (OSError, XrayRunError):
            code = "http_probe_failed"
        return XrayProbeResult(
            tunnel_ok, tls_ok, False, None,
            round((time.monotonic() - started) * 1000, 2), code,
        )

    def stop(self) -> None:
        process = self._process
        self._process = None
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def _cleanup(self) -> None:
        if self._temp is not None:
            self._temp.cleanup()
            self._temp = None

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.stop()
        self._cleanup()


class XrayCoreRunner:
    """Factory for temporary, unprivileged Xray sessions."""

    def __init__(self, binary_path: str = "/usr/local/bin/xray", *,
                 startup_timeout: float = 8.0,
                 limits: ProcessLimits | None = None) -> None:
        if not 1 <= startup_timeout <= 60:
            raise ValueError("startup_timeout must be between 1 and 60 seconds")
        self.binary_path = binary_path
        self.startup_timeout = startup_timeout
        self.limits = limits or ProcessLimits()

    def session(self, node: Node) -> XraySession:
        return XraySession(node, self.binary_path, self.startup_timeout, self.limits)

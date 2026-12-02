"""Domain types; credentials are excluded from repr output."""
from dataclasses import dataclass, field
from enum import StrEnum


class Protocol(StrEnum):
    VLESS = "vless"
    TROJAN = "trojan"
    HYSTERIA2 = "hysteria2"


@dataclass(frozen=True, slots=True)
class Node:
    protocol: Protocol
    host: str
    port: int
    credential: str = field(repr=False)
    name: str = ""
    parameters: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def safe_endpoint(self) -> str:
        """Return a credential-free endpoint, correctly formatting IPv6 literals."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.protocol.value}://{host}:{self.port}"

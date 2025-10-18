# network_tool/packet.py
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any
import time

@dataclass
class Packet:
    src_ip: Optional[str]
    dst_ip: Optional[str]
    proto: str                 # e.g., "ARP_REQUEST", "ARP_REPLY", "OSPF_HELLO", "IP"
    size_bytes: int = 64       # packet size in bytes (for MTU checks)
    payload: Optional[Dict[str, Any]] = None
    ts: float = None           # timestamp

    def __post_init__(self):
        if self.ts is None:
            self.ts = time.time()

    def to_dict(self):
        return asdict(self)

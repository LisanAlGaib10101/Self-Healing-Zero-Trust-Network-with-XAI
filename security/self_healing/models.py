from dataclasses import dataclass
from typing import Optional

@dataclass
class MitigationAction:
    timestamp: float
    datapath_id: int
    eth_src: str
    eth_dst: str
    ipv4_src: Optional[str]
    ipv4_dst: Optional[str]
    ip_proto: Optional[int]
    tcp_src: Optional[int]
    tcp_dst: Optional[int]
    udp_src: Optional[int]
    udp_dst: Optional[int]
    risk_score: float
    priority: int
    hard_timeout: int
    action: str
    reason: str
    status: str  # "APPLIED", "IGNORED_DUPLICATE", "REJECTED_INCOMPLETE", "DRY_RUN"

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "datapath_id": self.datapath_id,
            "eth_src": self.eth_src,
            "eth_dst": self.eth_dst,
            "ipv4_src": self.ipv4_src,
            "ipv4_dst": self.ipv4_dst,
            "ip_proto": self.ip_proto,
            "tcp_src": self.tcp_src,
            "tcp_dst": self.tcp_dst,
            "udp_src": self.udp_src,
            "udp_dst": self.udp_dst,
            "risk_score": self.risk_score,
            "priority": self.priority,
            "hard_timeout": self.hard_timeout,
            "action": self.action,
            "reason": self.reason,
            "status": self.status
        }

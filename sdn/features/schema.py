from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any


@dataclass
class FlowFeatureRecord:
    """
    A typed representation of a network flow feature record.
    Matches the schema extracted from OpenFlow statistics.
    """
    timestamp: float
    dpid: int
    in_port: int
    eth_src: str
    eth_dst: str
    
    # Layer 3/4
    ipv4_src: Optional[str] = None
    ipv4_dst: Optional[str] = None
    ip_proto: Optional[int] = None
    tcp_src: Optional[int] = None
    tcp_dst: Optional[int] = None
    udp_src: Optional[int] = None
    udp_dst: Optional[int] = None
    
    # Statistics
    duration_sec: float = 0.0
    packet_count: int = 0
    byte_count: int = 0
    
    # Derived Features
    packet_rate: float = 0.0
    byte_rate: float = 0.0
    avg_packet_size: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert the record to a Python dictionary."""
        return asdict(self)

    def to_numpy(self) -> list:
        """
        Convert numerical features to a list vector for AI inference.
        Categorical fields (MACs, IPs) are excluded or must be pre-encoded.
        """
        return [
            float(self.in_port),
            float(self.ip_proto if self.ip_proto else 0),
            float(self.tcp_src if self.tcp_src else 0),
            float(self.tcp_dst if self.tcp_dst else 0),
            float(self.udp_src if self.udp_src else 0),
            float(self.udp_dst if self.udp_dst else 0),
            float(self.duration_sec),
            float(self.packet_count),
            float(self.byte_count),
            float(self.packet_rate),
            float(self.byte_rate),
            float(self.avg_packet_size)
        ]

    @classmethod
    def get_csv_headers(cls) -> list:
        """Returns the ordered list of field names for CSV export."""
        return list(cls.__dataclass_fields__.keys())

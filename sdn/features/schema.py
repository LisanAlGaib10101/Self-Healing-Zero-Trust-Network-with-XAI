from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any, List, Tuple, ClassVar

import pandas as pd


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

    @property
    def flow_id(self) -> str:
        """Deterministic flow identity string (5-tuple)."""
        src = self.ipv4_src or self.eth_src
        dst = self.ipv4_dst or self.eth_dst
        proto = self.ip_proto or 0
        if proto == 6:
            return f"{src}:{self.tcp_src or 0}->{dst}:{self.tcp_dst or 0}:TCP"
        elif proto == 17:
            return f"{src}:{self.udp_src or 0}->{dst}:{self.udp_dst or 0}:UDP"
        elif proto == 1:
            return f"{src}->{dst}:ICMP"
        return f"{src}->{dst}:{proto}"

    def to_dict(self) -> Dict[str, Any]:
        """Convert the record to a Python dictionary."""
        d = asdict(self)
        d['flow_id'] = self.flow_id
        return d

    def to_numpy(self) -> list:
        """
        [DEPRECATED] Convert numerical features to a list vector.
        Use `to_model_features()` instead for canonical Random Forest feature mapping.
        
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

    # ---- Canonical model feature interface (Phase 1) ----
    # Exact column order the RF model was trained on (CIC-InSDN schema).
    MODEL_FEATURE_NAMES: ClassVar[List[str]] = [
        'Protocol',
        'Flow Duration',
        'Tot Fwd Pkts',
        'TotLen Fwd Pkts',
        'Flow Byts/s',
        'Flow Pkts/s',
        'Fwd Pkt Len Mean',
    ]

    def to_model_features(self) -> Tuple[pd.DataFrame, list]:
        """
        Build the canonical 7-feature vector the trained RF model expects.

        Returns:
            (X_raw, feature_list)
            X_raw : pd.DataFrame with shape (1, 7) and correct column names
            feature_list : plain Python list of the 7 raw values (for logging)

        Unit conversions applied:
            duration_sec → microseconds  (training data is in µs)
        """
        duration_us = self.duration_sec * 1_000_000.0
        feature_vector = [
            float(self.ip_proto if self.ip_proto else 0),
            float(duration_us),
            float(self.packet_count),
            float(self.byte_count),
            float(self.byte_rate),
            float(self.packet_rate),
            float(self.avg_packet_size),
        ]
        X_raw = pd.DataFrame(
            [feature_vector],
            columns=self.MODEL_FEATURE_NAMES,
        )
        return X_raw, feature_vector

    @classmethod
    def get_csv_headers(cls) -> list:
        """Returns the ordered list of field names for CSV export."""
        headers = list(cls.__dataclass_fields__.keys())
        headers.append('flow_id')
        return headers

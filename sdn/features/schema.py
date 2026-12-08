from dataclasses import dataclass, asdict, fields
from typing import Optional, Dict, Any, List, Tuple, ClassVar

import json
from pathlib import Path

import pandas as pd

# 7 per-flow features shared with InSDN (CICFlowMeter names, live units).
INSDN_FEATURES: List[str] = [
    'Protocol',
    'Flow Duration',
    'Tot Fwd Pkts',
    'TotLen Fwd Pkts',
    'Flow Byts/s',
    'Flow Pkts/s',
    'Fwd Pkt Len Mean',
]
# Per-source and direction features computed by the controller (live-trained models only).
HOST_FEATURES: List[str] = ['Src Flow Count', 'Src Dst Port Count', 'Is Reply']
LIVE_FEATURES: List[str] = INSDN_FEATURES + HOST_FEATURES


def load_model_feature_names(models_dir) -> List[str]:
    """Feature list the saved model was trained on (model_metadata.json 'features').

    Falls back to the 7 InSDN features for artifacts saved without a list.
    """
    meta = Path(models_dir) / "model_metadata.json"
    try:
        with open(meta) as f:
            names = json.load(f).get("features")
        if names:
            return list(names)
    except (OSError, ValueError):
        pass
    return list(INSDN_FEATURES)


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

    # Per-source context for the poll this record was taken in, computed by the
    # stats monitor over every flow from the same ipv4_src that had new packets
    # in the same poll. A single flow cannot tell one small packet apart from one
    # packet of a flood; these two numbers can (a flood is many flows from one
    # source, a scan is many destination ports from one source).
    src_flow_count: int = 0
    src_dst_port_count: int = 0
    # 1 if this flow is the reply direction of a connection the other host
    # started (its reverse 5-tuple reached the controller first).
    is_reply: int = 0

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

    # ---- Canonical model feature interface ----
    # The 7 per-flow features shared with the InSDN schema (InSDN-trained models
    # use exactly these, in this order).
    MODEL_FEATURE_NAMES: ClassVar[List[str]] = list(INSDN_FEATURES)

    def feature_values(self) -> Dict[str, float]:
        """All model features this record can provide, keyed by training column name.

        Unit conversion: duration_sec -> microseconds (InSDN 'Flow Duration' unit).
        """
        return {
            'Protocol': float(self.ip_proto if self.ip_proto else 0),
            'Flow Duration': float(self.duration_sec * 1_000_000.0),
            'Tot Fwd Pkts': float(self.packet_count),
            'TotLen Fwd Pkts': float(self.byte_count),
            'Flow Byts/s': float(self.byte_rate),
            'Flow Pkts/s': float(self.packet_rate),
            'Fwd Pkt Len Mean': float(self.avg_packet_size),
            'Src Flow Count': float(self.src_flow_count),
            'Src Dst Port Count': float(self.src_dst_port_count),
            'Is Reply': float(self.is_reply),
        }

    def to_model_features(self, feature_names: Optional[List[str]] = None) -> Tuple[pd.DataFrame, list]:
        """
        Build the feature vector for a trained model.

        feature_names: the model's training columns, in order (from
        model_metadata.json). Defaults to the 7 InSDN features.

        Returns (X_raw, feature_list): a 1-row DataFrame with the model's
        column names, and the same values as a plain list.
        """
        names = list(feature_names) if feature_names else self.MODEL_FEATURE_NAMES
        values = self.feature_values()
        missing = [n for n in names if n not in values]
        if missing:
            raise KeyError(f"Record cannot provide model features: {missing}")
        feature_vector = [values[n] for n in names]
        X_raw = pd.DataFrame([feature_vector], columns=names)
        return X_raw, feature_vector

    @classmethod
    def get_csv_headers(cls) -> list:
        """Returns the ordered list of field names for CSV export."""
        # dataclasses.fields() skips ClassVar entries; __dataclass_fields__ does
        # not, which used to put an empty 'MODEL_FEATURE_NAMES' column in the CSV.
        headers = [f.name for f in fields(cls)]
        headers.append('flow_id')
        return headers

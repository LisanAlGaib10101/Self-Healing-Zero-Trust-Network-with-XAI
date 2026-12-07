from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any

class IngestEvent(BaseModel):
    type: str
    data: Dict[str, Any]

class FlowRecordOut(BaseModel):
    id: int
    timestamp: float
    eth_src: str
    eth_dst: str
    ipv4_src: Optional[str]
    ipv4_dst: Optional[str]
    ip_proto: Optional[int]
    tcp_src: Optional[int]
    tcp_dst: Optional[int]
    udp_src: Optional[int]
    udp_dst: Optional[int]
    packet_count: int
    byte_count: int
    duration_sec: float
    flow_id: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

class SecurityEventOut(BaseModel):
    id: int
    timestamp: float
    eth_src: str
    eth_dst: str
    ipv4_src: Optional[str] = None
    ipv4_dst: Optional[str] = None
    ip_proto: Optional[int] = None
    flow_id: Optional[str] = None
    ai_probability: float
    context_risk: float
    historical_risk: float
    final_risk_score: float
    trust_state: str
    action: str
    shap_explanation: Optional[Dict[str, Any]] = None
    model_config = ConfigDict(from_attributes=True)

class MitigationOut(BaseModel):
    id: int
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
    status: str
    evidence: Optional[Dict[str, Any]] = None
    timeline: Optional[List[Dict[str, Any]]] = None
    detector: Optional[str] = None
    model_config = ConfigDict(from_attributes=True)

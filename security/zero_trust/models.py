from dataclasses import dataclass
from typing import Optional, Dict
from enum import Enum

class TrustState(str, Enum):
    TRUSTED = "TRUSTED"
    MONITOR = "MONITOR"
    BLOCKED = "BLOCKED"

class Action(str, Enum):
    ALLOW = "ALLOW"
    LOG = "LOG"
    BLOCK = "BLOCK"

class LifecycleState(str, Enum):
    """
    Continuous per-endpoint trust lifecycle maintained by StateManager.

    This is layered *around* the RiskEngine: TrustState is the per-decision
    output of the (unchanged) scoring model, while LifecycleState is the
    endpoint's state over time, driven by successive decisions, self-healing
    mitigations and observed enforcement on the switch.
    """
    UNKNOWN = "UNKNOWN"  # initial state of a new endpoint; must earn trust
    TRUSTED = "TRUSTED"
    MONITORING = "MONITORING"
    BLOCKED = "BLOCKED"
    RECOVERY_MONITORING = "RECOVERY_MONITORING"
    RECOVERED = "RECOVERED"

@dataclass
class SecurityDecision:
    timestamp: float
    eth_src: str
    eth_dst: str
    ai_probability: float
    context_risk: float
    historical_risk: float
    final_risk_score: float
    trust_state: TrustState
    action: Action
    ipv4_src: Optional[str] = None
    ipv4_dst: Optional[str] = None
    ip_proto: Optional[int] = None
    flow_id: Optional[str] = None
    shap_explanation: Optional[Dict] = None
    # Additive, optional lifecycle context (SSE only; not persisted in SQLite)
    lifecycle_state: Optional[str] = None
    previous_lifecycle_state: Optional[str] = None
    clean_streak: Optional[int] = None
    # e.g. "2/3"; only set when block confirmation is active (K > 1) and the score >= block threshold
    block_confirmation: Optional[str] = None

    def to_dict(self):
        d = self._base_dict()
        if self.lifecycle_state is not None:
            d["lifecycle_state"] = self.lifecycle_state
            d["previous_lifecycle_state"] = self.previous_lifecycle_state
            d["clean_streak"] = self.clean_streak
        if self.block_confirmation is not None:
            d["block_confirmation"] = self.block_confirmation
        return d

    def _base_dict(self):
        return {
            "timestamp": self.timestamp,
            "eth_src": self.eth_src,
            "eth_dst": self.eth_dst,
            "ipv4_src": self.ipv4_src,
            "ipv4_dst": self.ipv4_dst,
            "ip_proto": self.ip_proto,
            "flow_id": self.flow_id,
            "ai_probability": self.ai_probability,
            "context_risk": self.context_risk,
            "historical_risk": self.historical_risk,
            "final_risk_score": self.final_risk_score,
            "trust_state": self.trust_state.value,
            "action": self.action.value,
            "shap_explanation": self.shap_explanation
        }

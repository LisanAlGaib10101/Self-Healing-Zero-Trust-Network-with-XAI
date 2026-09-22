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
    shap_explanation: Optional[Dict] = None

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "eth_src": self.eth_src,
            "eth_dst": self.eth_dst,
            "ai_probability": self.ai_probability,
            "context_risk": self.context_risk,
            "historical_risk": self.historical_risk,
            "final_risk_score": self.final_risk_score,
            "trust_state": self.trust_state.value,
            "action": self.action.value,
            "shap_explanation": self.shap_explanation
        }

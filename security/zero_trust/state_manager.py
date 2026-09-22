import time
import math
import logging
from typing import Dict, Tuple

logger = logging.getLogger(__name__)

class StateManager:
    def __init__(self, rate_lambda: float = 0.05, penalty_alpha: float = 0.5, cleanup_timeout_seconds: int = 3600):
        self.rate_lambda = rate_lambda
        self.penalty_alpha = penalty_alpha
        self.cleanup_timeout_seconds = cleanup_timeout_seconds
        
        # Maps eth_src to (historical_risk, last_update_time)
        self._history: Dict[str, Tuple[float, float]] = {}

    def get_context_risk(self, eth_src: str) -> float:
        """
        Determines the contextual risk of an endpoint.
        Under Zero Trust, a new/unknown MAC represents uncertainty, not maliciousness.
        """
        if eth_src not in self._history:
            return 0.5 # Uncertainty penalty
        return 0.0 # Known endpoint, no additional uncertainty

    def get_historical_risk(self, eth_src: str, current_time: float) -> float:
        """
        Calculates the decayed historical risk for an endpoint.
        Uses exponential decay: H(t) = H_prev * exp(-lambda * delta_t)
        """
        if eth_src not in self._history:
            return 0.0
            
        h_prev, last_update = self._history[eth_src]
        delta_t = max(0.0, current_time - last_update)
        
        h_current = h_prev * math.exp(-self.rate_lambda * delta_t)
        return min(1.0, max(0.0, h_current))

    def update_historical_risk(self, eth_src: str, ai_probability: float, current_time: float):
        """
        Updates the historical risk of an endpoint based on the current AI observation.
        If the AI probability indicates malicious behavior (> 0.5), risk increases.
        Otherwise, it just registers the observation to trigger decay from current value.
        """
        h_current = self.get_historical_risk(eth_src, current_time)
        
        if ai_probability > 0.5:
            # Increase risk
            h_new = h_current + self.penalty_alpha * ai_probability
            h_new = min(1.0, max(0.0, h_new))
        else:
            # Benign observation, simply update the time allowing decay to continue naturally from this point
            h_new = h_current
            
        self._history[eth_src] = (h_new, current_time)

    def cleanup_stale_entries(self, current_time: float):
        """
        Removes endpoints that haven't been seen recently to prevent unbounded memory growth.
        """
        stale_keys = [
            mac for mac, (h, last_update) in self._history.items()
            if (current_time - last_update) > self.cleanup_timeout_seconds
        ]
        for mac in stale_keys:
            del self._history[mac]
            logger.debug(f"Removed stale historical entry for {mac}")

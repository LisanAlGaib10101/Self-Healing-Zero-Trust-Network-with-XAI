import time
import logging
import pandas as pd
from typing import Dict, Any, Optional

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import SecurityDecision, TrustState, Action
from security.zero_trust.state_manager import StateManager
from ai.explainability.shap_explainer import ShapExplainer
import yaml
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = str(Path(__file__).resolve().parent.parent.parent / "config" / "config.yaml")

class RiskEngine:
    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH):
        # Load configuration
        self.config = self._load_config(config_path)
        zt_config = self.config.get('security', {}).get('zero_trust', {})
        
        weights = zt_config.get('weights', {})
        self.w_ai = weights.get('ai', 0.60)
        self.w_context = weights.get('context', 0.10)
        self.w_historical = weights.get('historical', 0.30)
        
        # Verify weight normalization
        total_weight = self.w_ai + self.w_context + self.w_historical
        if abs(total_weight - 1.0) > 1e-5:
            logger.warning(f"Zero Trust weights do not sum to 1.0 (Sum: {total_weight}). Normalizing...")
            self.w_ai /= total_weight
            self.w_context /= total_weight
            self.w_historical /= total_weight

        thresholds = zt_config.get('thresholds', {})
        self.t_monitor = thresholds.get('monitor', 40)
        self.t_block = thresholds.get('block', 70)
        
        decay = zt_config.get('decay', {})
        rate_lambda = decay.get('rate_lambda', 0.05)
        penalty_alpha = decay.get('penalty_alpha', 0.5)
        cleanup_timeout = decay.get('cleanup_timeout_seconds', 3600)
        
        self.state_manager = StateManager(
            rate_lambda=rate_lambda, 
            penalty_alpha=penalty_alpha, 
            cleanup_timeout_seconds=cleanup_timeout
        )
        
        # Initialize Explainer (Heavy, load once)
        self.explainer = ShapExplainer()
        
    def _load_config(self, path: str) -> Dict[str, Any]:
        p = Path(path)
        if not p.exists():
            logger.warning(f"Config file not found at {path}, using defaults.")
            return {}
        with open(p, 'r') as f:
            return yaml.safe_load(f)

    def evaluate_flow(self, record: FlowFeatureRecord) -> SecurityDecision:
        """
        Evaluates a single flow against the Zero Trust continuous risk model.
        Returns a SecurityDecision which can be acted upon by Phase 7.
        """
        current_time = time.time()
        
        # 1. Run basic inference without full SHAP extraction first
        # We reuse the SHAP explainer's preprocessor and model for consistency
        # However, we only need predict_proba initially.
        duration_us = record.duration_sec * 1000000.0
        feature_vector = [
            float(record.ip_proto if record.ip_proto else 0),
            float(duration_us),
            float(record.packet_count),
            float(record.byte_count),
            float(record.byte_rate),
            float(record.packet_rate),
            float(record.avg_packet_size)
        ]
        X_raw = pd.DataFrame([feature_vector], columns=[
            'Protocol',
            'Flow Duration',
            'Tot Fwd Pkts',
            'TotLen Fwd Pkts',
            'Flow Byts/s',
            'Flow Pkts/s',
            'Fwd Pkt Len Mean'
        ])
        X_scaled = self.explainer.preprocessor.transform(X_raw)
        
        probabilities = self.explainer.model.predict_proba(X_scaled)[0]
        ai_prob = float(probabilities[1])  # P(Attack)
        
        # 2. Get Contextual & Historical Risk
        eth_src = record.eth_src
        context_risk = self.state_manager.get_context_risk(eth_src)
        historical_risk = self.state_manager.get_historical_risk(eth_src, current_time)
        
        # 3. Calculate Final Risk Score [0, 100]
        final_score = 100.0 * (
            self.w_ai * ai_prob + 
            self.w_context * context_risk + 
            self.w_historical * historical_risk
        )
        final_score = min(100.0, max(0.0, final_score))
        
        # 4. Determine Trust State & Action
        if final_score < self.t_monitor:
            state = TrustState.TRUSTED
            action = Action.ALLOW
        elif final_score < self.t_block:
            state = TrustState.MONITOR
            action = Action.LOG
        else:
            state = TrustState.BLOCKED
            action = Action.BLOCK
            
        # 5. Conditionally Generate SHAP Explanation (Efficiency requirement)
        shap_explanation = None
        if final_score >= self.t_monitor:
            shap_explanation = self.explainer.explain_record(record)
            
        # 6. Update Historical State
        self.state_manager.update_historical_risk(eth_src, ai_prob, current_time)
        
        # Periodic cleanup could be triggered here or in a separate thread
        # We'll trigger it occasionally based on time or a random chance, but for prototype
        # we can just call it (with low overhead if list is small)
        self.state_manager.cleanup_stale_entries(current_time)
        
        decision = SecurityDecision(
            timestamp=current_time,
            eth_src=eth_src,
            eth_dst=record.eth_dst,
            ai_probability=ai_prob,
            context_risk=context_risk,
            historical_risk=historical_risk,
            final_risk_score=final_score,
            trust_state=state,
            action=action,
            shap_explanation=shap_explanation
        )
        
        # 7. Audit Logging
        self._log_decision(decision)
        
        return decision

    def _log_decision(self, decision: SecurityDecision):
        log_msg = (
            f"[ZT-ENGINE] {decision.action.value} | "
            f"Src: {decision.eth_src} -> Dst: {decision.eth_dst} | "
            f"Risk: {decision.final_risk_score:.1f}/100 "
            f"(AI: {decision.ai_probability:.2f}, Ctx: {decision.context_risk:.2f}, Hist: {decision.historical_risk:.2f}) | "
            f"State: {decision.trust_state.value}"
        )
        if decision.shap_explanation:
            top_feat = decision.shap_explanation['top_features'][0]['feature']
            log_msg += f" | Top Feature: {top_feat}"
            
        if decision.action == Action.BLOCK:
            logger.warning(log_msg)
        else:
            logger.info(log_msg)

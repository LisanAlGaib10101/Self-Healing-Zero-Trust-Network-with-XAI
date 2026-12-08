import time
import logging
from typing import Dict, Any, Optional, List, Callable
import pandas as pd

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import SecurityDecision, TrustState, Action
from security.zero_trust.state_manager import StateManager
from ai.explainability.shap_explainer import ShapExplainer
import yaml
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = str(Path(__file__).resolve().parent.parent.parent / "config" / "config.yaml")

class RiskEngine:
    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH, clock=None):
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

        # Block confirmation: require K consecutive high-risk decisions inside a window
        # before a BLOCK is issued. block_confirmations=1 reproduces immediate blocking.
        self.block_confirmations = self._validate_confirmations(
            zt_config.get('block_confirmations', 3))
        self.confirmation_window_seconds = self._validate_window(
            zt_config.get('confirmation_window_seconds', 30))
        # eth_src -> timestamps of the current run of consecutive high-risk decisions (legacy)
        self._high_risk_runs: Dict[str, list] = {}
        # eth_src -> list of (cycle_id, timestamp) for consecutive high-risk cycles
        self._cycle_high_runs: Dict[str, list] = {}
        # eth_src -> {'cycle_id': int, 'had_high': bool}
        self._cycle_last_seen: Dict[str, dict] = {}
        
        decay = zt_config.get('decay', {})
        rate_lambda = decay.get('rate_lambda', 0.05)
        penalty_alpha = decay.get('penalty_alpha', 0.5)
        cleanup_timeout = decay.get('cleanup_timeout_seconds', 3600)
        
        history = zt_config.get('history', {}) or {}
        self.history_mode = history.get('mode', 'ema')
        self.state_manager = StateManager(
            rate_lambda=rate_lambda, 
            penalty_alpha=penalty_alpha, 
            cleanup_timeout_seconds=cleanup_timeout,
            clock=clock,
            history_mode=self.history_mode,
            ema_beta=history.get('ema_beta', 0.5),
            ema_idle_grace_seconds=history.get('idle_grace_seconds', 10.0),
        )

        # Continuous trust lifecycle (layered around the score; does not change it)
        lifecycle = zt_config.get('lifecycle', {}) or {}
        self.state_manager.configure_lifecycle(
            recovery_clean_required=lifecycle.get('recovery_clean_observations', 3),
            recovered_hold_seconds=lifecycle.get('recovered_hold_seconds', 30),
            initial_state=lifecycle.get('initial_state', 'UNKNOWN'),
            warmup_observations=lifecycle.get('warmup_observations', 3),
        )
        
        # Initialize Explainer (Heavy, load once)
        self.explainer = ShapExplainer()

        # Block scope and dry_run from self_healing config
        sh_config = self.config.get('security', {}).get('self_healing', {})
        self.block_scope = sh_config.get('block_scope', 'five_tuple')
        self.dry_run = self._validate_dry_run(sh_config.get('dry_run', False))

        # Startup config log (Step 4 & Step 1)
        win_str = f"{self.confirmation_window_seconds:g}"
        logger.info(
            f"[ZT-CONFIG] block_confirmations={self.block_confirmations} "
            f"confirmation_window_seconds={win_str} "
            f"block_threshold={self.t_block} "
            f"monitor_threshold={self.t_monitor} "
            f"block_scope={self.block_scope} "
            f"history_mode={self.history_mode} "
            f"dry_run={str(self.dry_run).lower()} "
            f"config={config_path}"
        )
        
    @staticmethod
    def _validate_dry_run(value) -> bool:
        if not isinstance(value, bool):
            raise ValueError(f"self_healing.dry_run must be a boolean, got {value!r}")
        return value
        
    @staticmethod
    def _validate_confirmations(value) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"zero_trust.block_confirmations must be an integer >= 1, got {value!r}")
        return value

    @staticmethod
    def _validate_window(value) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ValueError(f"zero_trust.confirmation_window_seconds must be a number > 0, got {value!r}")
        return float(value)

    def _confirm_block(self, eth_src: str, final_score: float, now: float, cycle_id: Optional[int] = None):
        """
        Track consecutive decisions with final_score >= block threshold.
        Returns (confirmed: bool, label: Optional[str]) where label is "n/K".
        A decision below the threshold resets the run; entries older than the
        window are discarded (measured with the injectable clock).
        """
        if cycle_id is None:
            if final_score < self.t_block:
                self._high_risk_runs.pop(eth_src, None)
                return False, None
            run = [t for t in self._high_risk_runs.get(eth_src, [])
                   if now - t <= self.confirmation_window_seconds]
            run.append(now)
            self._high_risk_runs[eth_src] = run
            n, k = len(run), self.block_confirmations
            confirmed = n >= k
            if k > 1:
                if confirmed:
                    logger.warning(f"[ZT-CONFIRM] endpoint {eth_src}: high-risk {n}/{k}, block confirmed")
                else:
                    logger.info(f"[ZT-CONFIRM] endpoint {eth_src}: high-risk {n}/{k}, block pending")
            return confirmed, (f"{n}/{k}" if k > 1 else None)

        # Per-cycle confirmation logic
        last_seen = self._cycle_last_seen.get(eth_src)
        if last_seen is not None and last_seen['cycle_id'] != cycle_id:
            prev_cid = last_seen['cycle_id']
            prev_had_high = last_seen['had_high']
            if not prev_had_high or cycle_id > prev_cid + 1:
                self._cycle_high_runs.pop(eth_src, None)
            self._cycle_last_seen[eth_src] = {'cycle_id': cycle_id, 'had_high': False}
        elif last_seen is None:
            self._cycle_last_seen[eth_src] = {'cycle_id': cycle_id, 'had_high': False}

        if final_score < self.t_block:
            # Lower-scoring flow in the current cycle does NOT reset the count by itself
            return False, None

        # Flow in current cycle is high-risk
        self._cycle_last_seen[eth_src]['had_high'] = True
        run = [(cid, t) for cid, t in self._cycle_high_runs.get(eth_src, [])
               if now - t <= self.confirmation_window_seconds]
        if not any(cid == cycle_id for cid, _ in run):
            run.append((cycle_id, now))
        self._cycle_high_runs[eth_src] = run

        n, k = len(run), self.block_confirmations
        confirmed = n >= k
        if k > 1:
            if confirmed:
                logger.warning(f"[ZT-CONFIRM] endpoint {eth_src}: high-risk cycle {n}/{k}, block confirmed")
            else:
                logger.info(f"[ZT-CONFIRM] endpoint {eth_src}: high-risk cycle {n}/{k}, block pending")
        return confirmed, (f"{n}/{k}" if k > 1 else None)

    def _feature_names(self) -> List[str]:
        """Training columns of the loaded model (7 InSDN or 9 live features)."""
        names = getattr(self.explainer, 'feature_names', None)
        return list(names) if isinstance(names, (list, tuple)) and names else list(FlowFeatureRecord.MODEL_FEATURE_NAMES)

    def _load_config(self, path: str) -> Dict[str, Any]:
        p = Path(path)
        if not p.exists():
            logger.warning(f"Config file not found at {path}, using defaults.")
            return {}
        with open(p, 'r') as f:
            return yaml.safe_load(f)

    def evaluate_flow(self, record: FlowFeatureRecord, cycle_id: Optional[int] = None) -> SecurityDecision:
        """
        Evaluates a single flow against the Zero Trust continuous risk model.
        Returns a SecurityDecision which can be acted upon by Phase 7.
        """
        current_time = self.state_manager.now()
        
        # 1. Run basic inference without full SHAP extraction first
        # We reuse the SHAP explainer's preprocessor and model for consistency
        # However, we only need predict_proba initially.
        X_raw, _ = record.to_model_features(self._feature_names())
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

        # 4b. Block confirmation: an unconfirmed high-risk decision is downgraded to
        # MONITOR/LOG. The underlying final_score is reported unchanged.
        block_confirmation = None
        confirmed, block_confirmation = self._confirm_block(eth_src, final_score, current_time, cycle_id=cycle_id)
        if state == TrustState.BLOCKED and not confirmed:
            state = TrustState.MONITOR
            action = Action.LOG
            
        # 5. Conditionally Generate SHAP Explanation (Efficiency requirement)
        shap_explanation = None
        if final_score >= self.t_monitor:
            shap_explanation = self.explainer.explain_record(record)
            
        # 6. Update Historical State
        self.state_manager.update_historical_risk(eth_src, ai_prob, current_time, cycle_id=cycle_id)
        
        # Periodic cleanup could be triggered here or in a separate thread
        # We'll trigger it occasionally based on time or a random chance, but for prototype
        # we can just call it (with low overhead if list is small)
        self.state_manager.cleanup_stale_entries(current_time)
        
        decision = SecurityDecision(
            timestamp=current_time,
            eth_src=eth_src,
            eth_dst=record.eth_dst,
            ipv4_src=getattr(record, 'ipv4_src', None),
            ipv4_dst=getattr(record, 'ipv4_dst', None),
            ip_proto=getattr(record, 'ip_proto', None),
            flow_id=getattr(record, 'flow_id', None),
            ai_probability=ai_prob,
            context_risk=context_risk,
            historical_risk=historical_risk,
            final_risk_score=final_score,
            trust_state=state,
            action=action,
            shap_explanation=shap_explanation,
            block_confirmation=block_confirmation
        )
        
        # 7. Audit Logging
        self._log_decision(decision)
        
        return decision

    def evaluate_flows_batch(
        self,
        records: List[FlowFeatureRecord],
        cycle_id: Optional[int] = None,
        yield_every: Optional[int] = None,
        yield_fn: Optional[Callable[[], None]] = None,
    ) -> List[SecurityDecision]:
        """
        Evaluates a batch of flows against the Zero Trust continuous risk model.
        Performs batched preprocessor.transform and predict_proba for efficiency.
        Preserves exact per-cycle semantics, decision order, risk formula, and history updates.
        Computes SHAP only for decisions at or above the monitor threshold (batched).
        """
        if not records:
            return []

        # 1. Batch vectorization and inference
        vectors = []
        for r in records:
            _, feat_list = r.to_model_features(self._feature_names())
            vectors.append(feat_list)
        X_raw = pd.DataFrame(vectors, columns=self._feature_names())
        X_scaled = self.explainer.preprocessor.transform(X_raw)
        probabilities = self.explainer.model.predict_proba(X_scaled)

        current_time = self.state_manager.now()
        decisions: List[SecurityDecision] = []
        shap_indices: List[int] = []

        # 2. Sequential decision evaluation to maintain cycle and history semantics
        for i, record in enumerate(records):
            ai_prob = float(probabilities[i][1])
            eth_src = record.eth_src
            context_risk = self.state_manager.get_context_risk(eth_src)
            historical_risk = self.state_manager.get_historical_risk(eth_src, current_time)

            final_score = 100.0 * (
                self.w_ai * ai_prob +
                self.w_context * context_risk +
                self.w_historical * historical_risk
            )
            final_score = min(100.0, max(0.0, final_score))

            if final_score < self.t_monitor:
                state = TrustState.TRUSTED
                action = Action.ALLOW
            elif final_score < self.t_block:
                state = TrustState.MONITOR
                action = Action.LOG
            else:
                state = TrustState.BLOCKED
                action = Action.BLOCK

            confirmed, block_confirmation = self._confirm_block(
                eth_src, final_score, current_time, cycle_id=cycle_id
            )
            if state == TrustState.BLOCKED and not confirmed:
                state = TrustState.MONITOR
                action = Action.LOG

            if final_score >= self.t_monitor:
                shap_indices.append(i)

            self.state_manager.update_historical_risk(
                eth_src, ai_prob, current_time, cycle_id=cycle_id
            )

            decision = SecurityDecision(
                timestamp=current_time,
                eth_src=eth_src,
                eth_dst=record.eth_dst,
                ipv4_src=getattr(record, 'ipv4_src', None),
                ipv4_dst=getattr(record, 'ipv4_dst', None),
                ip_proto=getattr(record, 'ip_proto', None),
                flow_id=getattr(record, 'flow_id', None),
                ai_probability=ai_prob,
                context_risk=context_risk,
                historical_risk=historical_risk,
                final_risk_score=final_score,
                trust_state=state,
                action=action,
                shap_explanation=None,
                block_confirmation=block_confirmation
            )
            decisions.append(decision)

            if yield_fn and yield_every and (i + 1) % yield_every == 0:
                yield_fn()

        # 3. Batched SHAP explanation only for decisions >= t_monitor
        if shap_indices:
            shap_records = [records[idx] for idx in shap_indices]
            shap_X_scaled = X_scaled[shap_indices]
            shap_probs = probabilities[shap_indices]
            shap_explanations = self.explainer.explain_records_batch(
                shap_records, X_scaled=shap_X_scaled, probabilities=shap_probs
            )
            for k, orig_idx in enumerate(shap_indices):
                decisions[orig_idx].shap_explanation = shap_explanations[k]

        # 4. Periodic cleanup and audit logging
        self.state_manager.cleanup_stale_entries(current_time)
        for decision in decisions:
            self._log_decision(decision)

        return decisions

    # ------------------------------------------------------------------
    # Continuous trust lifecycle (delegates to the single StateManager store)
    # ------------------------------------------------------------------
    def update_trust_lifecycle(self, decision: SecurityDecision):
        """
        Advance the endpoint lifecycle with a decision. Returns (snapshot, changed).
        Also stamps additive lifecycle fields onto the decision (lifecycle_state,
        previous_lifecycle_state, clean_streak); the score/TrustState are untouched.
        """
        prior = self.state_manager.get_lifecycle(decision.eth_src)
        snapshot, changed = self.state_manager.observe_decision(
            decision.eth_src, decision.ipv4_src, decision.trust_state,
            decision.final_risk_score, decision.timestamp,
            dry_run=self.dry_run,
        )
        decision.lifecycle_state = snapshot["state"]
        decision.previous_lifecycle_state = prior["state"] if prior else None
        decision.clean_streak = snapshot["clean_observations"]
        return snapshot, changed

    def record_mitigation(self, eth_src: str, ipv4_src: Optional[str], status: str,
                          hard_timeout: float, timestamp: float):
        return self.state_manager.observe_mitigation(eth_src, ipv4_src, status, hard_timeout, timestamp)

    def record_enforcement(self, enforced_ipv4_srcs, now: float):
        return self.state_manager.observe_enforcement(set(enforced_ipv4_srcs), now)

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

import time
import math
import logging
from typing import Dict, Tuple, Optional, List, Set, Callable

from security.zero_trust.models import LifecycleState

logger = logging.getLogger(__name__)

class StateManager:
    HISTORY_MODES = ("accumulate", "ema")

    def __init__(self, rate_lambda: float = 0.05, penalty_alpha: float = 0.5, cleanup_timeout_seconds: int = 3600,
                 clock: Optional[Callable[[], float]] = None,
                 history_mode: str = "accumulate", ema_beta: float = 0.3,
                 ema_idle_grace_seconds: float = 10.0):
        self.rate_lambda = rate_lambda
        self.penalty_alpha = penalty_alpha
        # history_mode:
        #   "accumulate" (legacy): every cycle with AI > 0.5 ADDS penalty_alpha*AI,
        #       capped at 1.0. A host that scores ~0.6-0.8 every poll saturates at
        #       1.0 within ~2 polls, after which risk = 30 + 60*AI.
        #   "ema": H is an exponential moving average of the per-cycle max AI
        #       probability, H <- (1-beta)*H + beta*AI, so it tracks how risky the
        #       host has typically looked instead of how many polls it was seen.
        #   Both decay toward 0 with rate_lambda while the host is idle. In "ema"
        #   mode decay only starts once the host has had no update for
        #   ema_idle_grace_seconds: decaying between consecutive polls as well
        #   capped H well below the AI score (about 0.6 for AI 0.9 with 5 s
        #   polls), so a sustained attacker never reached the block threshold.
        if history_mode not in self.HISTORY_MODES:
            raise ValueError(f"zero_trust.history.mode must be one of {self.HISTORY_MODES}, got {history_mode!r}")
        if not (0.0 < float(ema_beta) <= 1.0):
            raise ValueError(f"zero_trust.history.ema_beta must be in (0, 1], got {ema_beta!r}")
        self.history_mode = history_mode
        self.ema_beta = float(ema_beta)
        if float(ema_idle_grace_seconds) < 0:
            raise ValueError(f"zero_trust.history.idle_grace_seconds must be >= 0, got {ema_idle_grace_seconds!r}")
        self.ema_idle_grace_seconds = float(ema_idle_grace_seconds)
        self.cleanup_timeout_seconds = cleanup_timeout_seconds
        # Injectable time source so tests never need to sleep.
        self._clock: Callable[[], float] = clock or time.time
        
        # Maps eth_src to (historical_risk, last_update_time)
        self._history: Dict[str, Tuple[float, float]] = {}
        # Maps eth_src to per-cycle history increment tracking
        self._cycle_history: Dict[str, dict] = {}

        # Maps eth_src to the endpoint's continuous trust lifecycle record
        self._lifecycle: Dict[str, dict] = {}
        self.configure_lifecycle()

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
        if self.history_mode == "ema":
            # No decay while the host is still being observed every poll.
            delta_t = max(0.0, delta_t - self.ema_idle_grace_seconds)
        
        h_current = h_prev * math.exp(-self.rate_lambda * delta_t)
        return min(1.0, max(0.0, h_current))

    def update_historical_risk(self, eth_src: str, ai_probability: float, current_time: float, cycle_id: Optional[int] = None):
        """
        Updates the historical risk of an endpoint based on the current AI observation.
        If cycle_id is None, legacy per-evaluation behavior is preserved.
        If cycle_id is provided, the history increment for an endpoint in one cycle
        totals penalty_alpha * (maximum AI probability seen in that cycle).
        """
        if self.history_mode == "ema":
            self._update_history_ema(eth_src, ai_probability, current_time, cycle_id)
            return

        if cycle_id is None:
            h_current = self.get_historical_risk(eth_src, current_time)
            if ai_probability > 0.5:
                # Increase risk
                h_new = h_current + self.penalty_alpha * ai_probability
                h_new = min(1.0, max(0.0, h_new))
            else:
                # Benign observation, simply update the time allowing decay to continue naturally from this point
                h_new = h_current
            self._history[eth_src] = (h_new, current_time)
            return

        # Per-cycle tracking
        rec = self._cycle_history.get(eth_src)
        if rec is None or rec['cycle_id'] != cycle_id:
            # New cycle for this endpoint: apply decay from previous update
            h_current = self.get_historical_risk(eth_src, current_time)
            inc = self.penalty_alpha * ai_probability if ai_probability > 0.5 else 0.0
            h_new = min(1.0, max(0.0, h_current + inc))
            self._history[eth_src] = (h_new, current_time)
            self._cycle_history[eth_src] = {
                'cycle_id': cycle_id,
                'applied_increment': inc,
                'max_ai': ai_probability
            }
        else:
            # Same cycle: only apply the difference if this flow has higher AI probability
            if ai_probability > rec['max_ai']:
                target_inc = self.penalty_alpha * ai_probability if ai_probability > 0.5 else 0.0
                diff = target_inc - rec['applied_increment']
                if diff > 0:
                    prev_h, _ = self._history.get(eth_src, (0.0, current_time))
                    h_new = min(1.0, max(0.0, prev_h + diff))
                    self._history[eth_src] = (h_new, current_time)
                    rec['applied_increment'] = target_inc
                rec['max_ai'] = ai_probability

    def _update_history_ema(self, eth_src: str, ai_probability: float, current_time: float,
                            cycle_id: Optional[int]):
        """EMA update. With cycle_id, one update per endpoint per cycle using the
        cycle's maximum AI probability (several flows in one poll count once)."""
        b = self.ema_beta
        if cycle_id is None:
            base = self.get_historical_risk(eth_src, current_time)
            self._history[eth_src] = (min(1.0, max(0.0, (1 - b) * base + b * ai_probability)), current_time)
            return
        rec = self._cycle_history.get(eth_src)
        if rec is None or rec['cycle_id'] != cycle_id:
            base = self.get_historical_risk(eth_src, current_time)
            self._cycle_history[eth_src] = {'cycle_id': cycle_id, 'base': base, 'max_ai': ai_probability,
                                            'applied_increment': 0.0}
            peak = ai_probability
        else:
            if ai_probability <= rec['max_ai']:
                return
            rec['max_ai'] = ai_probability
            base = rec['base']
            peak = ai_probability
        self._history[eth_src] = (min(1.0, max(0.0, (1 - b) * base + b * peak)), current_time)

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
            self._cycle_history.pop(mac, None)
            logger.debug(f"Removed stale historical entry for {mac}")

    # ------------------------------------------------------------------
    # Continuous trust lifecycle
    # ------------------------------------------------------------------
    # The lifecycle is layered around the RiskEngine; it never alters the
    # risk score or the per-decision TrustState.  It is driven by three
    # kinds of observations:
    #   1. RiskEngine decisions for the endpoint's traffic
    #   2. Self-healing mitigation results (DROP rule applied)
    #   3. Enforcement actually observed on the switch (the DROP rule is
    #      present in / has disappeared from the OpenFlow flow-stats reply)
    #
    #   TRUSTED --(risk >= monitor)--> MONITORING --(risk >= block)--> BLOCKED
    #   BLOCKED --(DROP rule applied)--> RECOVERY_MONITORING
    #   RECOVERY_MONITORING --(N consecutive normal decisions observed
    #                          AFTER enforcement ended)--> RECOVERED
    #   RECOVERY_MONITORING --(risk >= block)--> BLOCKED
    #   RECOVERED --(stable for recovered_hold_seconds)--> TRUSTED
    #
    #   UNKNOWN --(warmup_observations consecutive clean decisions)--> TRUSTED
    #   UNKNOWN --(decision >= monitor threshold)--> stays UNKNOWN, clean streak reset
    #   (initial_state: TRUSTED skips UNKNOWN and restores the legacy behaviour)
    #   UNKNOWN is never a blocking condition: it is scored exactly like any
    #   other endpoint, and only a BLOCKED decision moves it to BLOCKED.
    #
    # Elapsed time alone never produces RECOVERED: the DROP rule expiring
    # only ends enforcement; recovery requires observed normal traffic.

    _MAX_TRANSITIONS = 10
    _VALID_INITIAL_STATES = (LifecycleState.UNKNOWN.value, LifecycleState.TRUSTED.value)

    def now(self) -> float:
        return self._clock()

    @staticmethod
    def _require_int(name: str, value, minimum: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ValueError(f"zero_trust.lifecycle.{name} must be an integer >= {minimum}, got {value!r}")
        return value

    def configure_lifecycle(self, recovery_clean_required: int = 3, recovered_hold_seconds: float = 30.0,
                            initial_state: str = "UNKNOWN", warmup_observations: int = 3):
        """Validate and apply lifecycle settings. Raises ValueError on invalid input."""
        recovery = self._require_int("recovery_clean_observations", recovery_clean_required, 1)
        warmup = self._require_int("warmup_observations", warmup_observations, 1)
        if (isinstance(recovered_hold_seconds, bool)
                or not isinstance(recovered_hold_seconds, (int, float))
                or recovered_hold_seconds < 0):
            raise ValueError(
                f"zero_trust.lifecycle.recovered_hold_seconds must be a number >= 0, got {recovered_hold_seconds!r}")
        init = str(initial_state).strip().upper() if isinstance(initial_state, str) else None
        if init not in self._VALID_INITIAL_STATES:
            raise ValueError(
                f"zero_trust.lifecycle.initial_state must be one of {list(self._VALID_INITIAL_STATES)}, "
                f"got {initial_state!r}")
        self.recovery_clean_required = recovery
        self.recovered_hold_seconds = float(recovered_hold_seconds)
        self.initial_lifecycle_state = LifecycleState(init)
        self.warmup_observations = warmup

    def _lc_store(self) -> Dict[str, dict]:
        if not hasattr(self, '_lifecycle'):
            self._lifecycle = {}
        if not hasattr(self, 'recovery_clean_required'):
            self.configure_lifecycle()
        return self._lifecycle

    def _lc_entry(self, eth_src: str, ipv4_src: Optional[str], now: float) -> dict:
        store = self._lc_store()
        e = store.get(eth_src)
        if e is None:
            initial = self.initial_lifecycle_state
            e = {
                "eth_src": eth_src,
                "ipv4_src": ipv4_src,
                "state": initial.value,
                "previous_state": None,
                "since": now,
                "reason": "First observation of endpoint",
                "last_decision_state": None,
                "last_risk": None,
                "enforcement_active": False,
                "enforcement_seen": False,
                "enforcement_until": None,
                "clean_observations": 0,
                "clean_required": (self.warmup_observations if initial == LifecycleState.UNKNOWN
                                   else self.recovery_clean_required),
                "updated_at": now,
                "transitions": [],
            }
            store[eth_src] = e
        if ipv4_src and not e.get("ipv4_src"):
            e["ipv4_src"] = ipv4_src
        return e

    def _lc_transition(self, e: dict, new_state: LifecycleState, now: float, reason: str):
        new_val = new_state.value
        if e["state"] == new_val:
            e["reason"] = reason
            return
        e["transitions"].append({"from": e["state"], "to": new_val, "timestamp": now, "reason": reason})
        e["transitions"] = e["transitions"][-self._MAX_TRANSITIONS:]
        logger.info(
            f"[ZT-LIFECYCLE] {e['eth_src']} ({e.get('ipv4_src')}): {e['state']} -> {new_val} | {reason} | "
            f"clean_streak={e['clean_observations']}"
        )
        e["previous_state"] = e["state"]
        e["state"] = new_val
        e["since"] = now
        e["reason"] = reason

    @staticmethod
    def _lc_fingerprint(e: dict) -> tuple:
        return (e["state"], e["enforcement_active"], e["clean_observations"], e.get("ipv4_src"))

    @staticmethod
    def _lc_public(e: dict) -> dict:
        out = dict(e)
        out["transitions"] = list(e["transitions"])
        return out

    def get_lifecycle(self, eth_src: str) -> Optional[dict]:
        e = self._lc_store().get(eth_src)
        return self._lc_public(e) if e else None

    def lifecycle_snapshot(self) -> List[dict]:
        return [self._lc_public(e) for e in self._lc_store().values()]

    def observe_decision(self, eth_src: str, ipv4_src: Optional[str], decision_state: str,
                         risk_score: float, now: float, dry_run: bool = False) -> Tuple[dict, bool]:
        """
        Feed a RiskEngine decision (TRUSTED / MONITOR / BLOCKED) into the lifecycle.
        Returns (lifecycle_snapshot, changed).
        """
        e = self._lc_entry(eth_src, ipv4_src, now)
        before = self._lc_fingerprint(e)
        ds = getattr(decision_state, 'value', decision_state)
        e["last_decision_state"] = ds
        e["last_risk"] = risk_score
        e["updated_at"] = now
        cur = e["state"]

        if dry_run and ds == "BLOCKED":
            e["clean_observations"] = 0
            if cur == LifecycleState.UNKNOWN.value:
                e["reason"] = f"Elevated risk while UNKNOWN (risk {risk_score:.1f}, dry-run); clean streak reset"
            elif cur == LifecycleState.RECOVERY_MONITORING.value:
                e["reason"] = f"Elevated risk during recovery (risk {risk_score:.1f}, dry-run); clean streak reset"
            else:
                self._lc_transition(e, LifecycleState.MONITORING, now,
                                    f"Risk crossed BLOCK threshold ({risk_score:.1f}), dry-run active; held at MONITORING")

        elif ds == "BLOCKED":
            reason = ("Suspicious behaviour reappeared during recovery monitoring"
                      if cur == LifecycleState.RECOVERY_MONITORING.value
                      else "Risk crossed the BLOCK threshold")
            e["clean_observations"] = 0
            self._lc_transition(e, LifecycleState.BLOCKED, now, f"{reason} (risk {risk_score:.1f})")

        else:
            if cur == LifecycleState.BLOCKED.value:
                # Block episode without a confirmed DROP rule (e.g. mitigation
                # rejected/duplicate): start observing the endpoint.
                e["clean_observations"] = 0
                self._lc_transition(e, LifecycleState.RECOVERY_MONITORING, now,
                                    "Post-block observation started")
                cur = e["state"]

            if cur == LifecycleState.RECOVERY_MONITORING.value:
                if ds == "MONITOR":
                    e["clean_observations"] = 0
                    e["reason"] = f"Elevated risk during recovery (risk {risk_score:.1f}); clean streak reset"
                elif e["enforcement_active"]:
                    e["reason"] = "DROP rule still enforced; recovery evidence counted after it ends"
                else:
                    e["clean_observations"] += 1
                    n, req = e["clean_observations"], self.recovery_clean_required
                    if n >= req:
                        self._lc_transition(e, LifecycleState.RECOVERED, now,
                                            f"{n} consecutive normal observations after enforcement ended")
                    else:
                        e["reason"] = f"Normal post-mitigation traffic observed ({n}/{req})"

            elif cur == LifecycleState.RECOVERED.value:
                if ds == "MONITOR":
                    self._lc_transition(e, LifecycleState.MONITORING, now,
                                        f"Risk crossed the MONITOR threshold (risk {risk_score:.1f})")
                elif now - e["since"] >= self.recovered_hold_seconds:
                    self._lc_transition(e, LifecycleState.TRUSTED, now,
                                        f"Stable for {self.recovered_hold_seconds:.0f}s after recovery")

            elif cur == LifecycleState.UNKNOWN.value:
                # Warmup: trust must be earned through consecutive clean decisions.
                # (A MONITOR decision resets the streak; UNKNOWN never blocks by itself.)
                if ds == "MONITOR":
                    e["clean_observations"] = 0
                    e["reason"] = f"Elevated risk while UNKNOWN (risk {risk_score:.1f}); clean streak reset"
                else:
                    e["clean_observations"] += 1
                    n, req = e["clean_observations"], self.warmup_observations
                    if n >= req:
                        self._lc_transition(e, LifecycleState.TRUSTED, now,
                                            f"{n} consecutive clean observations (warmup complete)")
                    else:
                        e["reason"] = f"Warmup clean observation ({n}/{req})"

            else:  # TRUSTED / MONITORING
                if ds == "MONITOR":
                    e["clean_observations"] = 0
                    self._lc_transition(e, LifecycleState.MONITORING, now,
                                        f"Risk crossed the MONITOR threshold (risk {risk_score:.1f})")
                else:
                    self._lc_transition(e, LifecycleState.TRUSTED, now,
                                        f"Risk below MONITOR threshold (risk {risk_score:.1f})")

        return self._lc_public(e), self._lc_fingerprint(e) != before

    def observe_mitigation(self, eth_src: str, ipv4_src: Optional[str], status: str,
                           hard_timeout: float, now: float) -> Tuple[dict, bool]:
        """Feed a self-healing result (APPLIED / IGNORED_DUPLICATE / REJECTED_*) into the lifecycle."""
        e = self._lc_entry(eth_src, ipv4_src, now)
        before = self._lc_fingerprint(e)
        e["updated_at"] = now
        if status in ("APPLIED", "IGNORED_DUPLICATE"):
            if status == "APPLIED":
                until = now + float(hard_timeout or 0)
                e["enforcement_until"] = max(e["enforcement_until"] or 0, until)
                e["enforcement_seen"] = False
            e["enforcement_active"] = True
            e["clean_observations"] = 0
            if e["state"] == LifecycleState.BLOCKED.value:
                self._lc_transition(e, LifecycleState.RECOVERY_MONITORING, now,
                                    "Self-healing DROP rule installed; monitoring endpoint")
        return self._lc_public(e), self._lc_fingerprint(e) != before

    def observe_enforcement(self, enforced_ipv4_srcs: Set[str], now: float, grace_seconds: float = 10.0) -> List[dict]:
        """
        Reconcile lifecycle enforcement flags with the DROP rules actually present
        on the switch (from the flow-stats reply). Returns snapshots that changed.
        """
        changed = []
        for e in self._lc_store().values():
            if not e["enforcement_active"]:
                continue
            before = self._lc_fingerprint(e)
            if e.get("ipv4_src") in enforced_ipv4_srcs:
                e["enforcement_seen"] = True
                continue
            until = e["enforcement_until"] or 0
            # Only conclude the rule is gone once we have seen it on the switch,
            # or well after its hard timeout (covers a missed observation).
            if e["enforcement_seen"] or now >= until + grace_seconds:
                e["enforcement_active"] = False
                e["enforcement_seen"] = False
                e["clean_observations"] = 0
                e["updated_at"] = now
                if e["state"] == LifecycleState.RECOVERY_MONITORING.value:
                    e["reason"] = ("DROP rule no longer present on switch; "
                                   "awaiting normal post-mitigation traffic")
            if self._lc_fingerprint(e) != before:
                changed.append(self._lc_public(e))
        return changed

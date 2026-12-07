"""
Tests for the Zero Trust trust lifecycle (UNKNOWN warmup, recovery, config).

No test sleeps: all time is driven through explicit timestamps / an injected clock.
"""
import unittest
from unittest.mock import MagicMock, patch

from sdn.controller.stats_monitor import StatsMonitor
from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import (
    Action, LifecycleState, SecurityDecision, TrustState,
)
from security.zero_trust.risk_engine import RiskEngine
from security.zero_trust.state_manager import StateManager

MAC = "00:00:00:00:00:01"
IP = "10.0.0.1"


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_sm(**lifecycle):
    clock = FakeClock()
    sm = StateManager(clock=clock)
    sm.configure_lifecycle(**lifecycle)
    return sm, clock


def observe(sm, clock, ds, risk=10.0):
    clock.advance(1)
    snap, _ = sm.observe_decision(MAC, IP, ds, risk, clock())
    return snap


class TestUnknownWarmup(unittest.TestCase):

    def test_new_endpoint_starts_unknown_and_becomes_trusted_after_n_clean(self):
        sm, clock = make_sm(warmup_observations=3)
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "UNKNOWN")
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "UNKNOWN")
        snap = observe(sm, clock, "TRUSTED")
        self.assertEqual(snap["state"], "TRUSTED")
        self.assertEqual(snap["previous_state"], "UNKNOWN")
        self.assertEqual(snap["clean_observations"], 3)

    def test_risky_observation_resets_clean_streak(self):
        sm, clock = make_sm(warmup_observations=3)
        observe(sm, clock, "TRUSTED")
        observe(sm, clock, "TRUSTED")
        snap = observe(sm, clock, "MONITOR", risk=55.0)
        self.assertEqual(snap["state"], "UNKNOWN")
        self.assertEqual(snap["clean_observations"], 0)
        observe(sm, clock, "TRUSTED")
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "UNKNOWN")  # only 2 since reset
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "TRUSTED")

    def test_unknown_alone_never_blocks(self):
        sm, clock = make_sm(warmup_observations=3)
        for _ in range(20):
            snap = observe(sm, clock, "MONITOR", risk=60.0)
            self.assertEqual(snap["state"], "UNKNOWN")
        for _ in range(20):
            snap = observe(sm, clock, "TRUSTED")
        self.assertNotEqual(snap["state"], "BLOCKED")

    def test_unknown_blocked_only_by_blocked_decision(self):
        sm, clock = make_sm()
        snap = observe(sm, clock, "BLOCKED", risk=90.0)
        self.assertEqual(snap["state"], "BLOCKED")

    def test_transitions_are_logged_with_reason_and_streak(self):
        sm, clock = make_sm(warmup_observations=1)
        with self.assertLogs("security.zero_trust.state_manager", level="INFO") as cm:
            observe(sm, clock, "TRUSTED")
        line = cm.output[0]
        self.assertIn(MAC, line)
        self.assertIn("UNKNOWN -> TRUSTED", line)
        self.assertIn("warmup complete", line)
        self.assertIn("clean_streak=1", line)


class TestTrustedAndRecovery(unittest.TestCase):

    def test_trusted_moves_to_monitoring_on_risk(self):
        sm, clock = make_sm(initial_state="TRUSTED")
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "TRUSTED")
        self.assertEqual(observe(sm, clock, "MONITOR", 55.0)["state"], "MONITORING")

    def test_block_cooldown_and_recovery(self):
        sm, clock = make_sm(warmup_observations=1, recovery_clean_required=3, recovered_hold_seconds=30)
        observe(sm, clock, "TRUSTED")  # UNKNOWN -> TRUSTED
        self.assertEqual(observe(sm, clock, "BLOCKED", 90.0)["state"], "BLOCKED")

        # DROP rule installed -> post-block monitoring begins
        clock.advance(1)
        snap, _ = sm.observe_mitigation(MAC, IP, "APPLIED", 60, clock())
        self.assertEqual(snap["state"], "RECOVERY_MONITORING")

        # While the DROP rule is enforced, clean observations do not count.
        for _ in range(5):
            snap = observe(sm, clock, "TRUSTED")
        self.assertEqual(snap["state"], "RECOVERY_MONITORING")
        self.assertEqual(snap["clean_observations"], 0)

        # Rule seen on switch, then gone (cooldown over, no sleeping: explicit time)
        sm.observe_enforcement({IP}, clock())
        clock.advance(61)
        sm.observe_enforcement(set(), clock())

        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "RECOVERY_MONITORING")
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "RECOVERY_MONITORING")
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "RECOVERED")

        # Stable for the hold period -> TRUSTED
        clock.advance(31)
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "TRUSTED")

    def test_monitor_decision_resets_recovery_streak(self):
        sm, clock = make_sm(initial_state="TRUSTED", recovery_clean_required=3)
        observe(sm, clock, "BLOCKED", 90.0)
        sm.observe_mitigation(MAC, IP, "APPLIED", 60, clock())
        sm.observe_enforcement({IP}, clock())
        clock.advance(61)
        sm.observe_enforcement(set(), clock())
        observe(sm, clock, "TRUSTED")
        observe(sm, clock, "TRUSTED")
        snap = observe(sm, clock, "MONITOR", 50.0)
        self.assertEqual(snap["clean_observations"], 0)
        self.assertEqual(snap["state"], "RECOVERY_MONITORING")


class TestLegacyInitialState(unittest.TestCase):

    def test_initial_state_trusted_reproduces_legacy_behaviour(self):
        sm, clock = make_sm(initial_state="TRUSTED")
        snap = observe(sm, clock, "TRUSTED")
        self.assertEqual(snap["state"], "TRUSTED")
        self.assertIsNone(snap["previous_state"])
        self.assertEqual(snap["transitions"], [])
        self.assertEqual(snap["clean_required"], sm.recovery_clean_required)
        # Legacy: a MONITOR decision immediately moves a TRUSTED endpoint to MONITORING
        self.assertEqual(observe(sm, clock, "MONITOR", 55.0)["state"], "MONITORING")
        # ...and a clean decision returns it to TRUSTED (unchanged legacy rule)
        self.assertEqual(observe(sm, clock, "TRUSTED")["state"], "TRUSTED")

    def test_initial_state_is_case_insensitive(self):
        sm, _ = make_sm(initial_state="trusted")
        self.assertEqual(sm.initial_lifecycle_state, LifecycleState.TRUSTED)


class TestConfigValidation(unittest.TestCase):

    def test_invalid_values_rejected(self):
        sm = StateManager()
        bad_kwargs = [
            {"initial_state": "BLOCKED"},
            {"initial_state": "bogus"},
            {"initial_state": None},
            {"warmup_observations": 0},
            {"warmup_observations": -2},
            {"warmup_observations": "3"},
            {"warmup_observations": 2.5},
            {"warmup_observations": True},
            {"recovery_clean_required": 0},
            {"recovered_hold_seconds": -1},
            {"recovered_hold_seconds": "30"},
        ]
        for kwargs in bad_kwargs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError) as ctx:
                    sm.configure_lifecycle(**kwargs)
                self.assertIn("zero_trust.lifecycle", str(ctx.exception))

    def test_invalid_state_is_not_applied(self):
        sm, _ = make_sm(warmup_observations=5)
        with self.assertRaises(ValueError):
            sm.configure_lifecycle(warmup_observations=0)
        self.assertEqual(sm.warmup_observations, 5)

    @patch('security.zero_trust.risk_engine.ShapExplainer')
    @patch('security.zero_trust.risk_engine.RiskEngine._load_config')
    def test_risk_engine_rejects_invalid_config_on_load(self, mock_load, _explainer):
        mock_load.return_value = {
            'security': {'zero_trust': {'lifecycle': {'initial_state': 'MAYBE'}}}
        }
        with self.assertRaises(ValueError):
            RiskEngine()


class TestRiskEngineIntegration(unittest.TestCase):

    def _engine(self, lifecycle, ai_prob_attack=0.1):
        patcher_cfg = patch('security.zero_trust.risk_engine.RiskEngine._load_config')
        patcher_shap = patch('security.zero_trust.risk_engine.ShapExplainer')
        mock_load = patcher_cfg.start()
        mock_cls = patcher_shap.start()
        self.addCleanup(patcher_cfg.stop)
        self.addCleanup(patcher_shap.stop)
        mock_load.return_value = {'security': {'zero_trust': {'lifecycle': lifecycle}}}
        explainer = MagicMock()
        explainer.model.predict_proba.return_value = [[1 - ai_prob_attack, ai_prob_attack]]
        explainer.preprocessor.transform.return_value = [0]
        explainer.explain_record.return_value = {"top_features": [{"feature": "f", "contribution": 0.1}]}
        mock_cls.return_value = explainer
        self.explainer = explainer
        return RiskEngine(clock=FakeClock())

    def _evaluate(self, engine):
        rec = FlowFeatureRecord(0, 0, 0, MAC, "B", 6, 0, 0, 0, 0, 0, 0)
        decision = engine.evaluate_flow(rec)
        engine.update_trust_lifecycle(decision)
        return decision

    def test_decision_carries_additive_lifecycle_fields(self):
        engine = self._engine({'initial_state': 'UNKNOWN', 'warmup_observations': 2})
        d1 = self._evaluate(engine)
        d2 = self._evaluate(engine)
        self.assertEqual(d1.trust_state, TrustState.TRUSTED)  # scored as before
        self.assertEqual(d1.lifecycle_state, "UNKNOWN")
        self.assertIsNone(d1.previous_lifecycle_state)
        self.assertEqual(d1.clean_streak, 1)
        self.assertEqual(d2.lifecycle_state, "TRUSTED")
        self.assertEqual(d2.previous_lifecycle_state, "UNKNOWN")
        payload = d2.to_dict()
        self.assertEqual(payload["trust_state"], "TRUSTED")
        self.assertEqual(payload["lifecycle_state"], "TRUSTED")
        self.assertEqual(payload["previous_lifecycle_state"], "UNKNOWN")
        self.assertEqual(payload["clean_streak"], 2)

    def test_payload_has_no_lifecycle_keys_when_not_stamped(self):
        dec = SecurityDecision(
            timestamp=1.0, eth_src="A", eth_dst="B", ai_probability=0.1, context_risk=0.5,
            historical_risk=0.0, final_risk_score=11.0, trust_state=TrustState.TRUSTED, action=Action.ALLOW,
        )
        d = dec.to_dict()
        for key in ("lifecycle_state", "previous_lifecycle_state", "clean_streak"):
            self.assertNotIn(key, d)

    def test_score_is_independent_of_lifecycle_initial_state(self):
        e_unknown = self._engine({'initial_state': 'UNKNOWN'})
        e_trusted = self._engine({'initial_state': 'TRUSTED'})
        s_unknown = self._evaluate(e_unknown).final_risk_score
        s_trusted = self._evaluate(e_trusted).final_risk_score
        self.assertAlmostEqual(s_unknown, s_trusted)
        self.assertAlmostEqual(s_unknown, 11.0)  # 60*0.1 + 10*0.5 (unchanged formula)

    def test_unknown_endpoint_with_monitor_score_is_not_blocked(self):
        engine = self._engine({'initial_state': 'UNKNOWN'}, ai_prob_attack=0.8)
        decision = self._evaluate(engine)  # 100*(0.6*0.8 + 0.1*0.5) = 53 -> MONITOR
        self.assertEqual(decision.trust_state, TrustState.MONITOR)
        self.assertEqual(decision.action, Action.LOG)
        self.assertEqual(decision.lifecycle_state, "UNKNOWN")

    def test_injected_clock_drives_decision_timestamp(self):
        engine = self._engine({})
        decision = self._evaluate(engine)
        self.assertEqual(decision.timestamp, 1000.0)


class _MockStat:
    def __init__(self, match):
        self.match = match
        self.packet_count = 10
        self.byte_count = 1000
        self.duration_sec = 5
        self.duration_nsec = 0
        self.priority = 1


class TestIcmpDoesNotTouchLifecycle(unittest.TestCase):

    def test_icmp_never_creates_or_changes_trust_state(self):
        import sdn.controller.stats_monitor as sm_mod
        original_spawn = sm_mod.hub.spawn
        sm_mod.hub.spawn = MagicMock()
        try:
            mon = StatsMonitor(MagicMock(), interval=5)
        finally:
            sm_mod.hub.spawn = original_spawn

        mon.event_dispatcher = MagicMock()
        state_manager = StateManager(clock=FakeClock())
        mon.risk_engine = MagicMock()
        mon.risk_engine.state_manager = state_manager

        with patch('sdn.features.extractor.FeatureExtractor.extract_features') as extract, \
                patch('sdn.features.storage.CSVStorage'):
            record = MagicMock()
            record.to_dict.return_value = {}
            record.ipv4_src, record.ipv4_dst, record.ip_proto = IP, "10.0.0.2", 1
            record.eth_src = MAC
            extract.return_value = record

            event = MagicMock()
            event.msg.datapath.id = 1
            event.msg.body = [_MockStat({'ipv4_src': IP, 'ipv4_dst': '10.0.0.2', 'ip_proto': 1})]
            mon.handle_flow_stats_reply(event)

        mon.risk_engine.evaluate_flow.assert_not_called()
        mon.risk_engine.update_trust_lifecycle.assert_not_called()
        self.assertIsNone(state_manager.get_lifecycle(MAC))
        self.assertEqual(state_manager.lifecycle_snapshot(), [])
        # FLOW is still emitted for the dashboard
        mon.event_dispatcher.dispatch.assert_any_call("FLOW", {})


if __name__ == '__main__':
    unittest.main()

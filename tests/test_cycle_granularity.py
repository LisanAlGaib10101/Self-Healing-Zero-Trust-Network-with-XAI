"""
Tests for per-poll cycle granularity, cycle-based confirmation,
per-cycle history tracking, startup config logging, and block_scope options.
"""
import unittest
from unittest.mock import MagicMock, patch
import logging

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import Action, TrustState
from security.zero_trust.risk_engine import RiskEngine
from security.zero_trust.state_manager import StateManager
from security.self_healing.engine import SelfHealingEngine

MAC_A = "00:00:00:00:00:01"
MAC_B = "00:00:00:00:00:02"


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class TestCycleGranularity(unittest.TestCase):

    def make_engine(self, block_scope="five_tuple", **zt_extra):
        cfg_patch = patch('security.zero_trust.risk_engine.RiskEngine._load_config')
        shap_patch = patch('security.zero_trust.risk_engine.ShapExplainer')
        mock_load = cfg_patch.start()
        mock_shap = shap_patch.start()
        self.addCleanup(cfg_patch.stop)
        self.addCleanup(shap_patch.stop)

        zt = {
            'weights': {'ai': 1.0, 'context': 0.0, 'historical': 0.0},
            'block_confirmations': 3,
            'confirmation_window_seconds': 30,
            'thresholds': {'monitor': 40, 'block': 70}
        }
        zt.update(zt_extra)
        mock_load.return_value = {
            'security': {
                'zero_trust': zt,
                'self_healing': {'block_scope': block_scope}
            }
        }
        self.explainer = MagicMock()
        self.explainer.preprocessor.transform.return_value = [0]
        self.explainer.explain_record.return_value = {
            "top_features": [{"feature": "Protocol", "contribution": 0.1}]
        }
        mock_shap.return_value = self.explainer
        self.clock = FakeClock()
        return RiskEngine(clock=self.clock)

    def decide(self, engine, score, cycle_id=None, mac=MAC_A, dt=0.0):
        if dt > 0:
            self.clock.advance(dt)
        p = score / 100.0
        self.explainer.model.predict_proba.return_value = [[1.0 - p, p]]
        rec = FlowFeatureRecord(0, 0, 0, mac, "B", 6, 0, 0, 0, 0, 0, 0)
        rec.ipv4_src = "10.0.0.1"
        rec.ipv4_dst = "10.0.0.2"
        rec.ip_proto = 6
        decision = engine.evaluate_flow(rec, cycle_id=cycle_id)
        engine.update_trust_lifecycle(decision)
        return decision

    def test_observed_173559_replay_three_flows_one_cycle(self):
        """Replay of observed 17:35:59 case: 69.5, 76.9, 77.5 in ONE cycle count as 1/3, not 3/3."""
        engine = self.make_engine(block_confirmations=3)

        d1 = self.decide(engine, 69.5, cycle_id=1)
        self.assertEqual(d1.action, Action.LOG)
        self.assertEqual(d1.trust_state, TrustState.MONITOR)
        self.assertIsNone(d1.block_confirmation)

        d2 = self.decide(engine, 76.9, cycle_id=1)
        self.assertEqual(d2.action, Action.LOG)
        self.assertEqual(d2.trust_state, TrustState.MONITOR)
        self.assertEqual(d2.block_confirmation, "1/3")

        d3 = self.decide(engine, 77.5, cycle_id=1)
        self.assertEqual(d3.action, Action.LOG)
        self.assertEqual(d3.trust_state, TrustState.MONITOR)
        self.assertEqual(d3.block_confirmation, "1/3")

    def test_history_once_per_cycle_max_ai(self):
        """Three flows in cycle 1 add only penalty_alpha x max(ai) to history, not three increments."""
        sm = StateManager(penalty_alpha=0.5, rate_lambda=0.05)
        now = 1000.0

        # Flow 1: AI 0.60 -> increment = 0.5 * 0.60 = 0.30
        sm.update_historical_risk("00:00:00:00:00:01", 0.60, now, cycle_id=1)
        self.assertAlmostEqual(sm.get_historical_risk("00:00:00:00:00:01", now), 0.30, places=5)

        # Flow 2: AI 0.80 -> target = 0.5 * 0.80 = 0.40, diff = 0.10 applied
        sm.update_historical_risk("00:00:00:00:00:01", 0.80, now, cycle_id=1)
        self.assertAlmostEqual(sm.get_historical_risk("00:00:00:00:00:01", now), 0.40, places=5)

        # Flow 3: AI 0.70 -> max is still 0.80, no additional increment
        sm.update_historical_risk("00:00:00:00:00:01", 0.70, now, cycle_id=1)
        self.assertAlmostEqual(sm.get_historical_risk("00:00:00:00:00:01", now), 0.40, places=5)

    def test_three_consecutive_cycles_confirm_block(self):
        """Three consecutive high-risk cycles confirm a BLOCK on the third."""
        engine = self.make_engine(block_confirmations=3)

        d1 = self.decide(engine, 75.0, cycle_id=1, dt=5.0)
        self.assertEqual(d1.block_confirmation, "1/3")
        self.assertEqual(d1.action, Action.LOG)

        d2 = self.decide(engine, 75.0, cycle_id=2, dt=5.0)
        self.assertEqual(d2.block_confirmation, "2/3")
        self.assertEqual(d2.action, Action.LOG)

        d3 = self.decide(engine, 75.0, cycle_id=3, dt=5.0)
        self.assertEqual(d3.block_confirmation, "3/3")
        self.assertEqual(d3.action, Action.BLOCK)
        self.assertEqual(d3.trust_state, TrustState.BLOCKED)

    def test_gap_cycle_resets_count(self):
        """A gap cycle (no high-risk decision or no decisions) resets the count."""
        engine = self.make_engine(block_confirmations=3)

        # Cycle 1: high
        d1 = self.decide(engine, 75.0, cycle_id=1, dt=5.0)
        self.assertEqual(d1.block_confirmation, "1/3")

        # Cycle 2: low only
        d2 = self.decide(engine, 50.0, cycle_id=2, dt=5.0)
        self.assertIsNone(d2.block_confirmation)

        # Cycle 3: high -> should reset and start at 1/3, not 2/3
        d3 = self.decide(engine, 75.0, cycle_id=3, dt=5.0)
        self.assertEqual(d3.block_confirmation, "1/3")
        self.assertEqual(d3.action, Action.LOG)

        # Skipped cycle gap (no flows in cycle 4)
        d5 = self.decide(engine, 75.0, cycle_id=5, dt=10.0)
        self.assertEqual(d5.block_confirmation, "1/3")
        self.assertEqual(d5.action, Action.LOG)

    def test_low_flow_inside_high_cycle_does_not_reset(self):
        """A lower-scoring flow inside a high cycle does not reset the count."""
        engine = self.make_engine(block_confirmations=3)

        # Cycle 1: low flow then high flow
        d1_low = self.decide(engine, 45.0, cycle_id=1)
        self.assertIsNone(d1_low.block_confirmation)
        d1_high = self.decide(engine, 75.0, cycle_id=1)
        self.assertEqual(d1_high.block_confirmation, "1/3")

        # Cycle 2: high flow then low flow
        d2_high = self.decide(engine, 75.0, cycle_id=2, dt=5.0)
        self.assertEqual(d2_high.block_confirmation, "2/3")
        d2_low = self.decide(engine, 45.0, cycle_id=2)
        self.assertIsNone(d2_low.block_confirmation)

        # Cycle 3: high flow -> confirms 3/3 block
        d3 = self.decide(engine, 75.0, cycle_id=3, dt=5.0)
        self.assertEqual(d3.block_confirmation, "3/3")
        self.assertEqual(d3.action, Action.BLOCK)

    def test_legacy_behavior_cycle_id_none(self):
        """cycle_id=None reproduces legacy per-decision behavior."""
        engine = self.make_engine(block_confirmations=3)

        # Three evaluations without cycle_id advance legacy counter
        d1 = self.decide(engine, 75.0, cycle_id=None, dt=1.0)
        self.assertEqual(d1.block_confirmation, "1/3")

        d2 = self.decide(engine, 75.0, cycle_id=None, dt=1.0)
        self.assertEqual(d2.block_confirmation, "2/3")

        d3 = self.decide(engine, 75.0, cycle_id=None, dt=1.0)
        self.assertEqual(d3.block_confirmation, "3/3")
        self.assertEqual(d3.action, Action.BLOCK)

        # Low decision resets legacy counter immediately
        d4 = self.decide(engine, 50.0, cycle_id=None, dt=1.0)
        self.assertIsNone(d4.block_confirmation)

        d5 = self.decide(engine, 75.0, cycle_id=None, dt=1.0)
        self.assertEqual(d5.block_confirmation, "1/3")

    def test_zt_config_log_emitted(self):
        """[ZT-CONFIG] line is emitted with correct values on RiskEngine startup."""
        with self.assertLogs('security.zero_trust.risk_engine', level='INFO') as cm:
            engine = self.make_engine(
                block_scope="five_tuple",
                block_confirmations=3,
                confirmation_window_seconds=30
            )
            zt_logs = [line for line in cm.output if "[ZT-CONFIG]" in line]
            self.assertTrue(len(zt_logs) >= 1)
            msg = zt_logs[0]
            self.assertIn("block_confirmations=3", msg)
            self.assertIn("confirmation_window_seconds=30", msg)
            self.assertIn("block_threshold=70", msg)
            self.assertIn("monitor_threshold=40", msg)
            self.assertIn("block_scope=five_tuple", msg)
            self.assertIn("config=", msg)

    def test_block_scope_five_tuple_vs_src_dst_service(self):
        """block_scope five_tuple vs src_dst_service builds expected match and dedupe behavior."""
        mock_dp = MagicMock()
        mock_dp.id = 1
        mock_parser = MagicMock()
        mock_dp.ofproto_parser = mock_parser

        decision = MagicMock()
        decision.action = Action.BLOCK
        decision.final_risk_score = 90.0

        rec1 = FlowFeatureRecord(0, 0, 0, "A", "B", 6, 0, 0, 0, 0, 0, 0)
        rec1.eth_type = 0x0800
        rec1.ipv4_src = "10.0.0.1"
        rec1.ipv4_dst = "10.0.0.2"
        rec1.ip_proto = 6
        rec1.tcp_src = 45120
        rec1.tcp_dst = 5001

        rec2 = FlowFeatureRecord(0, 0, 0, "A", "B", 6, 0, 0, 0, 0, 0, 0)
        rec2.eth_type = 0x0800
        rec2.ipv4_src = "10.0.0.1"
        rec2.ipv4_dst = "10.0.0.2"
        rec2.ip_proto = 6
        rec2.tcp_src = 45121
        rec2.tcp_dst = 5001

        # 1. five_tuple scope (default)
        with patch('security.self_healing.engine.FlowManager'):
            engine_5t = SelfHealingEngine()
            engine_5t.block_scope = "five_tuple"
            m1 = engine_5t.mitigate(mock_dp, decision, rec1)
            self.assertEqual(m1.status, "APPLIED")
            self.assertEqual(m1.tcp_src, 45120)
            mock_parser.OFPMatch.assert_called_with(
                eth_type=0x0800, ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                ip_proto=6, tcp_src=45120, tcp_dst=5001
            )

            # Different source port creates new mitigation in five_tuple scope
            m2 = engine_5t.mitigate(mock_dp, decision, rec2)
            self.assertEqual(m2.status, "APPLIED")

        # 2. src_dst_service scope
        with patch('security.self_healing.engine.FlowManager'):
            engine_svc = SelfHealingEngine()
            engine_svc.block_scope = "src_dst_service"
            m3 = engine_svc.mitigate(mock_dp, decision, rec1)
            self.assertEqual(m3.status, "APPLIED")
            self.assertIsNone(m3.tcp_src)
            mock_parser.OFPMatch.assert_called_with(
                eth_type=0x0800, ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                ip_proto=6, tcp_dst=5001
            )

            # Different source port is deduplicated in src_dst_service scope
            m4 = engine_svc.mitigate(mock_dp, decision, rec2)
            self.assertEqual(m4.status, "IGNORED_DUPLICATE")

    def test_block_scope_validation(self):
        """Invalid block_scope values raise ValueError."""
        self.assertEqual(SelfHealingEngine._validate_block_scope("five_tuple"), "five_tuple")
        self.assertEqual(SelfHealingEngine._validate_block_scope("src_dst_service"), "src_dst_service")
        with self.assertRaises(ValueError):
            SelfHealingEngine._validate_block_scope("invalid_scope")
        with self.assertRaises(ValueError):
            SelfHealingEngine._validate_block_scope(123)


if __name__ == '__main__':
    unittest.main()

"""
Tests for RiskEngine block confirmation (K consecutive high-risk decisions in a window).

Weights are set to ai=1, context=0, historical=0 so final_risk_score == 100 * P(attack),
which lets each test feed exact scores. No test sleeps; time is driven by an injected clock.
"""
import unittest
from unittest.mock import MagicMock, patch

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import Action, TrustState
from security.zero_trust.risk_engine import RiskEngine

MAC_A = "00:00:00:00:00:01"
MAC_B = "00:00:00:00:00:02"


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class BlockConfirmationBase(unittest.TestCase):

    def make_engine(self, **zt_extra):
        cfg_patch = patch('security.zero_trust.risk_engine.RiskEngine._load_config')
        shap_patch = patch('security.zero_trust.risk_engine.ShapExplainer')
        mock_load = cfg_patch.start()
        mock_shap = shap_patch.start()
        self.addCleanup(cfg_patch.stop)
        self.addCleanup(shap_patch.stop)
        zt = {'weights': {'ai': 1.0, 'context': 0.0, 'historical': 0.0}}
        zt.update(zt_extra)
        mock_load.return_value = {'security': {'zero_trust': zt}}
        self.explainer = MagicMock()
        self.explainer.preprocessor.transform.return_value = [0]
        self.explainer.explain_record.return_value = {"top_features": [{"feature": "Protocol", "contribution": 0.1}]}
        mock_shap.return_value = self.explainer
        self.clock = FakeClock()
        return RiskEngine(clock=self.clock)

    def decide(self, engine, score, mac=MAC_A, dt=5.0):
        """Advance the clock by dt, then evaluate one flow scoring exactly `score`."""
        self.clock.advance(dt)
        p = score / 100.0
        self.explainer.model.predict_proba.return_value = [[1 - p, p]]
        rec = FlowFeatureRecord(0, 0, 0, mac, "B", 6, 0, 0, 0, 0, 0, 0)
        decision = engine.evaluate_flow(rec)
        engine.update_trust_lifecycle(decision)
        return decision


class TestBlockConfirmation(BlockConfirmationBase):

    def test_observed_false_positive_sequence_does_not_block(self):
        engine = self.make_engine(block_confirmations=3, confirmation_window_seconds=30)
        for score in (54.4, 45.3, 67.4, 70.8):
            d = self.decide(engine, score)
            self.assertNotEqual(d.action, Action.BLOCK, f"score {score} must not block")
            self.assertNotEqual(d.trust_state, TrustState.BLOCKED)
        # the lifecycle never reached BLOCKED
        self.assertNotEqual(engine.state_manager.get_lifecycle(MAC_A)["state"], "BLOCKED")

    def test_three_consecutive_high_scores_block_on_third(self):
        engine = self.make_engine(block_confirmations=3, confirmation_window_seconds=30)
        d1 = self.decide(engine, 75.0)
        d2 = self.decide(engine, 80.0)
        for d in (d1, d2):
            self.assertEqual(d.trust_state, TrustState.MONITOR)
            self.assertEqual(d.action, Action.LOG)
            # lifecycle must not be BLOCKED until confirmed
            self.assertNotEqual(d.lifecycle_state, "BLOCKED")
        self.assertEqual(d1.block_confirmation, "1/3")
        self.assertEqual(d2.block_confirmation, "2/3")
        d3 = self.decide(engine, 90.0)
        self.assertEqual(d3.trust_state, TrustState.BLOCKED)
        self.assertEqual(d3.action, Action.BLOCK)
        self.assertEqual(d3.block_confirmation, "3/3")
        self.assertEqual(d3.lifecycle_state, "BLOCKED")

    def test_score_is_reported_unchanged_when_downgraded(self):
        engine = self.make_engine(block_confirmations=3)
        d = self.decide(engine, 85.0)
        self.assertAlmostEqual(d.final_risk_score, 85.0)
        self.assertEqual(d.action, Action.LOG)
        self.assertIn("block_confirmation", d.to_dict())

    def test_pending_is_logged(self):
        engine = self.make_engine(block_confirmations=3)
        with self.assertLogs("security.zero_trust.risk_engine", level="INFO") as cm:
            self.decide(engine, 85.0)
        self.assertTrue(any("[ZT-CONFIRM]" in l and "high-risk 1/3, block pending" in l and MAC_A in l
                            for l in cm.output))

    def test_low_score_between_high_scores_resets_count(self):
        engine = self.make_engine(block_confirmations=3)
        self.decide(engine, 80.0)
        self.decide(engine, 80.0)
        d = self.decide(engine, 60.0)  # below block threshold: reset
        self.assertIsNone(d.block_confirmation)
        d = self.decide(engine, 80.0)
        self.assertEqual(d.block_confirmation, "1/3")
        self.assertEqual(d.action, Action.LOG)
        d = self.decide(engine, 80.0)
        self.assertEqual(d.block_confirmation, "2/3")
        self.assertEqual(d.action, Action.LOG)
        d = self.decide(engine, 80.0)
        self.assertEqual(d.action, Action.BLOCK)

    def test_high_scores_beyond_window_do_not_accumulate(self):
        engine = self.make_engine(block_confirmations=3, confirmation_window_seconds=30)
        for _ in range(6):
            d = self.decide(engine, 90.0, dt=31.0)  # each older than the window
            self.assertEqual(d.block_confirmation, "1/3")
            self.assertEqual(d.action, Action.LOG)

    def test_window_slides_for_sustained_high_risk(self):
        engine = self.make_engine(block_confirmations=3, confirmation_window_seconds=30)
        self.decide(engine, 90.0, dt=10.0)
        self.decide(engine, 90.0, dt=10.0)
        d = self.decide(engine, 90.0, dt=10.0)  # 3 inside 30s (t=10,20,30 -> span 20s)
        self.assertEqual(d.action, Action.BLOCK)

    def test_endpoints_keep_separate_counts(self):
        engine = self.make_engine(block_confirmations=3)
        self.decide(engine, 90.0, mac=MAC_A)
        self.decide(engine, 90.0, mac=MAC_B)
        self.decide(engine, 90.0, mac=MAC_A)
        dB = self.decide(engine, 90.0, mac=MAC_B)
        self.assertEqual(dB.block_confirmation, "2/3")
        self.assertEqual(dB.action, Action.LOG)
        dA = self.decide(engine, 90.0, mac=MAC_A)
        self.assertEqual(dA.block_confirmation, "3/3")
        self.assertEqual(dA.action, Action.BLOCK)
        # B is still pending
        dB = self.decide(engine, 60.0, mac=MAC_B)
        self.assertIsNone(dB.block_confirmation)

    def test_monitor_range_scores_never_count(self):
        engine = self.make_engine(block_confirmations=3)
        for _ in range(10):
            d = self.decide(engine, 69.9)
            self.assertIsNone(d.block_confirmation)
            self.assertEqual(d.action, Action.LOG)


class TestBlockConfirmationLegacy(BlockConfirmationBase):

    def test_k1_blocks_immediately_with_no_extra_payload(self):
        engine = self.make_engine(block_confirmations=1)
        d = self.decide(engine, 70.0)  # exactly the threshold
        self.assertEqual(d.trust_state, TrustState.BLOCKED)
        self.assertEqual(d.action, Action.BLOCK)
        self.assertIsNone(d.block_confirmation)
        self.assertNotIn("block_confirmation", d.to_dict())
        d = self.decide(engine, 69.0)
        self.assertEqual(d.trust_state, TrustState.MONITOR)
        d = self.decide(engine, 99.0)
        self.assertEqual(d.action, Action.BLOCK)

    def test_k1_emits_no_confirm_logs(self):
        engine = self.make_engine(block_confirmations=1)
        with self.assertLogs("security.zero_trust.risk_engine", level="INFO") as cm:
            self.decide(engine, 90.0)
        self.assertFalse(any("[ZT-CONFIRM]" in l for l in cm.output))


class TestBlockConfirmationConfig(BlockConfirmationBase):

    def test_defaults(self):
        engine = self.make_engine()
        self.assertEqual(engine.block_confirmations, 3)
        self.assertEqual(engine.confirmation_window_seconds, 30.0)

    def test_invalid_values_rejected(self):
        for kwargs in (
            {'block_confirmations': 0}, {'block_confirmations': -1}, {'block_confirmations': '3'},
            {'block_confirmations': 2.5}, {'block_confirmations': True},
            {'confirmation_window_seconds': 0}, {'confirmation_window_seconds': -5},
            {'confirmation_window_seconds': '30'}, {'confirmation_window_seconds': None},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError) as ctx:
                    self.make_engine(**kwargs)
                self.assertIn("zero_trust.", str(ctx.exception))


if __name__ == '__main__':
    unittest.main()

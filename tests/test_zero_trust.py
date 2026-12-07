import unittest
import time
from unittest.mock import patch, MagicMock

from security.zero_trust.models import SecurityDecision, TrustState, Action
from security.zero_trust.state_manager import StateManager
from security.zero_trust.risk_engine import RiskEngine
from sdn.features.schema import FlowFeatureRecord

class TestZeroTrustEngine(unittest.TestCase):
    
    def setUp(self):
        # Default StateManager for direct testing
        self.sm = StateManager(rate_lambda=0.05, penalty_alpha=0.5, cleanup_timeout_seconds=3600)
    
    # --- 1. STATE MANAGER TESTS (History, Context, Decay, Bounds) ---

    def test_unknown_endpoint_handling(self):
        # New MAC should have context uncertainty
        ctx_risk = self.sm.get_context_risk("00:00:00:00:00:01")
        self.assertEqual(ctx_risk, 0.5)

    def test_known_endpoint_handling(self):
        # Known MAC avoids the uncertainty penalty
        self.sm.update_historical_risk("00:00:00:00:00:01", 0.1, 100.0)
        ctx_risk = self.sm.get_context_risk("00:00:00:00:00:01")
        self.assertEqual(ctx_risk, 0.0)

    def test_historical_increase(self):
        # AI prob > 0.5 increases historical risk
        self.sm.update_historical_risk("MAC1", 0.8, 100.0)
        h_risk = self.sm.get_historical_risk("MAC1", 100.0)
        # previous (0) + 0.5 * 0.8 = 0.4
        self.assertAlmostEqual(h_risk, 0.4)

    def test_historical_bounds(self):
        # Repeated attacks shouldn't exceed 1.0
        for _ in range(5):
            self.sm.update_historical_risk("MAC1", 0.9, 100.0)
        h_risk = self.sm.get_historical_risk("MAC1", 100.0)
        self.assertEqual(h_risk, 1.0)

    def test_exponential_decay(self):
        # Set initial risk to 1.0
        self.sm._history["MAC1"] = (1.0, 0.0) # at t=0
        # Check at t=10
        # H(10) = 1.0 * exp(-0.05 * 10) = exp(-0.5) ~ 0.6065
        h_risk = self.sm.get_historical_risk("MAC1", 10.0)
        self.assertAlmostEqual(h_risk, 0.60653065971)

    def test_benign_recovery(self):
        self.sm._history["MAC1"] = (1.0, 0.0) # at t=0
        
        # At t=10, a benign observation occurs (prob = 0.2 < 0.5)
        # It shouldn't add penalty, just lock in the decayed risk for future
        self.sm.update_historical_risk("MAC1", 0.2, 10.0)
        
        # The stored risk should now be ~0.6065
        stored_h, stored_t = self.sm._history["MAC1"]
        self.assertAlmostEqual(stored_h, 0.60653065971)
        self.assertEqual(stored_t, 10.0)
        
        # Check further decay at t=20
        # H(20) = 0.6065 * exp(-0.05 * 10) ~ 0.3678
        h_risk_20 = self.sm.get_historical_risk("MAC1", 20.0)
        self.assertAlmostEqual(h_risk_20, 0.36787944117)

    def test_state_cleanup(self):
        self.sm._history["MAC1"] = (0.5, 0.0)
        self.sm._history["MAC2"] = (0.5, 2000.0)
        
        # Cleanup at t=3700. MAC1 (delta 3700 > 3600) should drop. MAC2 stays.
        self.sm.cleanup_stale_entries(3700.0)
        self.assertNotIn("MAC1", self.sm._history)
        self.assertIn("MAC2", self.sm._history)


    # --- 2. RISK ENGINE TESTS (Score Calculation, Thresholds, SHAP) ---
    
    @patch('security.zero_trust.risk_engine.ShapExplainer')
    @patch('security.zero_trust.risk_engine.RiskEngine._load_config')
    def test_score_normalization_and_thresholds(self, mock_load, mock_explainer_cls):
        # Force weights that don't sum to 1 to test normalization
        mock_load.return_value = {
            'security': {'zero_trust': {'weights': {'ai': 60, 'context': 10, 'historical': 30},
                                        'block_confirmations': 1}}
        }
        
        mock_explainer = MagicMock()
        mock_explainer.model.predict_proba.return_value = [[0.9, 0.1]] # Benign prob
        mock_explainer.preprocessor.transform.return_value = [0]
        mock_explainer_cls.return_value = mock_explainer
        
        engine = RiskEngine()
        
        # Verify normalized
        self.assertAlmostEqual(engine.w_ai, 0.6)
        self.assertAlmostEqual(engine.w_context, 0.1)
        self.assertAlmostEqual(engine.w_historical, 0.3)
        
        # Test 1: Benign New MAC -> Trust
        # AI=0.1, Ctx=0.5, Hist=0.0 => 100 * (0.06 + 0.05 + 0) = 11.0
        rec1 = FlowFeatureRecord(0, 0, 0, "MAC_NEW", "B", 6, 0, 0, 0, 0, 0, 0)
        dec1 = engine.evaluate_flow(rec1)
        self.assertAlmostEqual(dec1.final_risk_score, 11.0)
        self.assertEqual(dec1.trust_state, TrustState.TRUSTED)
        self.assertEqual(dec1.action, Action.ALLOW)
        self.assertIsNone(dec1.shap_explanation) # No SHAP below 40
        
        # Test 2: Attack Known MAC -> Block (or Monitor)
        # AI=0.8, Ctx=0.0, Hist=0.0 => 100 * (0.48) = 48.0 (Monitor)
        mock_explainer.model.predict_proba.return_value = [[0.2, 0.8]]
        mock_explainer.explain_record.return_value = {
            "top_features": [{"feature": "mock_feature", "contribution": 0.5}]
        }
        
        rec2 = FlowFeatureRecord(0, 0, 0, "MAC_KNOWN", "B", 6, 0, 0, 0, 0, 0, 0)
        engine.state_manager._history["MAC_KNOWN"] = (0.0, time.time()) # Make known
        dec2 = engine.evaluate_flow(rec2)
        
        self.assertEqual(dec2.trust_state, TrustState.MONITOR)
        self.assertEqual(dec2.action, Action.LOG)
        self.assertIsNotNone(dec2.shap_explanation) # SHAP triggered >= 40
        mock_explainer.explain_record.assert_called_once()
        
        # Test 3: Block Threshold
        # AI=0.9, Ctx=0.5, Hist=1.0 => 100 * (0.54 + 0.05 + 0.3) = 89.0
        mock_explainer.model.predict_proba.return_value = [[0.1, 0.9]]
        rec3 = FlowFeatureRecord(0, 0, 0, "MAC_EVIL", "B", 6, 0, 0, 0, 0, 0, 0)
        engine.state_manager._history["MAC_EVIL"] = (1.0, time.time())
        dec3 = engine.evaluate_flow(rec3)
        
        self.assertEqual(dec3.trust_state, TrustState.BLOCKED)
        self.assertEqual(dec3.action, Action.BLOCK)

    def test_security_decision_serialization(self):
        dec = SecurityDecision(
            timestamp=123.0,
            eth_src="A", eth_dst="B",
            ai_probability=0.8, context_risk=0.5, historical_risk=1.0,
            final_risk_score=85.0, trust_state=TrustState.BLOCKED, action=Action.BLOCK,
            shap_explanation={"some": "data"}
        )
        d = dec.to_dict()
        self.assertEqual(d['eth_src'], "A")
        self.assertEqual(d['trust_state'], "BLOCKED")
        self.assertEqual(d['action'], "BLOCK")
        self.assertEqual(d['shap_explanation'], {"some": "data"})

if __name__ == '__main__':
    unittest.main()

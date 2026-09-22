import unittest
import numpy as np
from unittest.mock import patch, MagicMock
from sdn.features.schema import FlowFeatureRecord
from ai.explainability.shap_explainer import ShapExplainer

class TestShapExplainer(unittest.TestCase):

    @patch('shap.TreeExplainer')
    @patch('joblib.load')
    @patch('ai.training.preprocessor.IntrusionPreprocessor.load')
    @patch('pathlib.Path.exists')
    def test_explainer_initialization(self, mock_exists, mock_prep_load, mock_joblib_load, mock_shap):
        mock_exists.return_value = True
        explainer = ShapExplainer("/fake/path")
        
        mock_prep_load.assert_called_once()
        mock_joblib_load.assert_called_once()
        mock_shap.assert_called_once()
        self.assertIsNotNone(explainer)

    @patch('shap.TreeExplainer')
    @patch('joblib.load')
    @patch('ai.training.preprocessor.IntrusionPreprocessor.load')
    @patch('pathlib.Path.exists')
    def test_explain_record(self, mock_exists, mock_prep_load, mock_joblib_load, mock_shap_cls):
        mock_exists.return_value = True
        
        # Mock preprocessor
        mock_prep = MagicMock()
        mock_prep.transform.return_value = np.array([[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7]])
        mock_prep_load.return_value = mock_prep
        
        # Mock RF model
        mock_rf = MagicMock()
        mock_rf.predict_proba.return_value = np.array([[0.1, 0.9]]) # Attack probability 0.9
        mock_joblib_load.return_value = mock_rf
        
        # Mock SHAP Explainer returning mock SHAP values for class 1 (Attack)
        mock_shap = MagicMock()
        # RandomForest + TreeExplainer usually returns list of arrays
        mock_shap.shap_values.return_value = [
            np.array([[-0.1, -0.2, -0.3, -0.4, -0.5, -0.6, -0.7]]), # Class 0 SHAP
            np.array([[ 0.1,  0.2,  0.3,  0.4,  0.5,  0.6,  0.7]])  # Class 1 SHAP
        ]
        mock_shap_cls.return_value = mock_shap
        
        explainer = ShapExplainer("/fake/path")
        
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1, eth_src="aa", eth_dst="bb",
            ip_proto=6, duration_sec=1.0, packet_count=10, byte_count=1000,
            byte_rate=1000.0, packet_rate=10.0, avg_packet_size=100.0
        )
        
        res = explainer.explain_record(record)
        
        self.assertEqual(res['prediction'], 'attack')
        self.assertEqual(res['confidence'], 0.9)
        self.assertEqual(res['label'], 1)
        
        # Ensure 7 feature contributions were extracted
        self.assertEqual(len(res['feature_contributions']), 7)
        
        # Verify the top feature ranking
        top_feature = res['top_features'][0]
        self.assertEqual(top_feature['feature'], 'Fwd Pkt Len Mean') # since 0.7 is max
        self.assertEqual(top_feature['contribution'], 0.7)
        
        self.assertTrue("most influential feature was 'Fwd Pkt Len Mean'" in res['human_explanation'])

if __name__ == '__main__':
    unittest.main()

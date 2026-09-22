import unittest
import numpy as np
from unittest.mock import patch, MagicMock
from sdn.features.schema import FlowFeatureRecord
from ai.inference.predictor import IntrusionPredictor

class TestIntrusionPredictor(unittest.TestCase):

    @patch('joblib.load')
    @patch('ai.training.preprocessor.IntrusionPreprocessor.load')
    @patch('pathlib.Path.exists')
    def test_predictor_initialization(self, mock_exists, mock_prep_load, mock_joblib_load):
        # Mock that files exist
        mock_exists.return_value = True
        
        predictor = IntrusionPredictor("/fake/path")
        
        mock_prep_load.assert_called_once()
        mock_joblib_load.assert_called_once()
        self.assertIsNotNone(predictor)
        
    @patch('joblib.load')
    @patch('ai.training.preprocessor.IntrusionPreprocessor.load')
    @patch('pathlib.Path.exists')
    def test_prediction_output(self, mock_exists, mock_prep_load, mock_joblib_load):
        mock_exists.return_value = True
        
        # Setup mock preprocessor
        mock_prep = MagicMock()
        mock_prep.transform.return_value = np.array([[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7]])
        mock_prep_load.return_value = mock_prep
        
        # Setup mock model
        mock_model = MagicMock()
        # Mock model returning a probability of 0.85 for class 1 (Attack)
        mock_model.predict_proba.return_value = np.array([[0.15, 0.85]])
        mock_joblib_load.return_value = mock_model
        
        predictor = IntrusionPredictor("/fake/path")
        
        # Create a valid FlowFeatureRecord
        record = FlowFeatureRecord(
            timestamp=123.0,
            dpid=1,
            in_port=2,
            eth_src="00:11:22",
            eth_dst="33:44:55",
            ip_proto=6, # TCP
            duration_sec=2.5,
            packet_count=10,
            byte_count=1000,
            byte_rate=400.0,
            packet_rate=4.0,
            avg_packet_size=100.0
        )
        
        result = predictor.predict(record)
        
        self.assertEqual(result["label"], 1)
        self.assertEqual(result["prediction"], "attack")
        self.assertEqual(result["confidence"], 0.85)
        
        # Verify that duration was scaled to microseconds properly
        # duration_sec * 1e6
        features = result["features"]
        self.assertEqual(features[1], 2500000.0) # Duration in US
        self.assertEqual(features[0], 6.0) # ip_proto
        
    @patch('joblib.load')
    @patch('ai.training.preprocessor.IntrusionPreprocessor.load')
    @patch('pathlib.Path.exists')
    def test_prediction_normal(self, mock_exists, mock_prep_load, mock_joblib_load):
        mock_exists.return_value = True
        mock_prep_load.return_value = MagicMock()
        
        mock_model = MagicMock()
        # Mock model returning a probability of 0.15 for class 1 (Normal)
        mock_model.predict_proba.return_value = np.array([[0.85, 0.15]])
        mock_joblib_load.return_value = mock_model
        
        predictor = IntrusionPredictor("/fake/path")
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1, eth_src="aa", eth_dst="bb"
        )
        
        result = predictor.predict(record)
        
        self.assertEqual(result["label"], 0)
        self.assertEqual(result["prediction"], "normal")
        self.assertEqual(result["confidence"], 0.85) # 1 - 0.15

if __name__ == '__main__':
    unittest.main()

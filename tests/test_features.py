import unittest
from sdn.features.schema import FlowFeatureRecord
from sdn.features.extractor import FeatureExtractor
from sdn.features.preprocessing import FeaturePreprocessor
import os

class MockStat:
    def __init__(self, duration_sec, duration_nsec, packet_count, byte_count, match):
        self.duration_sec = duration_sec
        self.duration_nsec = duration_nsec
        self.packet_count = packet_count
        self.byte_count = byte_count
        self.match = match

class TestFeatureExtraction(unittest.TestCase):

    def test_basic_extraction(self):
        match = {
            'in_port': 1,
            'eth_src': '00:00:00:00:00:01',
            'eth_dst': '00:00:00:00:00:02',
            'ipv4_src': '10.0.0.1',
            'ipv4_dst': '10.0.0.2',
            'ip_proto': 6,
            'tcp_src': 12345,
            'tcp_dst': 80
        }
        stat = MockStat(5, 500000000, 10, 1500, match) # 5.5s, 10 pkts, 1500 bytes
        
        record = FeatureExtractor.extract_features(1, stat)
        
        self.assertEqual(record.dpid, 1)
        self.assertEqual(record.in_port, 1)
        self.assertEqual(record.tcp_dst, 80)
        self.assertEqual(record.duration_sec, 5.5)
        self.assertEqual(record.packet_count, 10)
        
        # Rates
        self.assertAlmostEqual(record.packet_rate, 10 / 5.5)
        self.assertAlmostEqual(record.byte_rate, 1500 / 5.5)
        self.assertEqual(record.avg_packet_size, 150)

    def test_zero_handling(self):
        # 0 duration, 0 packets
        match = {'in_port': 2}
        stat = MockStat(0, 0, 0, 0, match)
        
        record = FeatureExtractor.extract_features(1, stat)
        
        self.assertEqual(record.duration_sec, 0.0)
        self.assertEqual(record.packet_count, 0)
        self.assertEqual(record.packet_rate, 0.0) # 0 / 1.0 safely
        self.assertEqual(record.byte_rate, 0.0)
        self.assertEqual(record.avg_packet_size, 0.0)

    def test_schema_serialization(self):
        record = FlowFeatureRecord(
            timestamp=123.45, dpid=1, in_port=2, eth_src='a', eth_dst='b',
            duration_sec=10.0, packet_count=5, byte_count=500
        )
        d = record.to_dict()
        self.assertEqual(d['duration_sec'], 10.0)
        self.assertEqual(d['eth_src'], 'a')
        
        arr = record.to_numpy()
        self.assertEqual(len(arr), 12)
        # Check in_port
        self.assertEqual(arr[0], 2.0)

    def test_preprocessor_fallback(self):
        # Without a saved scaler, it should just return the array
        preprocessor = FeaturePreprocessor(scaler_path="nonexistent.pkl")
        record = FlowFeatureRecord(
            timestamp=123.45, dpid=1, in_port=2, eth_src='a', eth_dst='b',
            duration_sec=10.0, packet_count=5, byte_count=500
        )
        arr = record.to_numpy()
        processed = preprocessor.preprocess_record(arr)
        self.assertEqual(arr, processed)

if __name__ == '__main__':
    unittest.main()

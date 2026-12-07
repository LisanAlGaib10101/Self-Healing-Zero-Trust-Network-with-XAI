import unittest
from sdn.controller.stats_monitor import StatsMonitor, _FlowKey, _PrevStats

class _MockMatch(dict):
    def get(self, key, default=None):
        return super().get(key, default)

class _MockStat:
    def __init__(self, match: dict, packet_count=0, byte_count=0, duration_sec=0, duration_nsec=0, priority=1):
        self.match = _MockMatch(match)
        self.packet_count = packet_count
        self.byte_count = byte_count
        self.duration_sec = duration_sec
        self.duration_nsec = duration_nsec
        self.priority = priority

class TestZeroCounterFlows(unittest.TestCase):
    def setUp(self):
        # Create StatsMonitor without running Ryu app framework
        class DummyApp:
            pass
        self.sm = StatsMonitor(DummyApp(), interval=5)
    
    def test_tcp_initial_zero_counter(self):
        # 1. New TCP flow with packet_count=0 -> one initial packet is accounted for
        match = {'eth_type': 2048, 'ip_proto': 6, 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'tcp_src': 12345, 'tcp_dst': 80}
        stat = _MockStat(match, packet_count=0, byte_count=0)
        key = self.sm._make_flow_key(1, stat)
        
        delta = self.sm._compute_delta(key, stat)
        self.assertIsNotNone(delta)
        delta_pkts, delta_bytes, delta_dur = delta
        self.assertEqual(delta_pkts, 1)
        self.assertEqual(delta_bytes, 64)
        
        # 3. Same flow polled again with 0 -> no second packet/decision
        delta2 = self.sm._compute_delta(key, stat)
        self.assertIsNone(delta2)
        
        # 4. Later counter increases -> correct delta is calculated
        stat3 = _MockStat(match, packet_count=5, byte_count=500)
        delta3 = self.sm._compute_delta(key, stat3)
        self.assertIsNotNone(delta3)
        delta_pkts, delta_bytes, delta_dur = delta3
        self.assertEqual(delta_pkts, 5) # went from 0 to 5
        self.assertEqual(delta_bytes, 500)
        
    def test_udp_initial_zero_counter(self):
        # 2. New UDP flow with packet_count=0 -> one initial packet is accounted for
        match = {'eth_type': 2048, 'ip_proto': 17, 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'udp_src': 54321, 'udp_dst': 53}
        stat = _MockStat(match, packet_count=0, byte_count=0)
        key = self.sm._make_flow_key(1, stat)
        
        delta = self.sm._compute_delta(key, stat)
        self.assertIsNotNone(delta)
        delta_pkts, delta_bytes, delta_dur = delta
        self.assertEqual(delta_pkts, 1)
        
        delta2 = self.sm._compute_delta(key, stat)
        self.assertIsNone(delta2)

    def test_icmp_remains_unevaluated(self):
        # 5. ICMP remains unevaluated (initial zero packet is NOT accounted for, delta stays 0, returns None)
        match = {'eth_type': 2048, 'ip_proto': 1, 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2'}
        stat = _MockStat(match, packet_count=0, byte_count=0)
        key = self.sm._make_flow_key(1, stat)
        
        delta = self.sm._compute_delta(key, stat)
        self.assertIsNone(delta)
        
        # but if ICMP gets real packets, it works normally
        stat2 = _MockStat(match, packet_count=3, byte_count=120)
        delta2 = self.sm._compute_delta(key, stat2)
        self.assertIsNotNone(delta2)
        self.assertEqual(delta2[0], 3)
        
    def test_multiple_udp_flows_independent(self):
        # 6. Multiple UDP flows with different source ports remain independent
        match1 = {'eth_type': 2048, 'ip_proto': 17, 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'udp_src': 10001, 'udp_dst': 53}
        match2 = {'eth_type': 2048, 'ip_proto': 17, 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'udp_src': 10002, 'udp_dst': 53}
        
        stat1 = _MockStat(match1, packet_count=0, byte_count=0)
        stat2 = _MockStat(match2, packet_count=0, byte_count=0)
        
        key1 = self.sm._make_flow_key(1, stat1)
        key2 = self.sm._make_flow_key(1, stat2)
        
        delta1 = self.sm._compute_delta(key1, stat1)
        delta2 = self.sm._compute_delta(key2, stat2)
        
        self.assertIsNotNone(delta1)
        self.assertIsNotNone(delta2)
        self.assertEqual(delta1[0], 1)
        self.assertEqual(delta2[0], 1)
        
        # next poll for both is None
        self.assertIsNone(self.sm._compute_delta(key1, stat1))
        self.assertIsNone(self.sm._compute_delta(key2, stat2))

if __name__ == '__main__':
    unittest.main()

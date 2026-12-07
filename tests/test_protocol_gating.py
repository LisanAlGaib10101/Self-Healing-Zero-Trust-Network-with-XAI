"""
Tests for ML protocol gating in StatsMonitor.
"""
import unittest
from unittest.mock import MagicMock, patch

from sdn.controller.stats_monitor import StatsMonitor

class _MockStat:
    def __init__(self, match, packet_count=10, byte_count=1000, duration_sec=5, duration_nsec=0, priority=1):
        self.match = match
        self.packet_count = packet_count
        self.byte_count = byte_count
        self.duration_sec = duration_sec
        self.duration_nsec = duration_nsec
        self.priority = priority

class _MockEvent:
    def __init__(self, stats):
        self.msg = MagicMock()
        self.msg.datapath = MagicMock()
        self.msg.datapath.id = 1
        self.msg.body = stats

class TestProtocolGating(unittest.TestCase):

    def setUp(self):
        app = MagicMock()
        import sdn.controller.stats_monitor as sm_mod
        self.original_spawn = sm_mod.hub.spawn
        sm_mod.hub.spawn = MagicMock()
        self.mon = StatsMonitor(app, interval=5)
        sm_mod.hub.spawn = self.original_spawn
        
        self.mon.event_dispatcher = MagicMock()
        self.risk_engine_mock = MagicMock()
        self.mon.risk_engine = self.risk_engine_mock

        # Need FeatureExtractor and Storage mock
        self.extractor_patch = patch('sdn.features.extractor.FeatureExtractor.extract_features')
        self.storage_patch = patch('sdn.features.storage.CSVStorage')
        
        self.mock_extract = self.extractor_patch.start()
        self.mock_storage = self.storage_patch.start()
        
        # Make the extractor return a mock record with the correct attributes
        self.mock_record = MagicMock()
        self.mock_record.to_dict.return_value = {}
        self.mock_extract.return_value = self.mock_record
        
    def tearDown(self):
        self.extractor_patch.stop()
        self.storage_patch.stop()

    def test_tcp_flow_reaches_risk_engine(self):
        stat = _MockStat({'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'ip_proto': 6})
        self.mock_record.ipv4_src = '10.0.0.1'
        self.mock_record.ipv4_dst = '10.0.0.2'
        self.mock_record.ip_proto = 6
        
        ev = _MockEvent([stat])
        self.mon.handle_flow_stats_reply(ev)
        
        # FLOW event dispatched
        self.mon.event_dispatcher.dispatch.assert_any_call("FLOW", {})
        # RiskEngine called
        self.assertTrue(
            self.risk_engine_mock.evaluate_flows_batch.called or self.risk_engine_mock.evaluate_flow.called
        )

    def test_udp_flow_reaches_risk_engine(self):
        stat = _MockStat({'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'ip_proto': 17})
        self.mock_record.ipv4_src = '10.0.0.1'
        self.mock_record.ipv4_dst = '10.0.0.2'
        self.mock_record.ip_proto = 17
        
        ev = _MockEvent([stat])
        self.mon.handle_flow_stats_reply(ev)
        
        # RiskEngine called
        self.assertTrue(
            self.risk_engine_mock.evaluate_flows_batch.called or self.risk_engine_mock.evaluate_flow.called
        )

    def test_icmp_flow_does_not_reach_risk_engine(self):
        stat = _MockStat({'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'ip_proto': 1})
        self.mock_record.ipv4_src = '10.0.0.1'
        self.mock_record.ipv4_dst = '10.0.0.2'
        self.mock_record.ip_proto = 1
        
        ev = _MockEvent([stat])
        self.mon.handle_flow_stats_reply(ev)
        
        # FLOW event dispatched
        self.mon.event_dispatcher.dispatch.assert_any_call("FLOW", {})
        # RiskEngine NOT called
        self.risk_engine_mock.evaluate_flow.assert_not_called()

    def test_arp_non_ip_flow_does_not_reach_risk_engine(self):
        stat = _MockStat({'eth_type': 0x0806}) # ARP
        self.mock_record.ipv4_src = None
        self.mock_record.ipv4_dst = None
        self.mock_record.ip_proto = None
        
        ev = _MockEvent([stat])
        self.mon.handle_flow_stats_reply(ev)
        
        # FLOW event dispatched
        self.mon.event_dispatcher.dispatch.assert_any_call("FLOW", {})
        # RiskEngine NOT called
        self.risk_engine_mock.evaluate_flow.assert_not_called()

if __name__ == '__main__':
    unittest.main()

import unittest
import time
from unittest.mock import MagicMock, patch

from security.self_healing.engine import SelfHealingEngine
from security.zero_trust.models import SecurityDecision, TrustState, Action
from sdn.features.schema import FlowFeatureRecord

class TestSelfHealingEngine(unittest.TestCase):
    def setUp(self):
        self.engine = SelfHealingEngine()
        # These tests cover the per-flow scopes; src_host has its own tests below.
        self.engine.block_scope = "five_tuple"
        self.engine.enabled = True
        self.engine.priority = 10
        self.engine.hard_timeout = 60
        
        self.mock_datapath = MagicMock()
        self.mock_datapath.id = 1
        self.mock_parser = MagicMock()
        self.mock_datapath.ofproto_parser = self.mock_parser
        
        self.mock_flow_mgr = MagicMock()

    def _make_decision(self, action=Action.BLOCK):
        return SecurityDecision(
            timestamp=1.0, eth_src="A", eth_dst="B", ai_probability=0.9,
            context_risk=0.0, historical_risk=1.0, final_risk_score=90.0,
            trust_state=TrustState.BLOCKED if action == Action.BLOCK else TrustState.TRUSTED,
            action=action
        )

    def _make_record(self, proto=6, ipv4="10.0.0.1", tcp_src=1000):
        # ip_proto, tcp_src, tcp_dst
        rec = FlowFeatureRecord(0, 0, 0, "A", "B", 6, 0, 0, 0, 0, 0, 0)
        rec.eth_type = 0x0800
        rec.ipv4_src = ipv4
        rec.ipv4_dst = "10.0.0.2"
        rec.ip_proto = proto
        rec.tcp_src = tcp_src if proto == 6 else None
        rec.tcp_dst = 80 if proto == 6 else None
        rec.udp_src = tcp_src if proto == 17 else None
        rec.udp_dst = 80 if proto == 17 else None
        return rec

    @patch('security.self_healing.engine.FlowManager')
    def test_trust_monitor_no_mitigation(self, mock_fm_cls):
        dec = self._make_decision(Action.ALLOW)
        rec = self._make_record()
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertIsNone(action)

    @patch('security.self_healing.engine.FlowManager')
    def test_tcp_5_tuple(self, mock_fm_cls):
        mock_fm_cls.return_value = self.mock_flow_mgr
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record(proto=6)
        
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertIsNotNone(action)
        self.assertEqual(action.status, "APPLIED")
        self.assertEqual(action.priority, 10)
        self.assertEqual(action.hard_timeout, 60)
        
        # Verify parser OFPMatch
        self.mock_parser.OFPMatch.assert_called_with(
            eth_type=0x0800, ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            ip_proto=6, tcp_src=1000, tcp_dst=80
        )
        self.mock_flow_mgr.drop_flow.assert_called_once()

    @patch('security.self_healing.engine.FlowManager')
    def test_udp_5_tuple(self, mock_fm_cls):
        mock_fm_cls.return_value = self.mock_flow_mgr
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record(proto=17)
        
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action.status, "APPLIED")
        self.mock_parser.OFPMatch.assert_called_with(
            eth_type=0x0800, ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            ip_proto=17, udp_src=1000, udp_dst=80
        )

    @patch('security.self_healing.engine.FlowManager')
    def test_icmp_match(self, mock_fm_cls):
        mock_fm_cls.return_value = self.mock_flow_mgr
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record(proto=1) # ICMP
        
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action.status, "APPLIED")
        self.mock_parser.OFPMatch.assert_called_with(
            eth_type=0x0800, ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=1
        )

    @patch('security.self_healing.engine.FlowManager')
    def test_missing_ip_rejection(self, mock_fm_cls):
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record()
        rec.eth_type = 0x0806 # ARP instead of IPv4
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action.status, "REJECTED_INCOMPLETE")

    @patch('security.self_healing.engine.FlowManager')
    def test_missing_port_rejection(self, mock_fm_cls):
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record(proto=6)
        rec.tcp_dst = None # Incomplete
        action = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action.status, "REJECTED_INCOMPLETE")

    @patch('security.self_healing.engine.FlowManager')
    def test_duplicate_prevention(self, mock_fm_cls):
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record()
        
        action1 = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action1.status, "APPLIED")
        
        action2 = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action2.status, "IGNORED_DUPLICATE")

    @patch('security.self_healing.engine.FlowManager')
    def test_expired_mitigation_reapply(self, mock_fm_cls):
        dec = self._make_decision(Action.BLOCK)
        rec = self._make_record()
        
        action1 = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action1.status, "APPLIED")
        
        # Manually expire
        for k in self.engine._active_mitigations:
            self.engine._active_mitigations[k] = time.time() - 10
            
        action2 = self.engine.mitigate(self.mock_datapath, dec, rec)
        self.assertEqual(action2.status, "APPLIED")

    @patch('security.self_healing.engine.SelfHealingEngine._load_config')
    def test_config_loading(self, mock_load):
        # Mock the config dict to simulate config.yaml structure
        mock_load.return_value = {
            'security': {
                'self_healing': {
                    'enabled': False,
                    'priority': 99,
                    'hard_timeout_seconds': 120
                }
            }
        }
        
        engine = SelfHealingEngine()
        self.assertFalse(engine.enabled)
        self.assertEqual(engine.priority, 99)
        self.assertEqual(engine.hard_timeout, 120)


    @patch('security.self_healing.engine.FlowManager')
    def test_src_host_scope_blocks_whole_source(self, mock_fm_cls):
        mock_fm_cls.return_value = self.mock_flow_mgr
        self.engine.block_scope = "src_host"
        action = self.engine.mitigate(self.mock_datapath, self._make_decision(), self._make_record(proto=6))
        self.assertEqual(action.status, "APPLIED")
        self.mock_parser.OFPMatch.assert_called_with(eth_type=0x0800, ipv4_src="10.0.0.1")

    @patch('security.self_healing.engine.FlowManager')
    def test_src_host_scope_one_rule_per_host(self, mock_fm_cls):
        """A port-rotating source gets one quarantine rule, not one per connection."""
        mock_fm_cls.return_value = self.mock_flow_mgr
        self.engine.block_scope = "src_host"
        first = self.engine.mitigate(self.mock_datapath, self._make_decision(), self._make_record(tcp_src=1000))
        second = self.engine.mitigate(self.mock_datapath, self._make_decision(), self._make_record(tcp_src=2000))
        self.assertEqual(first.status, "APPLIED")
        self.assertEqual(second.status, "IGNORED_DUPLICATE")
        self.assertEqual(self.mock_flow_mgr.drop_flow.call_count, 1)

    @patch('security.self_healing.engine.FlowManager')
    def test_src_host_action_reports_all_traffic(self, mock_fm_cls):
        """A host quarantine is reported without the triggering flow's dst/proto/ports."""
        mock_fm_cls.return_value = self.mock_flow_mgr
        self.engine.block_scope = "src_host"
        for status in ("APPLIED", "IGNORED_DUPLICATE"):
            action = self.engine.mitigate(self.mock_datapath, self._make_decision(), self._make_record(proto=6))
            self.assertEqual(action.status, status)
            self.assertEqual(action.ipv4_src, "10.0.0.1")
            self.assertIsNone(action.ipv4_dst)
            self.assertIsNone(action.ip_proto)
            self.assertIsNone(action.tcp_dst)
            self.assertEqual(action.eth_dst, "")

    def test_src_host_is_a_valid_scope(self):
        self.assertEqual(SelfHealingEngine._validate_block_scope("src_host"), "src_host")

if __name__ == '__main__':
    unittest.main()

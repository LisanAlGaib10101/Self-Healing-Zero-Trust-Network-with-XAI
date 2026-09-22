import os
import sys
import time
sys.path.insert(0, '/home/godzilla/Project')

from unittest.mock import MagicMock
import yaml
from security.self_healing.engine import SelfHealingEngine
from security.zero_trust.models import SecurityDecision, Action, TrustState
from sdn.features.schema import FlowFeatureRecord
import security.self_healing.engine as engine_module

print("--- 1. CONFIGURATION VERIFICATION ---")
with open("/home/godzilla/Project/config/config.yaml", "r") as f:
    config = yaml.safe_load(f)
sh = config['security']['self_healing']
print("Priority:", sh['priority'])
print("Hard timeout:", sh['hard_timeout_seconds'])

engine = SelfHealingEngine()
datapath = MagicMock()
datapath.id = 1
datapath.ofproto_parser.OFPMatch = lambda **kwargs: kwargs 

mock_flow_manager = MagicMock()
engine_module.FlowManager = MagicMock(return_value=mock_flow_manager)

print("\n--- 4. DETERMINISTIC MITIGATION TEST (TCP) ---")
dec_block = SecurityDecision(timestamp=time.time(), eth_src="A", eth_dst="B", ai_probability=1.0, context_risk=0.0, historical_risk=1.0, final_risk_score=95.0, trust_state=TrustState.BLOCKED, action=Action.BLOCK)

rec_tcp = FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6, tcp_src=1234, tcp_dst=80)
action_tcp = engine.mitigate(datapath, dec_block, rec_tcp)

mock_flow_manager.drop_flow.assert_called()
call_args = mock_flow_manager.drop_flow.call_args.kwargs
print("TCP Drop Flow called with:")
print("Priority:", call_args['priority'])
print("Hard Timeout:", call_args['hard_timeout'])
print("Match fields:", call_args['match'])
print("Status:", action_tcp.status)

print("\n--- 5. UDP MITIGATION TEST ---")
mock_flow_manager.reset_mock()
rec_udp = FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="C", eth_dst="D", ipv4_src="10.0.0.3", ipv4_dst="10.0.0.4", ip_proto=17, udp_src=53, udp_dst=5353)
action_udp = engine.mitigate(datapath, dec_block, rec_udp)
call_args = mock_flow_manager.drop_flow.call_args.kwargs
print("UDP Drop Flow called with:")
print("Priority:", call_args['priority'])
print("Hard Timeout:", call_args['hard_timeout'])
print("Match fields:", call_args['match'])

print("\n--- 6. ICMP MITIGATION TEST ---")
mock_flow_manager.reset_mock()
rec_icmp = FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="E", eth_dst="F", ipv4_src="10.0.0.5", ipv4_dst="10.0.0.6", ip_proto=1)
action_icmp = engine.mitigate(datapath, dec_block, rec_icmp)
call_args = mock_flow_manager.drop_flow.call_args.kwargs
print("ICMP Drop Flow called with:")
print("Match fields:", call_args['match'])

print("\n--- 7. FAIL-SAFE VALIDATION ---")
mock_flow_manager.reset_mock()
action_a = engine.mitigate(datapath, dec_block, FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6, tcp_dst=80))
print("TCP missing src port status:", action_a.status, "|", action_a.reason)

action_b = engine.mitigate(datapath, dec_block, FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6, tcp_src=1234))
print("TCP missing dst port status:", action_b.status, "|", action_b.reason)

action_c = engine.mitigate(datapath, dec_block, FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=17, udp_dst=53))
print("UDP missing src port status:", action_c.status, "|", action_c.reason)

action_d = engine.mitigate(datapath, dec_block, FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=17, udp_src=53))
print("UDP missing dst port status:", action_d.status, "|", action_d.reason)

action_e = engine.mitigate(datapath, dec_block, FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="A", eth_dst="B", ip_proto=6, tcp_src=1234, tcp_dst=80))
print("IPv4 missing info status:", action_e.status, "|", action_e.reason)

print("\n--- 8. DUPLICATE PREVENTION ---")
mock_flow_manager.reset_mock()
rec_dup = FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="G", eth_dst="H", ipv4_src="10.1.1.1", ipv4_dst="10.1.1.2", ip_proto=6, tcp_src=1111, tcp_dst=2222)
act1 = engine.mitigate(datapath, dec_block, rec_dup)
print("First attempt status:", act1.status)
act2 = engine.mitigate(datapath, dec_block, rec_dup)
print("Second attempt status:", act2.status)

print("\n--- 9. EXPIRY / RECOVERY LOGIC ---")
key = list(engine._active_mitigations.keys())[-1]
engine._active_mitigations[key] = time.time() - 10
act3 = engine.mitigate(datapath, dec_block, rec_dup)
print("Attempt after expiry status:", act3.status)

print("\n--- 17. SECURITY BOUNDARY VALIDATION ---")
dec_trust = SecurityDecision(timestamp=time.time(), eth_src="A", eth_dst="B", ai_probability=0.1, context_risk=0.0, historical_risk=0.0, final_risk_score=10.0, trust_state=TrustState.TRUSTED, action=Action.ALLOW)
dec_monitor = SecurityDecision(timestamp=time.time(), eth_src="A", eth_dst="B", ai_probability=0.5, context_risk=0.0, historical_risk=0.0, final_risk_score=50.0, trust_state=TrustState.MONITOR, action=Action.LOG)

act_trust = engine.mitigate(datapath, dec_trust, rec_tcp)
print("TRUSTED mitigation:", "Executed" if act_trust is not None else "Skipped")
act_monitor = engine.mitigate(datapath, dec_monitor, rec_tcp)
print("MONITOR mitigation:", "Executed" if act_monitor is not None else "Skipped")

base_path = '/home/godzilla/Project/ai/models'
rf_path = os.path.join(base_path, 'rf_intrusion_detector.joblib')
pre_path = os.path.join(base_path, 'preprocessor.joblib')

def get_stats(path):
    st = os.stat(path)
    return st.st_size, st.st_mtime

rf_s, rf_m = get_stats(rf_path)
pre_s, pre_m = get_stats(pre_path)
print("\n--- 18. ARTIFACT INTEGRITY ---")
print(f"RF Size: {rf_s}, MTime: {rf_m}")
print(f"Pre Size: {pre_s}, MTime: {pre_m}")

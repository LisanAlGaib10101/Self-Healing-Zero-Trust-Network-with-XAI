import os
import sys
sys.path.insert(0, '/home/godzilla/Project')

import yaml
import time
from pathlib import Path
from unittest.mock import MagicMock

from security.zero_trust.risk_engine import RiskEngine
from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import TrustState, Action

base_path = '/home/godzilla/Project/ai/models'
rf_path = os.path.join(base_path, 'rf_intrusion_detector.joblib')
pre_path = os.path.join(base_path, 'preprocessor.joblib')

def get_stats(path):
    st = os.stat(path)
    return st.st_size, st.st_mtime

rf_s1, rf_m1 = get_stats(rf_path)
pre_s1, pre_m1 = get_stats(pre_path)

with open("/home/godzilla/Project/config/config.yaml", "r") as f:
    config = yaml.safe_load(f)
zt = config['security']['zero_trust']
print("--- 1. CONFIGURATION ---")
print("AI weight:", zt['weights']['ai'])
print("Context weight:", zt['weights']['context'])
print("Historical weight:", zt['weights']['historical'])
print("Monitor threshold:", zt['thresholds']['monitor'])
print("Block threshold:", zt['thresholds']['block'])
print("Historical decay rate:", zt['decay']['rate_lambda'])
print("Self-healing priority:", config['security']['self_healing']['priority'])
print("Self-healing timeout:", config['security']['self_healing']['hard_timeout_seconds'])

print("\n--- 3. TRUST STATE BOUNDARIES ---")
engine = RiskEngine()
engine.explainer = MagicMock()
engine.explainer.model = MagicMock()

def test_boundary(target_risk, mac="MAC_BOUND"):
    ai_prob = target_risk / 60.0
    engine.explainer.model.predict_proba.return_value = [[1 - ai_prob, ai_prob]]
    engine.state_manager._history[mac] = (0.0, time.time()) # set as known
    record = FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src=mac, eth_dst="B")
    decision = engine.evaluate_flow(record)
    print(f"Target Risk: {target_risk:.1f} -> Actual Risk: {decision.final_risk_score:.2f}, State: {decision.trust_state}, Action: {decision.action}")

test_boundary(39.9, "MAC_1")
test_boundary(40.0, "MAC_2")
test_boundary(40.1, "MAC_3")
test_boundary(69.9, "MAC_4")
test_boundary(70.0, "MAC_5")
test_boundary(70.1, "MAC_6")

print("\n--- 4. UNKNOWN ENDPOINT TEST ---")
mac_unk = "UNKNOWN_MAC"
engine.explainer.model.predict_proba.return_value = [[0.9, 0.1]]
dec1 = engine.evaluate_flow(FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src=mac_unk, eth_dst="B"))
print(f"First Seen: AI={dec1.ai_probability:.1f}, Ctx={dec1.context_risk}, Hist={dec1.historical_risk}, Risk={dec1.final_risk_score}, State={dec1.trust_state}")
dec2 = engine.evaluate_flow(FlowFeatureRecord(timestamp=2, dpid=1, in_port=1, eth_src=mac_unk, eth_dst="B"))
print(f"Second Seen: AI={dec2.ai_probability:.1f}, Ctx={dec2.context_risk}, Hist={dec2.historical_risk}, Risk={dec2.final_risk_score}, State={dec2.trust_state}")

print("\n--- 5. HISTORICAL RISK TEST ---")
mac_hist = "HIST_MAC"
engine.state_manager._history[mac_hist] = (0.0, time.time())
engine.explainer.model.predict_proba.return_value = [[0.2, 0.8]]
d1 = engine.evaluate_flow(FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src=mac_hist, eth_dst="B"))
print(f"Observation 1 (AI=0.8): Hist={d1.historical_risk:.2f}, New Risk={d1.final_risk_score:.2f}")
d2 = engine.evaluate_flow(FlowFeatureRecord(timestamp=2, dpid=1, in_port=1, eth_src=mac_hist, eth_dst="B"))
print(f"Observation 2 (AI=0.8): Hist={d2.historical_risk:.2f}, New Risk={d2.final_risk_score:.2f}")

print("\n--- 6. HISTORICAL DECAY TEST ---")
mac_decay = "DECAY_MAC"
curr_time = time.time()
engine.state_manager._history[mac_decay] = (0.8, curr_time - 10) # 10 seconds ago
h_now = engine.state_manager.get_historical_risk(mac_decay, curr_time)
print(f"Previous Hist=0.8, 10s elapsed, Decayed Hist={h_now:.3f}")

print("\n--- 7. SHAP TRIGGER VALIDATION ---")
engine.explainer.explain_record = MagicMock(return_value={"top_features": [{"feature": "mock"}]})
engine.state_manager._history["SHAP_MAC"] = (0.0, time.time())
engine.explainer.model.predict_proba.return_value = [[0.9, 0.1]] # Risk=6
dt = engine.evaluate_flow(FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="SHAP_MAC", eth_dst="B"))
print(f"TRUSTED: shap_explanation is {dt.shap_explanation}")
engine.explainer.model.predict_proba.return_value = [[0.2, 0.8]] # Risk=48
dm = engine.evaluate_flow(FlowFeatureRecord(timestamp=2, dpid=1, in_port=1, eth_src="SHAP_MAC", eth_dst="B"))
print(f"MONITOR: shap_explanation is {dm.shap_explanation}")
engine.state_manager._history["SHAP_MAC"] = (1.0, time.time())
engine.explainer.model.predict_proba.return_value = [[0.0, 1.0]] # Risk=90
db = engine.evaluate_flow(FlowFeatureRecord(timestamp=3, dpid=1, in_port=1, eth_src="SHAP_MAC", eth_dst="B"))
print(f"BLOCK: shap_explanation is {db.shap_explanation}")

print("\n--- 8. AI PROBABILITY -> RISK SCORE ---")
print(f"Formula: Final Risk = 100 * (0.6 * AI + 0.1 * Ctx + 0.3 * Hist)")
print(f"Unknown Endpoint Test 1 (AI=0.1, Ctx=0.5, Hist=0.0): Risk={dec1.final_risk_score}")
calculated = 100 * (0.6 * 0.1 + 0.1 * 0.5 + 0.3 * 0.0)
print(f"Calculated: {calculated}")

print("\n--- 9. ZERO TRUST PRINCIPLE VALIDATION ---")
mac_zt = "ZT_MAC"
engine.state_manager._history[mac_zt] = (0.0, time.time())
engine.explainer.model.predict_proba.return_value = [[0.9, 0.1]] 
dz1 = engine.evaluate_flow(FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src=mac_zt, eth_dst="B"))
print(f"Known Endpoint, Low AI: State={dz1.trust_state}")
engine.explainer.model.predict_proba.return_value = [[0.1, 0.9]] 
dz2 = engine.evaluate_flow(FlowFeatureRecord(timestamp=2, dpid=1, in_port=1, eth_src=mac_zt, eth_dst="B"))
print(f"Same Known Endpoint, High AI: State={dz2.trust_state}")

print("\n--- 10. RISK BOUNDING ---")
engine.state_manager._history["MAX_MAC"] = (1.0, time.time())
engine.explainer.model.predict_proba.return_value = [[-0.5, 1.5]] 
dbound = engine.evaluate_flow(FlowFeatureRecord(timestamp=1, dpid=1, in_port=1, eth_src="MAX_MAC", eth_dst="B"))
print(f"Extreme inputs -> Bounded Final Risk: {dbound.final_risk_score}")

print("\n--- 12. ARTIFACT INTEGRITY ---")
rf_s2, rf_m2 = get_stats(rf_path)
pre_s2, pre_m2 = get_stats(pre_path)
print(f"RF Size: {rf_s1} -> {rf_s2} (Unchanged: {rf_s1 == rf_s2})")
print(f"Pre Size: {pre_s1} -> {pre_s2} (Unchanged: {pre_s1 == pre_s2})")
print(f"RF MTime: {rf_m1} -> {rf_m2} (Unchanged: {rf_m1 == rf_m2})")
print(f"Pre MTime: {pre_m1} -> {pre_m2} (Unchanged: {pre_m1 == pre_m2})")

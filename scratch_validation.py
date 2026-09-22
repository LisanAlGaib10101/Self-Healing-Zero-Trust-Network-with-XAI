import os
import joblib
import sys
sys.path.insert(0, '/home/godzilla/Project')

from sdn.features.schema import FlowFeatureRecord
from ai.inference.predictor import IntrusionPredictor
from ai.explainability.shap_explainer import ShapExplainer
from security.zero_trust.risk_engine import RiskEngine
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from sklearn.model_selection import train_test_split
import numpy as np

base_path = '/home/godzilla/Project/ai/models'
rf_path = os.path.join(base_path, 'rf_intrusion_detector.joblib')
pre_path = os.path.join(base_path, 'preprocessor.joblib')

def get_stats(path):
    st = os.stat(path)
    return st.st_size, st.st_mtime

rf_size, rf_mtime = get_stats(rf_path)
pre_size, pre_mtime = get_stats(pre_path)

print(f"--- 1. VERIFY PRODUCTION MODEL ---")
print(f"RF Path: {rf_path}")
print(f"Pre Path: {pre_path}")
rf = joblib.load(rf_path)
pre = joblib.load(pre_path)
print(f"Model Class: {type(rf)}")
print(f"Number of estimators: {getattr(rf, 'n_estimators', 'N/A')}")
print(f"Number of features: {getattr(rf, 'n_features_in_', 'N/A')}")
print(f"Feature ordering: {getattr(rf, 'feature_names_in_', 'N/A')}")
print(f"Preprocessor Pipeline: {pre}")
print(f"RF File Size: {rf_size}")
print(f"Pre File Size: {pre_size}")
print("")

print(f"--- 2. VERIFY EXISTING TEST-SET METRICS ---")
try:
    from ai.training.dataset_loader import DatasetLoader
    dataset_path = "/home/godzilla/Project/ai/data/InSDN dataset files/48_features.csv"
    loader = DatasetLoader(dataset_path)
    X, y_binary, y_multi = loader.load_clean_data()
    X_train, X_test, y_train, y_test = train_test_split(X, y_binary, test_size=0.2, random_state=42)
    X_test_scaled = pre.transform(X_test)
    y_pred = rf.predict(X_test_scaled)
    y_prob = rf.predict_proba(X_test_scaled)[:, 1]
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred):.4f}")
    print(f"Recall: {recall_score(y_test, y_pred):.4f}")
    print(f"F1: {f1_score(y_test, y_pred):.4f}")
    print(f"ROC-AUC: {roc_auc_score(y_test, y_prob):.4f}")
    print(f"Confusion Matrix:\n{confusion_matrix(y_test, y_pred)}")
except Exception as e:
    print(f"Limitation: Could not reproduce metrics due to: {e}")

print("")
print(f"--- 4. LIVE INFERENCE SANITY TEST ---")
predictor = IntrusionPredictor()
normal_record = FlowFeatureRecord(
    timestamp=123.0, dpid=1, in_port=1, eth_src="A", eth_dst="B", ip_proto=6, 
    ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", duration_sec=10.0, 
    packet_count=10, byte_count=500, byte_rate=50.0, packet_rate=1.0, avg_packet_size=50.0
)
attack_record = FlowFeatureRecord(
    timestamp=124.0, dpid=1, in_port=1, eth_src="A", eth_dst="B", ip_proto=6, 
    ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", duration_sec=0.1, 
    packet_count=1000, byte_count=500000, byte_rate=5000000.0, packet_rate=10000.0, avg_packet_size=500.0
)

res_normal = predictor.predict(normal_record)
print("Normal Record Inference:", res_normal)
res_attack = predictor.predict(attack_record)
print("Attack Record Inference:", res_attack)
print("")

print(f"--- 5 & 6. SHAP CONSISTENCY TEST & FEATURE RANKING ---")
explainer = ShapExplainer()
base_value = explainer.explainer.expected_value
if isinstance(base_value, list) or isinstance(base_value, np.ndarray):
    base_value = base_value[1] # Attack class
print(f"Base Value (Attack Class): {base_value}")
shap_normal = explainer.explain_record(normal_record)
shap_attack = explainer.explain_record(attack_record)
print("SHAP Normal:", shap_normal)
print("SHAP Attack:", shap_attack)

print("")
print(f"--- 7. MODEL DECISION CONSISTENCY ---")
engine = RiskEngine()
decision_normal = engine.evaluate_flow(normal_record)
decision_attack = engine.evaluate_flow(attack_record)
print(f"RiskEngine Normal Decision: AI Prob={decision_normal.ai_probability}, Final Risk={decision_normal.final_risk_score}, Action={decision_normal.action}")
print(f"RiskEngine Attack Decision: AI Prob={decision_attack.ai_probability}, Final Risk={decision_attack.final_risk_score}, Action={decision_attack.action}")

print("")
print(f"--- 8. ARTIFACT INTEGRITY ---")
rf_size_after, rf_mtime_after = get_stats(rf_path)
pre_size_after, pre_mtime_after = get_stats(pre_path)
print(f"RF Size before: {rf_size}, after: {rf_size_after} -> unchanged: {rf_size == rf_size_after}")
print(f"Pre Size before: {pre_size}, after: {pre_size_after} -> unchanged: {pre_size == pre_size_after}")
print(f"RF MTime before: {rf_mtime}, after: {rf_mtime_after} -> unchanged: {rf_mtime == rf_mtime_after}")
print(f"Pre MTime before: {pre_mtime}, after: {pre_mtime_after} -> unchanged: {pre_mtime == pre_mtime_after}")

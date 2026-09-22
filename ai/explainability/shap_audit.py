import joblib
import shap
import numpy as np
from pathlib import Path
from sdn.features.schema import FlowFeatureRecord
from ai.explainability.shap_explainer import ShapExplainer

def audit():
    print('Loading Explainer...')
    explainer = ShapExplainer()
    
    rf = explainer.model
    tree_explainer = explainer.explainer
    
    # Synthetic Record
    synthetic_flow = FlowFeatureRecord(
        timestamp=1690000000.0, dpid=1, in_port=2,
        eth_src='00:00:00:00:00:01', eth_dst='00:00:00:00:00:02',
        ip_proto=6, duration_sec=0.005, packet_count=5000,
        byte_count=300000, byte_rate=60000000.0, packet_rate=1000000.0,
        avg_packet_size=60.0
    )
    
    duration_us = synthetic_flow.duration_sec * 1000000.0
    feature_vector = [
        float(synthetic_flow.ip_proto), float(duration_us), float(synthetic_flow.packet_count),
        float(synthetic_flow.byte_count), float(synthetic_flow.byte_rate),
        float(synthetic_flow.packet_rate), float(synthetic_flow.avg_packet_size)
    ]
    
    X_raw = np.array(feature_vector).reshape(1, -1)
    X_scaled = explainer.preprocessor.transform(X_raw)
    
    # 1. Model Output
    prob = rf.predict_proba(X_scaled)[0]
    print(f'Model predict_proba: {prob}')
    prob_attack = prob[1]
    
    # 2. SHAP Values
    shap_vals = tree_explainer.shap_values(X_scaled)
    
    if isinstance(shap_vals, list):
        print('SHAP format: list of arrays (one per class)')
        shap_attack = shap_vals[1][0]
        base_value = tree_explainer.expected_value[1]
        print(f'Expected Value (base_value) for class 1: {base_value}')
    elif len(shap_vals.shape) == 3:
        print('SHAP format: 3D array (samples, features, classes)')
        shap_attack = shap_vals[0, :, 1]
        base_value = tree_explainer.expected_value[1]
        print(f'Expected Value (base_value) for class 1: {base_value}')
    else:
        print('SHAP format: 2D array')
        shap_attack = shap_vals[0]
        base_value = tree_explainer.expected_value
        print(f'Expected Value (base_value): {base_value}')
        
    print(f'SHAP values shape: {shap_attack.shape}')
    
    # 3. Additive Verification
    sum_shap = np.sum(shap_attack)
    total = base_value + sum_shap
    print(f'base_value + sum(shap_values) = {base_value} + {sum_shap} = {total}')
    print(f'Diff from predict_proba[1]: {abs(total - prob_attack)}')
    print(f'Output space: probability' if abs(total - prob_attack) < 1e-5 else 'Output space: margin/log-odds (not probability)')
    
audit()

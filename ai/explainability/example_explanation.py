import json
from sdn.features.schema import FlowFeatureRecord
from ai.explainability.shap_explainer import ShapExplainer

def main():
    print("Loading SHAP Explainer with Real Trained Random Forest...")
    explainer = ShapExplainer()
    
    # Create a synthetic deterministic FlowFeatureRecord mimicking a suspected DDoS flow
    # High packet rate, high byte rate, very short duration
    print("\n[SYNTHETIC TEST DATA] Simulating a suspected DDoS flow...")
    synthetic_flow = FlowFeatureRecord(
        timestamp=1690000000.0,
        dpid=1,
        in_port=2,
        eth_src="00:00:00:00:00:01",
        eth_dst="00:00:00:00:00:02",
        ip_proto=6, # TCP
        duration_sec=0.005, # Extremely short
        packet_count=5000,  # Huge amount of packets
        byte_count=300000,
        byte_rate=60000000.0,
        packet_rate=1000000.0,
        avg_packet_size=60.0 # Small payloads (TCP SYN flood characteristic)
    )
    
    print("\nRunning Inference and SHAP Explanation...")
    explanation_result = explainer.explain_record(synthetic_flow)
    
    print("\n" + "="*50)
    print("                SHAP OUTPUT")
    print("="*50)
    print(f"Prediction: {explanation_result['prediction'].upper()}")
    print(f"Confidence: {explanation_result['confidence']:.2%}")
    print("\n--- Human Explanation ---")
    print(explanation_result['human_explanation'])
    
    print("\n--- Feature Contributions (Probability Space) ---")
    for feature in explanation_result['top_features']:
        name = feature['feature']
        val = feature['contribution']
        direction = "➡️ ATTACK" if val > 0 else "➡️ NORMAL"
        print(f"  {name:<18} : {val:>9.4f}  {direction}")
    print("="*50)

if __name__ == "__main__":
    main()

import logging
import numpy as np
import pandas as pd
import joblib
import shap
from pathlib import Path
from sdn.features.schema import FlowFeatureRecord, load_model_feature_names

logger = logging.getLogger(__name__)

DEFAULT_MODELS_DIR = str(Path(__file__).resolve().parent.parent.parent / "ai" / "models")

class ShapExplainer:
    def __init__(self, models_dir: str = DEFAULT_MODELS_DIR):
        self.models_dir = Path(models_dir)
        
        preprocessor_path = self.models_dir / "preprocessor.joblib"
        rf_model_path = self.models_dir / "rf_intrusion_detector.joblib"
        
        if not preprocessor_path.exists() or not rf_model_path.exists():
            raise FileNotFoundError(f"Model or preprocessor artifact not found in {models_dir}.")
            
        logger.info(f"Loading preprocessing pipeline from {preprocessor_path}...")
        from ai.training.preprocessor import IntrusionPreprocessor
        self.preprocessor = IntrusionPreprocessor.load(str(preprocessor_path))
        
        logger.info(f"Loading Random Forest model from {rf_model_path}...")
        self.model = joblib.load(rf_model_path)
        
        # Initialize SHAP TreeExplainer
        logger.info("Initializing SHAP TreeExplainer...")
        self.explainer = shap.TreeExplainer(self.model)
        
        # Columns the saved model was trained on, in order (7 for an
        # InSDN-trained model, 9 for a live-trained one).
        self.feature_names = load_model_feature_names(self.models_dir)
        
        logger.info("SHAP Explainer successfully initialized.")

    def explain_record(self, record: FlowFeatureRecord) -> dict:
        """
        Predicts and explains a single FlowFeatureRecord using SHAP.
        Returns the prediction, confidence, feature contributions, and a human-readable explanation.
        """
        X_raw, _ = record.to_model_features(self.feature_names)
        X_scaled = self.preprocessor.transform(X_raw)
        
        # 1. Prediction
        probabilities = self.model.predict_proba(X_scaled)[0]
        prob_attack = probabilities[1]
        label = 1 if prob_attack > 0.5 else 0
        prediction_str = "attack" if label == 1 else "normal"
        
        # 2. SHAP Explanation
        shap_values_out = self.explainer.shap_values(X_scaled)
        
        # Scikit-Learn RandomForestClassifier with shap.TreeExplainer returns a list of arrays: [class0, class1]
        # or an array of shape (1, n_features, 2). 
        if isinstance(shap_values_out, list):
            shap_attack = shap_values_out[1][0]
        elif len(shap_values_out.shape) == 3:
            shap_attack = shap_values_out[0, :, 1]
        else:
            # Fallback if it's returning base shape (1, n_features)
            shap_attack = shap_values_out[0]
            
        contributions = {}
        for i, name in enumerate(self.feature_names):
            contributions[name] = float(shap_attack[i])
            
        # 3. Top Contributing Features
        # Sort by absolute magnitude of contribution
        sorted_features = sorted(contributions.items(), key=lambda item: abs(item[1]), reverse=True)
        top_features = [{"feature": k, "contribution": v} for k, v in sorted_features]
        
        # 4. Human-readable explanation
        # Determine the strongest driving feature
        top_feature_name = sorted_features[0][0]
        top_feature_val = sorted_features[0][1]
        
        if top_feature_val > 0:
            direction_str = "pushes the prediction toward an Attack classification"
        else:
            direction_str = "pushes the prediction toward a Normal classification"
            
        # For TreeExplainer on a scikit-learn RandomForestClassifier, the output space is natively the probability space.
        confidence_to_print = prob_attack if label == 1 else (1.0 - prob_attack)
        
        explanation = (
            f"The flow was classified as '{prediction_str}' with {confidence_to_print:.1%} confidence. "
            f"The most influential feature was '{top_feature_name}', which contributed {top_feature_val:+.4f} "
            f"to the model's predicted attack probability, meaning it {direction_str}."
        )
        
        return {
            "prediction": prediction_str,
            "label": label,
            "confidence": float(prob_attack) if label == 1 else float(1.0 - prob_attack),
            "feature_contributions": contributions,
            "top_features": top_features,
            "human_explanation": explanation
        }

    def explain_records_batch(self, records: list, X_scaled=None, probabilities=None) -> list:
        """
        Predicts and explains a batch of FlowFeatureRecords using SHAP.
        Returns a list of explanation dictionaries corresponding 1-to-1 with records.
        """
        if not records:
            return []

        if X_scaled is None:
            vectors = []
            for r in records:
                _, v = r.to_model_features(self.feature_names)
                vectors.append(v)
            X_raw = pd.DataFrame(vectors, columns=self.feature_names)
            X_scaled = self.preprocessor.transform(X_raw)

        if probabilities is None:
            probabilities = self.model.predict_proba(X_scaled)

        shap_values_out = self.explainer.shap_values(X_scaled)

        if isinstance(shap_values_out, list):
            shap_attack = shap_values_out[1]
        elif len(shap_values_out.shape) == 3:
            shap_attack = shap_values_out[:, :, 1]
        else:
            shap_attack = shap_values_out

        explanations = []
        for idx in range(len(records)):
            prob_attack = float(probabilities[idx][1])
            label = 1 if prob_attack > 0.5 else 0
            prediction_str = "attack" if label == 1 else "normal"

            row_shap = shap_attack[idx]
            contributions = {}
            for i, name in enumerate(self.feature_names):
                contributions[name] = float(row_shap[i])

            sorted_features = sorted(contributions.items(), key=lambda item: abs(item[1]), reverse=True)
            top_features = [{"feature": k, "contribution": v} for k, v in sorted_features]

            top_feature_name = sorted_features[0][0]
            top_feature_val = sorted_features[0][1]
            if top_feature_val > 0:
                direction_str = "pushes the prediction toward an Attack classification"
            else:
                direction_str = "pushes the prediction toward a Normal classification"

            confidence_to_print = prob_attack if label == 1 else (1.0 - prob_attack)
            explanation = (
                f"The flow was classified as '{prediction_str}' with {confidence_to_print:.1%} confidence. "
                f"The most influential feature was '{top_feature_name}', which contributed {top_feature_val:+.4f} "
                f"to the model's predicted attack probability, meaning it {direction_str}."
            )
            explanations.append({
                "prediction": prediction_str,
                "label": label,
                "confidence": float(prob_attack) if label == 1 else float(1.0 - prob_attack),
                "feature_contributions": contributions,
                "top_features": top_features,
                "human_explanation": explanation
            })

        return explanations

import os
import logging
import numpy as np
import joblib
from pathlib import Path
from sdn.features.schema import FlowFeatureRecord, load_model_feature_names

logger = logging.getLogger(__name__)

DEFAULT_MODELS_DIR = str(Path(__file__).resolve().parent.parent.parent / "ai" / "models")

class IntrusionPredictor:
    def __init__(self, models_dir: str = DEFAULT_MODELS_DIR):
        self.models_dir = Path(models_dir)
        
        preprocessor_path = self.models_dir / "preprocessor.joblib"
        model_path = self.models_dir / "intrusion_detector.joblib"
        
        if not preprocessor_path.exists() or not model_path.exists():
            raise FileNotFoundError("Model or preprocessor artifact not found in models_dir.")
            
        logger.info(f"Loading preprocessing pipeline from {preprocessor_path}...")
        from ai.training.preprocessor import IntrusionPreprocessor
        self.preprocessor = IntrusionPreprocessor.load(str(preprocessor_path))
        
        logger.info(f"Loading neural network model from {model_path}...")
        self.model = joblib.load(model_path)
        
        logger.info("Predictor successfully initialized.")

    def predict(self, record: FlowFeatureRecord) -> dict:
        """
        Takes a single network flow record, applies preprocessing, and runs inference.
        """
        # Use canonical model feature extraction (Phase 1)
        X_df, feature_vector = record.to_model_features(load_model_feature_names(self.models_dir))
        
        # The preprocessor handles the DataFrame or we can use the numpy array
        # X_df is shape (1, 7)
        X_raw = X_df.values
        
        # Preprocess
        X_scaled = self.preprocessor.transform(X_raw)
        
        # Inference
        probability = float(self.model.predict_proba(X_scaled)[0][1])
        label = 1 if probability > 0.5 else 0
        prediction_str = "attack" if label == 1 else "normal"
        
        return {
            "prediction": prediction_str,
            "label": label,
            "confidence": probability if label == 1 else (1.0 - probability),
            "features": feature_vector
        }

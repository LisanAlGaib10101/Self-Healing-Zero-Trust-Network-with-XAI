import logging
from pathlib import Path

try:
    import pandas as pd
    import numpy as np
    import joblib
    from sklearn.preprocessing import StandardScaler
except ImportError:
    pd = None
    np = None
    joblib = None
    StandardScaler = None

logger = logging.getLogger(__name__)

class FeaturePreprocessor:
    """
    Handles scaling and normalization of numerical SDN features
    for the future AI intrusion detection model.
    """
    def __init__(self, scaler_path: str = "data/scaler.pkl"):
        self.scaler_path = Path(scaler_path)
        self.scaler = None
        
        if StandardScaler is None:
            logger.warning("[PREPROCESS] scikit-learn is not installed. Preprocessing will be a no-op.")
            return
            
        if self.scaler_path.exists():
            try:
                self.scaler = joblib.load(self.scaler_path)
                logger.info(f"[PREPROCESS] Loaded existing scaler from {self.scaler_path}")
            except Exception as e:
                logger.error(f"[PREPROCESS] Failed to load scaler: {e}")
        else:
            self.scaler = StandardScaler()

    def preprocess_record(self, record_array: list) -> list:
        """
        Preprocesses a single numerical record (list).
        If the scaler is not fitted (e.g. during real-time extraction without a model),
        it returns the array as-is.
        """
        if self.scaler is None or np is None:
            return record_array
            
        try:
            # Check if scaler is fitted by accessing a fitted attribute
            _ = self.scaler.scale_
            # Reshape for single sample
            arr = np.array(record_array)
            reshaped = arr.reshape(1, -1)
            scaled = self.scaler.transform(reshaped)
            return scaled.flatten().tolist()
        except AttributeError:
            # Scaler is not yet fitted with training data
            return record_array

    def fit_and_save(self, data_file: str = "data/flow_records.csv"):
        """
        Fits the scaler on the collected dataset and saves it for real-time inference.
        """
        if self.scaler is None:
            return
            
        try:
            df = pd.read_csv(data_file)
            # Define numerical columns matching to_numpy() output
            num_cols = [
                'in_port', 'ip_proto', 'tcp_src', 'tcp_dst', 'udp_src', 'udp_dst',
                'duration_sec', 'packet_count', 'byte_count', 'packet_rate', 'byte_rate', 'avg_packet_size'
            ]
            
            # Drop rows with missing crucial numerics, fill empty ports with 0
            df[num_cols] = df[num_cols].fillna(0)
            
            self.scaler.fit(df[num_cols])
            
            self.scaler_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self.scaler, self.scaler_path)
            logger.info(f"[PREPROCESS] Scaler fitted and saved to {self.scaler_path}")
        except Exception as e:
            logger.error(f"[PREPROCESS] Failed to fit scaler: {e}")

import pandas as pd
import numpy as np
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class DatasetLoader:
    def __init__(self, filepath: str):
        self.filepath = Path(filepath)
        
        # Exact feature mapping approved in Phase 4A
        self.live_features = [
            'Protocol',         # ip_proto
            'Flow Duration',    # duration_sec * 1e6
            'Tot Fwd Pkts',     # packet_count
            'TotLen Fwd Pkts',  # byte_count
            'Flow Byts/s',      # byte_rate
            'Flow Pkts/s',      # packet_rate
            'Fwd Pkt Len Mean'  # avg_packet_size
        ]
        
        # Label mapping approved in Phase 4A
        self.label_mapping = {
            0: 'Normal',
            1: 'DDoS',
            2: 'Probe',
            3: 'DoS',
            4: 'Brute Force',
            5: 'Web Attack',
            6: 'Botnet',
            7: 'U2R / Exploitation'
        }

    def load_clean_data(self):
        """
        Loads the dataset, handles duplicates, selects features, and produces binary labels.
        Returns:
            X (pd.DataFrame): The selected 7 features.
            y (pd.Series): The binary target (0=Normal, 1=Attack).
            y_multi (pd.Series): The original multi-class labels for analysis.
        """
        if not self.filepath.exists():
            raise FileNotFoundError(f"Dataset not found at {self.filepath}")
            
        logger.info(f"Loading dataset from {self.filepath}")
        df = pd.read_csv(self.filepath, low_memory=False)
        logger.info(f"Raw row count: {len(df)}")
        
        # Duplicate/Ambiguous Row Handling
        # 1. Identify ambiguous features (identical features, different labels)
        feature_cols = [col for col in df.columns if col != 'Label']
        label_counts = df.groupby(feature_cols)['Label'].nunique()
        ambiguous_features = label_counts[label_counts > 1].index
        
        if len(ambiguous_features) > 0:
            # Drop all rows that match these ambiguous feature vectors
            # A fast way is to create a mask
            mask = df.set_index(feature_cols).index.isin(ambiguous_features)
            logger.info(f"Removing {mask.sum()} rows belonging to {len(ambiguous_features)} ambiguous feature groups.")
            df = df[~mask]
            
        # 2. Drop exact duplicates
        df = df.drop_duplicates()
        logger.info(f"Final clean row count: {len(df)}")
        
        # Label mappings
        # Binary: 0 = Normal, 1-7 = Attack
        y_multi = df['Label'].copy()
        y_binary = (df['Label'] > 0).astype(int)
        
        logger.info(f"Binary class distribution:\n{y_binary.value_counts()}")
        
        # Feature Selection
        # We enforce the exact 7 features required for live compatibility
        missing_features = [f for f in self.live_features if f not in df.columns]
        if missing_features:
            raise ValueError(f"Dataset is missing required features: {missing_features}")
            
        X = df[self.live_features].copy()
        
        return X, y_binary, y_multi

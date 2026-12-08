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
        
        # InSDN numeric label codes. Verified against the class sizes in
        # 48_features.csv, which match the InSDN paper's per-class counts:
        # 1=121,942 (DDoS), 2=53,616 (DoS), 3=1,405 (BFA), 4=192 (Web),
        # 5=98,129 (Probe), 6=164 (Botnet), 7=17 (U2R).
        self.label_mapping = {
            0: 'Normal',
            1: 'DDoS',
            2: 'DoS',
            3: 'Brute Force',
            4: 'Web Attack',
            5: 'Probe',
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
        
        missing_features = [f for f in self.live_features if f not in df.columns]
        if missing_features:
            raise ValueError(f"Dataset is missing required features: {missing_features}")

        # Duplicate/ambiguous handling is done on the 7 features the model
        # actually uses. De-duplicating on all 48 columns first (the old
        # behaviour) left ~27k rows that are identical in the 7 used features,
        # which leaked copies across the train/test split.
        df = df[self.live_features + ['Label']]
        df = df.assign(_binary=(df['Label'] > 0).astype(int))
        conflict = df.groupby(self.live_features)['_binary'].transform('nunique') > 1
        if conflict.any():
            logger.info(f"Removing {int(conflict.sum())} rows whose 7-feature vector appears with both Normal and Attack labels.")
            df = df[~conflict]
        df = df.drop_duplicates(subset=self.live_features)
        df = df.drop(columns=['_binary'])
        logger.info(f"Final clean row count: {len(df)}")

        # Label mappings
        # Binary: 0 = Normal, 1-7 = Attack
        y_multi = df['Label'].copy()
        y_binary = (df['Label'] > 0).astype(int)
        
        logger.info(f"Binary class distribution:\n{y_binary.value_counts()}")
        
        X = df[self.live_features].copy()
        
        return X, y_binary, y_multi

import joblib
import logging
from pathlib import Path
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer

logger = logging.getLogger(__name__)

class IntrusionPreprocessor:
    def __init__(self):
        # The pipeline handles missing values (just in case) and scales the features
        self.pipeline = Pipeline([
            ('imputer', SimpleImputer(strategy='constant', fill_value=0.0)),
            ('scaler', StandardScaler())
        ])
        
    def fit(self, X_train):
        """Fits the preprocessing pipeline on the training data ONLY."""
        logger.info("Fitting preprocessing pipeline on training data...")
        self.pipeline.fit(X_train)
        return self
        
    def transform(self, X):
        """Transforms the data using the fitted pipeline."""
        return self.pipeline.transform(X)
        
    def fit_transform(self, X_train):
        """Fits and transforms the training data."""
        return self.fit(X_train).transform(X_train)
        
    def save(self, filepath: str):
        """Saves the fitted pipeline to disk."""
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.pipeline, path)
        logger.info(f"Saved preprocessing pipeline to {path}")
        
    @classmethod
    def load(cls, filepath: str):
        """Loads a fitted pipeline from disk."""
        instance = cls()
        instance.pipeline = joblib.load(filepath)
        return instance

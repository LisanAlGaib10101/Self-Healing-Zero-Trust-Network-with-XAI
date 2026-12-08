import json
import logging
import joblib
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, 
    f1_score, confusion_matrix, roc_auc_score
)

from ai.training.dataset_loader import DatasetLoader
from ai.training.preprocessor import IntrusionPreprocessor

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def evaluate_model(name, y_true, y_pred, y_prob=None):
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    f1 = f1_score(y_true, y_pred)
    
    logger.info(f"--- {name} Results ---")
    logger.info(f"Accuracy:  {acc:.4f}")
    logger.info(f"Precision: {prec:.4f}")
    logger.info(f"Recall:    {rec:.4f} (ATTACK RECALL)")
    logger.info(f"F1 Score:  {f1:.4f}")
    
    if y_prob is not None:
        try:
            roc = roc_auc_score(y_true, y_prob)
            logger.info(f"ROC-AUC:   {roc:.4f}")
        except ValueError:
            pass
            
    cm = confusion_matrix(y_true, y_pred)
    logger.info(f"Confusion Matrix:\n{cm}")
    
    tn, fp, fn, tp = cm.ravel()
    logger.info(f"False Positives: {fp}")
    logger.info(f"False Negatives: {fn} (MISSED ATTACKS)")
    logger.info("-" * 30)
    
    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "false_positives": int(fp),
        "false_negatives": int(fn)
    }

def main():
    dataset_path = str(Path(__file__).resolve().parent.parent.parent / "ai" / "data" / "InSDN dataset files" / "48_features.csv")
    
    # 1. Load Data
    loader = DatasetLoader(dataset_path)
    X, y, y_multi = loader.load_clean_data()
    
    # 2. Split Data (70% Train, 15% Val, 15% Test)
    X_temp, X_test, y_temp, y_test = train_test_split(X, y, test_size=0.15, stratify=y, random_state=42)
    X_train, X_val, y_train, y_val = train_test_split(X_temp, y_temp, test_size=0.17647, stratify=y_temp, random_state=42)
    
    logger.info(f"Train size: {len(X_train)} | Val size: {len(X_val)} | Test size: {len(X_test)}")
    
    # 3. Preprocessing
    preprocessor = IntrusionPreprocessor()
    X_train_scaled = preprocessor.fit_transform(X_train)
    X_val_scaled = preprocessor.transform(X_val)
    X_test_scaled = preprocessor.transform(X_test)
    
    # 4. Baseline Model (Random Forest)
    logger.info("Training Baseline Random Forest...")
    rf = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)
    rf.fit(X_train_scaled, y_train)
    
    rf_preds = rf.predict(X_test_scaled)
    rf_probs = rf.predict_proba(X_test_scaled)[:, 1]
    rf_metrics = evaluate_model("Baseline Random Forest", y_test, rf_preds, rf_probs)
    
    # 5. Neural Network (MLPClassifier instead of Keras due to ARM64 constraints)
    logger.info("Training Neural Network (MLPClassifier)...")
    
    model = MLPClassifier(
        hidden_layer_sizes=(64, 32),
        activation='relu',
        solver='adam',
        max_iter=30,
        early_stopping=True,
        validation_fraction=0.1,
        random_state=42,
        verbose=True
    )
    
    model.fit(X_train_scaled, y_train)
    
    # 6. Evaluate Neural Network
    nn_probs = model.predict_proba(X_test_scaled)[:, 1]
    nn_preds = model.predict(X_test_scaled)
    nn_metrics = evaluate_model("Neural Network", y_test, nn_preds, nn_probs)
    
    # 7. Save Artifacts
    models_dir = Path(__file__).resolve().parent.parent.parent / "ai" / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    
    rf_model_path = models_dir / "rf_intrusion_detector.joblib"
    joblib.dump(rf, rf_model_path)
    logger.info(f"Saved RF model to {rf_model_path}")
    
    model_path = models_dir / "intrusion_detector.joblib"
    joblib.dump(model, model_path)
    logger.info(f"Saved NN model to {model_path}")
    
    preprocessor_path = models_dir / "preprocessor.joblib"
    preprocessor.save(str(preprocessor_path))
    
    metadata = {
        "source": "insdn",
        # The live controller (RiskEngine -> ShapExplainer) loads the Random
        # Forest (rf_intrusion_detector.joblib). The MLP is saved for comparison
        # only; nothing in the live path loads it.
        "model_type": "random_forest",
        "features": loader.live_features,
        "label_mapping": loader.label_mapping,
        "metrics": {
            "baseline": rf_metrics,
            "neural_network_not_used_live": nn_metrics
        },
        "note": ("InSDN-trained. Does not transfer to the Mininet lab network "
                 "(see reports/live_training_report.json); use ai.training.train_live for the live model.")
    }
    
    with open(models_dir / "model_metadata.json", "w") as f:
        json.dump(metadata, f, indent=4)
        
    logger.info("Phase 4A Pipeline Complete.")

if __name__ == "__main__":
    main()

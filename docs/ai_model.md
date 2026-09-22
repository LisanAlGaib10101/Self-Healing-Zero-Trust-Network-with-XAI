# AI Model Documentation (Phase 4A)

## Architecture

The AI intrusion detection system is an offline-trained binary classifier based on the InSDN dataset. 

Because Keras/PyTorch dependencies failed to install reliably in the WSL ARM64 environment, the neural network was implemented using `scikit-learn`'s `MLPClassifier`. This fulfills the requirements of a small feed-forward neural network for a BTech prototype while maintaining excellent compatibility and performance.

*   **Inputs**: 7 continuous numeric features extracted from OpenFlow statistics.
*   **Outputs**: Binary label (0 = Normal, 1 = Attack) and confidence score.
*   **Preprocessing**: Missing values are imputed with `0.0`, and all features are scaled to zero mean and unit variance using `StandardScaler`.

## Live Feature Approximations

Because the InSDN dataset calculates some features bidirectionally (e.g., measuring total bytes across both forward and backward paths) while our live OpenFlow pipeline tracks statistics unidirectionally, the following features are mathematical approximations of the original dataset features:

| Dataset Feature | Live Feature | Approximation Details |
| :--- | :--- | :--- |
| `TotLen Fwd Pkts` | `byte_count` | OpenFlow byte_count includes Ethernet L2 headers, whereas packet-level sniffers may only count L3/L4 payload. |
| `Flow Byts/s` | `byte_rate` | Unidirectional rate vs Bidirectional rate. |
| `Flow Pkts/s` | `packet_rate` | Unidirectional rate vs Bidirectional rate. |
| `Fwd Pkt Len Mean`| `avg_packet_size`| Includes L2 headers. |
| `Flow Duration` | `duration_sec` | InSDN is in microseconds. Live telemetry must be multiplied by `1,000,000`. |

## Data Preparation

*   **Initial Size**: 343,889 rows.
*   **Duplicate Handling**: 1,126 ambiguous rows (identical features, different labels) were completely dropped. All exact duplicates were subsequently dropped.
*   **Clean Size**: 176,340 rows.
*   **Split Strategy**: 70% Train, 15% Validation, 15% Test (Stratified by label to maintain the 64% / 36% attack-to-normal distribution).
*   **Data Leakage Prevention**: The `StandardScaler` was strictly fitted on the 70% Train split.

## Performance Evaluation

The model was tested exclusively on the 15% held-out test set (26,451 rows).

### Neural Network (MLPClassifier)
*   **Accuracy**: 93.65%
*   **Precision**: 92.19%
*   **Recall (Attack Detection Rate)**: 98.49% (Critical for security)
*   **F1 Score**: 95.24%
*   **ROC-AUC**: 96.51%
*   **False Negatives (Missed Attacks)**: 257 out of ~17,000 attack flows.
*   **False Positives**: 1,422

### Baseline (Random Forest)
*   **Accuracy**: 98.28%
*   **Recall**: 98.97%
*   **False Negatives**: 175

Although the Random Forest baseline achieved slightly higher metrics (common for tabular network data), the Neural Network serves as the primary system, fulfilling the prototype requirement for an expandable deep learning architecture.

## Saved Artifacts

Artifacts are saved in `ai/models/` using `joblib`.
*   `preprocessor.joblib`: The fitted pipeline.
*   `intrusion_detector.joblib`: The trained Neural Network.
*   `model_metadata.json`: Feature mapping, label semantics, and evaluation metrics.

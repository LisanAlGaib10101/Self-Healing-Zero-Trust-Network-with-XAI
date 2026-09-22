# Explainability Architecture (Phase 5)

## Overview

The Explainable AI (XAI) subsystem bridges the gap between raw intrusion detection and human-understandable security alerts. Instead of simply blocking a flow and leaving network administrators in the dark, the controller provides mathematical justification for its automated decisions using SHAP (SHapley Additive exPlanations).

## Model Selection

**Primary IDS Model**: `RandomForestClassifier`
*   **Reasoning**: Following Phase 4A evaluation, the Random Forest model outperformed the `MLPClassifier` Neural Network across almost all metrics, achieving `98.28%` accuracy and `98.97%` attack recall. In tabular cybersecurity datasets, tree-based models frequently outperform deep learning. 
*   **Explainability Synergy**: Tree-based models are fully supported by SHAP's highly optimized `TreeExplainer`, which guarantees exact Shapley values in polynomial time rather than relying on slower, approximated methods (like `KernelExplainer`).

## Architecture & Data Flow

1.  **Input**: A live `FlowFeatureRecord` is captured by the SDN monitoring module.
2.  **Conversion**: The live `duration_sec` is strictly multiplied by `1,000,000` to match the microsecond scale of the InSDN training data.
3.  **Preprocessing**: The 7 features are extracted and passed through the `StandardScaler` fitted exclusively on the training data.
4.  **Prediction**: The Random Forest model outputs a classification (Normal/Attack) and a probability confidence score.
5.  **Explanation**: The scaled feature vector is passed to `shap.TreeExplainer`.
6.  **Output**: A human-readable text justification is generated, highlighting the specific feature that pushed the decision furthest in its respective direction.

## Feature Ordering

The explainability pipeline securely enforces the exact feature sequence established during Phase 4A:
1. `Protocol`
2. `Flow Duration`
3. `Tot Fwd Pkts`
4. `TotLen Fwd Pkts`
5. `Flow Byts/s`
6. `Flow Pkts/s`
7. `Fwd Pkt Len Mean`

## SHAP Interpretation

*   **Native Output Space**: Because we are utilizing `shap.TreeExplainer` directly against a scikit-learn `RandomForestClassifier` without specifying a link function, the resulting SHAP values natively correspond to the model's output probability space (the fraction of positive samples at the leaf nodes). This has been mathematically verified via `base_value + sum(shap_values) = predict_proba[1]`.
*   **Directionality**: 
    *   A **positive (+)** SHAP contribution directly increases the model's predicted probability of an **Attack**.
    *   A **negative (-)** SHAP contribution directly decreases the probability, pushing the model's prediction toward **Normal**.
*   **Prediction vs Explanation**: The final model prediction (e.g., Attack/Normal) is based on the aggregate sum of all base values and SHAP contributions passing a threshold. The explanation simply breaks down which individual features carried the most weight in that aggregate sum.

## Limitations

*   **Feature Approximations**: The SHAP explanation highlights statistical discrepancies (e.g., "high packet count"). However, because our live OpenFlow pipeline uses unidirectional feature approximations of bidirectional InSDN dataset features, the explanation is constrained to unidirectional metrics.
*   **Computational Overhead**: While `TreeExplainer` is fast, extracting exact SHAP values for every single packet flow in a highly congested network might introduce latency. In subsequent phases, explanation generation could be decoupled from the critical blocking path, running asynchronously.

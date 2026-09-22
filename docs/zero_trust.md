# Zero Trust Risk & Security Engine (Phase 6)

## Overview
Phase 6 shifts the project from a standard AI Intrusion Detection System (IDS) into a true Zero Trust (ZT) architecture. In a traditional IDS, an AI model outputs an attack probability, and a threshold dictates a binary BLOCK or ALLOW response. 

Under Zero Trust, identity and trust are never static. A known endpoint is not automatically trusted, and an unknown endpoint is not automatically malicious. Instead, every single flow is continuously evaluated against a multi-dimensional risk model that tracks identity uncertainty, AI probability, and historical behavior.

## The Risk Model

The Zero Trust Risk Engine computes a deterministic `Risk Score` (R) bounded strictly between `0` and `100`.

$$R = 100 \times (w_{ai} \times R_{ai} + w_c \times R_c + w_h \times R_h)$$

Where the weights ($w$) define the security policy constraints (configurable via `config.yaml`).

### 1. AI Risk ($R_{ai}$)
*   **Definition**: The raw attack probability $P(Attack)$ outputted by the Random Forest model.
*   **Role**: Serves as the primary indicator of immediate malicious activity. 
*   **Weight**: $0.60$

### 2. Context Risk ($R_c$)
*   **Definition**: The uncertainty regarding the endpoint's identity (`eth_src`). 
*   **Zero Trust Principle**: In an enterprise, unknown MACs or unauthenticated users carry uncertainty. Here, if an endpoint has never been observed, it receives a maximum context penalty ($0.5$). If the endpoint is known (has sent traffic previously), it avoids this penalty. Crucially, a known endpoint still relies on AI and historical risk to establish trust.
*   **Weight**: $0.10$

### 3. Historical Risk ($R_h$)
*   **Definition**: A decaying memory of past suspicious activity.
*   **Increase**: If an endpoint triggers an elevated AI probability ($P(Attack) > 0.5$), its historical risk increases proportionally.
*   **Decay (Benign Recovery)**: If an endpoint exhibits benign behavior, its historical risk decays exponentially over time according to $H(t) = H_{prev} \times e^{-\lambda \Delta t}$. This allows an endpoint that was temporarily compromised or misbehaving to organically recover trust over time.
*   **Weight**: $0.30$

## Trust States & Thresholds

Based on $R$, the system deterministically assigns a `TrustState` and generates a `SecurityDecision`.

| Risk Score ($R$) | Trust State | Action | SHAP Generated? |
| :--- | :--- | :--- | :--- |
| `0 <= R < 40` | `TRUSTED` | ALLOW | No (Optimization) |
| `40 <= R < 70` | `MONITOR` | LOG | Yes (Auditable) |
| `70 <= R <= 100` | `BLOCKED` | BLOCK | Yes (Actionable) |

## Performance Optimization (SHAP Triggering)
Generating exact Shapley values via `TreeExplainer` is computationally heavy. Since the vast majority of network traffic is benign ($R < 40$), the Zero Trust engine bypasses SHAP computation for `TRUSTED` flows. It exclusively generates SHAP explanations when the risk score enters `MONITOR` or `BLOCKED` states. This guarantees that every escalated security decision is human-auditable without crippling the SDN controller's throughput.

## Phase 7 Interface
The Zero Trust engine does **not** install OpenFlow rules directly. It preserves separation of concerns by yielding a `SecurityDecision` object. Phase 7 (Self-Healing) will subscribe to these objects and translate `BLOCK` actions into reactive OpenFlow drop rules, ensuring network self-healing capabilities are decoupled from risk evaluation logic.

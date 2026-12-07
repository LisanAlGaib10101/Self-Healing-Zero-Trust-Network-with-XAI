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
The Zero Trust engine does **not** install OpenFlow rules directly. It preserves separation of concerns by yielding a `SecurityDecision` object. Phase 7 (Self-Healing) will subscribe to these objects and translate `BLOCK` actions into reactive OpenFlow drop rules, ensring network self-healing capabilities are decoupled from risk evaluation logic.

## Trust Lifecycle (UNKNOWN warmup)

This is a simplified, behavior-based approximation of Zero Trust; it does not include identity verification or authentication.

Two notions of "state" exist and must not be confused:

- **`TrustState`** (`TRUSTED` / `MONITOR` / `BLOCKED`): the per-decision output of the RiskEngine. Unchanged by the lifecycle.
- **`LifecycleState`**: the endpoint's state over time, kept per source MAC by `StateManager` (`security/zero_trust/state_manager.py`).

A "clean" observation is a decision whose final risk is below the monitor threshold (`TrustState.TRUSTED`). `UNKNOWN` is never a blocking condition: an UNKNOWN endpoint is scored with the same formula and thresholds, and only a BLOCKED decision moves it to `BLOCKED`. ICMP and non-IPv4 traffic never reach the RiskEngine, so they never create or change lifecycle state.

### State machine

```mermaid
stateDiagram-v2
    [*] --> UNKNOWN: new endpoint (initial_state UNKNOWN)
    [*] --> TRUSTED: new endpoint (initial_state TRUSTED, legacy)
    UNKNOWN --> TRUSTED: warmup_observations consecutive clean decisions
    UNKNOWN --> UNKNOWN: MONITOR decision, clean streak reset
    UNKNOWN --> BLOCKED: BLOCKED decision (risk >= block threshold)
    TRUSTED --> MONITORING: risk >= monitor threshold
    MONITORING --> TRUSTED: clean decision
    TRUSTED --> BLOCKED: risk >= block threshold
    MONITORING --> BLOCKED: risk >= block threshold
    BLOCKED --> RECOVERY_MONITORING: DROP rule installed (cooldown = hard_timeout)
    RECOVERY_MONITORING --> RECOVERED: recovery_clean_observations clean decisions after DROP rule ended
    RECOVERY_MONITORING --> BLOCKED: risk >= block threshold
    RECOVERED --> TRUSTED: stable for recovered_hold_seconds
    RECOVERED --> MONITORING: risk >= monitor threshold
```

Every transition is logged at INFO: `[ZT-LIFECYCLE] <mac> (<ip>): <old> -> <new> | <reason> | clean_streak=<n>`.

### Config keys (`config/config.yaml`, `security.zero_trust.lifecycle`)

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `initial_state` | `UNKNOWN` | `UNKNOWN` (must earn trust) or `TRUSTED` (restores legacy behavior). |
| `warmup_observations` | `3` | Consecutive clean decisions for `UNKNOWN -> TRUSTED` (integer >= 1). |
| `recovery_clean_observations` | `3` | Clean decisions after the DROP rule ends for `RECOVERY_MONITORING -> RECOVERED` (integer >= 1). |
| `recovered_hold_seconds` | `30` | Stable time for `RECOVERED -> TRUSTED` (number >= 0). |

The post-block cooldown is not a separate key: it is the existing `self_healing.hard_timeout_seconds` (60 s) DROP rule. Invalid values raise `ValueError` naming the offending key when the RiskEngine loads.

### DECISION payload (additive, optional)

`lifecycle_state`, `previous_lifecycle_state` and `clean_streak` are added to the DECISION event and its SSE broadcast. They are **not** persisted: the SQLite schema is unchanged, so decisions fetched later from the REST API do not include them.

## Block Confirmation (false-positive reduction)

A single borderline decision no longer blocks a host. Per endpoint (source MAC), the RiskEngine counts consecutive decisions whose `final_risk_score` is at or above the block threshold (70).

- A BLOCK (`trust_state=BLOCKED`, `action=BLOCK`) is issued only when the count reaches `block_confirmations` (default 3) within `confirmation_window_seconds` (default 30), measured with the injectable clock. The window is sliding: only decisions no older than the window count.
- Any decision below the block threshold resets the count. Counts older than the window are discarded.
- Unconfirmed high-risk decisions are downgraded to `trust_state=MONITOR`, `action=LOG` and logged as `[ZT-CONFIRM] endpoint X: high-risk n/K, block pending`. The confirming decision is logged as `block confirmed`.
- The lifecycle does not move to BLOCKED until the block is confirmed (it is driven by the downgraded decision).
- The underlying `final_risk_score` is never altered. The optional additive field `block_confirmation` (for example `"2/3"`) is added to the DECISION payload (SSE only, not persisted) for decisions at or above the block threshold when `block_confirmations > 1`.

### Config keys (`security.zero_trust`)

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `block_confirmations` | `3` | Consecutive high-risk decisions required to block (integer >= 1). `1` reproduces the old immediate-block behavior exactly. |
| `confirmation_window_seconds` | `30` | Window in which those decisions must fall (number > 0). |

Invalid values raise `ValueError` when the RiskEngine loads.

### Reaction-time trade-off

Flow statistics are polled roughly every 5 seconds, so a block now needs K high-risk polls: with the defaults, roughly 10-15 seconds of sustained high risk instead of one poll. Real floods are still blocked; they are simply confirmed over a few polls.

This reduces false blocks from isolated borderline scores; it does not correct the model's scoring of small flows.

## Decision Granularity & Per-Poll Evidence

In high-concurrency environments, multiple connections from an endpoint scored in the same 5-second polling cycle could previously inflate historical risk and satisfy block confirmation simultaneously (e.g., three flows in one 190 ms poll satisfying `block_confirmations=3`).

To resolve this, evidence is now tracked per polling cycle:
- **Per-Cycle History**: With a `cycle_id`, the historical risk increment for an endpoint in one polling cycle totals `penalty_alpha * (maximum AI probability seen in that cycle)`, regardless of how many individual flows were evaluated. Successive flows in the same cycle only apply the incremental difference if a later flow has a higher probability.
- **Per-Cycle Confirmation Rule**: An endpoint's polling cycle counts as high-risk when *any* decision in that cycle has `final_risk_score >= block_threshold`. The confirmation count tracks consecutive high-risk cycles within `confirmation_window_seconds`. A gap cycle (no high-risk decision, or no decisions at all) resets the count. A lower-scoring flow within a high-risk cycle does not reset the count by itself. Unconfirmed high-risk decisions are downgraded to `MONITOR`/`LOG` with log format `[ZT-CONFIRM] endpoint X: high-risk cycle n/K, block pending|confirmed`.

### Startup Configuration Visibility

To make stale or misconfigured controller processes immediately visible on startup, the `RiskEngine` logs its active security parameters upon initialization:
```
[ZT-CONFIG] block_confirmations=X confirmation_window_seconds=Y block_threshold=Z monitor_threshold=W block_scope=S config=<path>
```

### Optional Block Scope (`security.self_healing.block_scope`)

| Scope | Default | Description & Match Criteria |
| :--- | :--- | :--- |
| `five_tuple` | **Yes** (Default) | Matches exact 5-tuple (`eth_type`, `ipv4_src`, `ipv4_dst`, `ip_proto`, `tcp_src`/`udp_src`, `tcp_dst`/`udp_dst`). Blocks only the specific offending connection. |
| `src_dst_service` | No (Optional) | Matches `eth_type`, `ipv4_src`, `ipv4_dst`, `ip_proto`, and destination port only; omits source port. Deduplication hash ignores the client ephemeral port. |

**Trade-off**: A wider block scope (`src_dst_service`) prevents port-hopping attacks where a malicious host opens new ephemeral ports to bypass existing drop rules. However, it can cut off legitimate traffic to that service from the host if the intrusion detection model produces a false positive.

This reduces false blocks from bursts of connections; it does not correct the model's scoring of small flows.


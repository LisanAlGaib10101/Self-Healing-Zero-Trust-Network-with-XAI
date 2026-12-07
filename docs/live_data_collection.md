# Live Data Collection and Baseline Evaluation Guide

## 1. Why Live Data Collection Is Needed

### The Training Data Bias Problem
The project's deployed Random Forest model was trained on the **CIC-InSDN** dataset. In that dataset, TCP flows with $\le 4$ packets are overwhelmingly malicious: **107,973 attack rows vs 12,064 normal rows (~90% attack distribution)**. 

Because of this class imbalance in the training corpus, the tree-based classifier learned the spurious association:
$$\text{Small TCP Flow (1--4 packets)} \implies \text{High Attack Probability } (0.76 - 0.80)$$

In our live Mininet SDN testbed, standard legitimate communications—such as interactive shell commands, light health checks, or `echo hello | nc` test connections (4 packets, 270 bytes)—are scored as attacks by the ML model.

### Limits of Threshold Calibration
No threshold tuning or confirmation window can eliminate this flaw:
- Setting the BLOCK threshold to 80 or 85 risks allowing actual floods.
- Historical risk aggregation compounds across repeated legitimate sessions.
- SHAP explanations verify that `Protocol` and small packet sizes dominate feature importance.

To fix this honestly without hardcoding exceptions or compromising the Zero Trust architecture, we must collect genuine, ground-truth labeled network traffic directly from our Mininet testbed and retrain the intrusion detection model (Phase Part 2).

---

## 2. Traffic Scenarios and Labels

The traffic runner (`tools/collect_traffic.py`) implements 16 standardized scenarios across TCP and UDP protocols (12 benign and 4 attack), separated by a 15-second idle gap so OpenFlow tables expire and polling cycles do not overlap.

### Why Benign Diversity Is Critical
In network traffic collection, flood attack scenarios (such as `tcp_syn_flood_random`) generate thousands of OpenFlow flow records per run (e.g., 2,800+ one-packet flows). In contrast, standard benign interactions generate far fewer flows. If the training data contains only a couple of simple benign scenarios, the resulting dataset exhibits extreme class imbalance (e.g., 21:1 attack to benign ratio), and attack rows consist almost entirely of 1-packet flows. Under such conditions, a retrained model risks learning the trivial, erroneous association:
$$\text{Single-packet or tiny flow} \implies \text{Attack}$$

To provide a robust feature distribution where benign flows exhibit varied packet counts, duration, byte rates, parallel streams, keepalive intervals, and single-datagram patterns, 6 additional benign diversity scenarios were added to the runner, each designed to yield $\ge 60$ flow records per run.

### Benign Scenarios (Label: `benign`)
| Scenario Name | Protocol | Port | Tools | Description & Bounds |
| :--- | :--- | :--- | :--- | :--- |
| `tcp_small_nc` | TCP (6) | 5001 | `nc` | 20 sequential small TCP messages (`hello $i`), spaced 0.2s apart. |
| `tcp_varied_nc` | TCP (6) | 5001 | `nc` | Varied payload sizes (50B, 200B, 1000B, 4000B), 5 messages per size. |
| `tcp_bulk_iperf3` | TCP (6) | 5201 | `iperf3` | Continuous bulk TCP stream for 5 seconds. |
| `udp_iperf3` | UDP (17) | 5201 | `iperf3` | UDP throughput benchmark at 5 Mbps for 5 seconds. |
| `udp_small_nc` | UDP (17) | 5002 | `nc` | 20 sequential UDP datagrams (`udp msg $i`), spaced 0.2s apart. |
| `http_curl` | TCP (6) | 8080 | `curl`, `python3` | HTTP transfers from Python `http.server` for files of 500B, 15KB, and 100KB. |
| `tcp_short_conn` | TCP (6) | 5003 | `nc` | ~100 short TCP connections with tiny payloads at 0.05s intervals ($\ge 60$ flows). |
| `tcp_parallel_iperf3` | TCP (6) | 5202 | `iperf3` | Parallel TCP transfer via `iperf3 -P 4` for 10s. |
| `http_small_files` | TCP (6) | 8081 | `curl`, `python3` | HTTP downloads looping over 20 small files + 2 large files via `http.server`. |
| `udp_single_datagram` | UDP (17) | varied | `nc` | Single small datagrams sent to 70 varied ports (6001–6070) at 1–5 pkts/s. |
| `udp_iperf3_varied` | UDP (17) | 5203 | `iperf3` | UDP transfers across varied bitrates (500k, 1M, 2M, 5M). |
| `tcp_idle_keepalive` | TCP (6) | 5004 | `nc`, `python3` | 15 concurrent TCP connections kept open ~20s, pulsing tiny bytes every 3.5s. |

### Attack Scenarios (Label: `attack`)
All attack scenarios target Mininet hosts (`10.0.0.x`) and are strictly bounded in rate and duration to keep the virtual machine responsive:
| Scenario Name | Protocol | Port | Tools | Description & Bounds |
| :--- | :--- | :--- | :--- | :--- |
| `tcp_syn_flood_fixed` | TCP (6) | 80 | `hping3` | TCP SYN flood with fixed source port (`-k`), 300 packets at 100 pkt/s (~3s). |
| `tcp_syn_flood_random` | TCP (6) | 80 | `hping3` | TCP SYN flood with random source ports, 300 packets at 100 pkt/s (~3s). |
| `udp_flood` | UDP (17) | 5002 | `hping3` | High-rate UDP flood, 300 packets at 100 pkt/s (~3s). |
| `port_scan` | TCP (6) | 1–100 | `nmap` or `hping3` | TCP SYN scan across ports 1–100 bounded at 50 pkt/s (~2s). |

> [!NOTE]
> If an attack tool (`hping3` or `nmap`) is not installed on the system, the runner logs a clear warning and skips the scenario without fabricating synthetic data.
> Use `--only benign` to run solely benign scenarios, or `--only attack` for attack scenarios.

---

## 3. How to Run a Collection Session (Manual Checklist)

Follow these exact steps to perform a collection session:

### Step 3.1: Enable Dry-Run Mode in Configuration
Edit [config/config.yaml](file:///home/mark3jaeger/Project/config/config.yaml):
```yaml
  self_healing:
    enabled: true
    dry_run: true          # <--- Change from false to true
    priority: 10
    hard_timeout_seconds: 60
    max_active_blocks: 100
    block_scope: "five_tuple"
```
*Why this matters:* When `dry_run: true` is active, the Self-Healing Engine generates `[HEALING] DRY-RUN: would block ...` logs and dispatches MITIGATION events with status `DRY_RUN`, but installs **no OpenFlow DROP rules**. The endpoint lifecycle remains at `MONITORING` and never enters `BLOCKED` or `RECOVERY_MONITORING`, ensuring all traffic reaches its destination and flow statistics are recorded accurately.

### Step 3.2: Start Backend and Controller
In Terminal 1 (Backend):
```bash
source .venv_linux/bin/activate
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

In Terminal 2 (SDN Controller):
```bash
source .venv_linux/bin/activate
ryu-manager sdn/controller/zero_trust_controller.py sdn/controller/stats_monitor.py
```

Verify the controller startup log contains the dry-run parameter:
```text
[ZT-CONFIG] block_confirmations=3 confirmation_window_seconds=30 block_threshold=70 monitor_threshold=40 block_scope=five_tuple dry_run=true config=...
```

### Step 3.3: Preview and Run Traffic Collection
In Terminal 3, preview the collection plan:
```bash
# Preview all 16 scenarios:
python3 tools/collect_traffic.py --dry-list

# Preview benign scenarios only:
python3 tools/collect_traffic.py --dry-list --only benign
```

#### Option A: Full Collection (All Scenarios)
Run the 3-run collection session using system Python and `sudo` (required for Mininet):
```bash
sudo env PYTHONPATH="$PWD" python3 tools/collect_traffic.py --runs 3 --out data/labels --idle-gap 15
```

#### Option B: Extra Benign-Only Collection
To supplement benign training data with all 12 diverse benign scenarios without generating more floods:
```bash
sudo env PYTHONPATH="$PWD" python3 tools/collect_traffic.py --only benign --runs 3 --out data/labels_extra --idle-gap 15
```

**Expected Duration for Extra Benign Collection:**
- 12 benign scenarios per run.
- ~5–10s active traffic + 15s idle gap per scenario $\approx 22\text{s} \times 12 \approx 260\text{s}$ per run.
- 3 runs $\approx 13\text{--}15\text{ minutes}$.

**Yield Table & Ownership Fix:**
After collection, fix file permissions if written as root:
```bash
sudo chown -R $USER:$USER data/labels_extra data/flow_records.csv
```

### Step 3.4: Build the Labeled Dataset (Multi-Directory & Capping Support)
Run the dataset builder, combining multiple label directories without run collisions:
```bash
source .venv_linux/bin/activate
python ai/training/build_live_dataset.py \
    --flow-records data/flow_records.csv \
    --labels-dir data/labels data/labels_extra \
    --max-rows-per-scenario-run 200 \
    --out data/live_dataset_v2.csv
```
This joins the controller flows to ground truth labels across all runs from both directories, enforces scenario-run row capping to prevent flood rows from overwhelming benign flows, splits each directory's last run into the test set, and prints comprehensive split and class ratio statistics.

### Step 3.5: Run Baseline Evaluation
Evaluate how the CURRENT pre-trained model scores the dataset:
```bash
source .venv_linux/bin/activate
python ai/training/evaluate_live.py \
    --dataset data/live_dataset.csv \
    --models-dir ai/models \
    --threshold 0.5 \
    --out reports/baseline_live_metrics.json
```
This outputs the accuracy, balanced accuracy, precision, recall, F1, false-positive rate, false-negative rate, true-negative rate, confusion matrix, and per-scenario breakdowns (FPR for benign scenarios, Recall for attack scenarios) to `reports/baseline_live_metrics.json` and prints the summary tables.

### Step 3.6: Restore Configuration
Set `dry_run: false` back in [config/config.yaml](file:///home/mark3jaeger/Project/config/config.yaml):
```yaml
  self_healing:
    dry_run: false
```

---

## 4. Dataset Join and Split Strategy

### Causal Window and Flow Matching
Each flow record from `data/flow_records.csv` is joined to a scenario label window using exact 5-tuple and temporal constraints:
1. **Time Window:** $\text{start\_epoch} \le \text{flow.timestamp} \le \text{end\_epoch}$
2. **Endpoint Addressing:** $\text{flow.ipv4\_src} == \text{label.src\_ip}$ and $\text{flow.ipv4\_dst} == \text{label.dst\_ip}$
3. **Protocol:** $\text{flow.ip\_proto} == \text{label.proto}$ (TCP=6, UDP=17; ICMP is excluded)
4. **Destination Port:** $\text{flow.dst\_port} == \text{label.dst\_port}$ (or wildcard if $\text{dst\_port}$ is None, as in port scans)

### Strict Discard Accounting
- **No Guessing:** Records that match zero windows (e.g. idle inter-scenario background polls or reverse ACK flows) are discarded and counted as `dropped_no_window`.
- **No Ambiguity:** Records that match multiple windows are discarded and counted as `dropped_ambiguous`.
- **All exclusions are reported:** Summary output details exact counts of total records, non-IPv4 records, ICMP exclusions, and retained records.

### Run-Based Train/Test Split
Standard random row splitting (e.g. `train_test_split(shuffle=True)`) creates severe data leakage in SDN flow records because successive 5-second polling cycles observe the same long-lived flows with correlated counters.

Instead, the dataset builder splits strictly by **collection run**:
- For each scenario, the **last run** ($\max(\text{run\_id})$) is held out exclusively as the **test set** (`split == 'test'`).
- All earlier runs ($1, \dots, N-1$) form the **training set** (`split == 'train'`).
- A minimum of 2 complete runs is enforced; fewer than 2 runs raises an error.

---

## 5. Scalability and Known Limits

### Original Bottleneck Analysis (Finding from October 11 Run)
During initial testing with `tcp_syn_flood_random`, the randomized source port flood generated ~2,800 distinct OpenFlow entries on switch `s1`. In the original architecture, `StatsMonitor` processed flow replies in a single thread with per-flow overhead:
- Feature extraction: ~0.003 ms/flow
- CSV single-record write: ~0.045 ms/flow
- ML Preprocessor transformation (`StandardScaler`): ~1.28 ms/flow
- Model inference (`RandomForestClassifier.predict_proba`): ~13.0 ms/flow
- Full TreeExplainer SHAP computation (when triggered): ~16.6 ms/flow
- Blocking HTTP dispatch per event: variable network delay

Total processing time exceeded **130–200 seconds per 5-second polling cycle**. Because the event loop was starved, OpenFlow `PacketIn` messages were blocked, causing benign traffic in subsequent runs to stall (e.g., `iperf3` taking 136s instead of 6.5s; `curl` taking 1218s instead of 3.5s). Furthermore, installed forwarding flows had infinite timeouts (`idle_timeout=0`), so thousands of ephemeral SYN flows remained in the flow table indefinitely.

### Scalability Architecture Upgrades (Phase 1b)
The controller architecture was hardened with six specific safeguards:
1. **Batch Scoring**: Flows in each cycle are vectorized into a single batch DataFrame with a single `preprocessor.transform()` and `predict_proba()` call, reducing inference time from ~14 ms/flow to under 0.05 ms/flow. SHAP explanations are batched and triggered only when final risk exceeds the monitoring threshold ($t_{\text{monitor}} = 40$).
2. **Per-Poll Flow Cap (`stats.max_flows_per_poll: 500`)**: When a poll reply contains more flows with packet increments than the cap, flows are sorted by packet delta ($\Delta \text{packets}$), and only the top 500 flows are evaluated. Skipped flows are counted and logged: `[STATS] capped: processed N of M flows (skipped K)`.
3. **Eventlet Loop Yielding (`stats.yield_every: 50`)**: Every 50 processed flows, the monitor yields control to the event loop (`hub.sleep(0)`), allowing `PacketIn`, echo requests, and flow modifications to interleave seamlessly.
4. **Buffered CSV Storage**: Flow feature records for an entire cycle are accumulated and flushed in a single file open and write operation (`store_records_batch`), eliminating disk I/O bottlenecks.
5. **Non-Blocking Prioritized Event Dispatcher**: A bounded queue (1,000 items) is serviced by a background worker. When congestion occurs, the oldest low-priority `FLOW` event is evicted, but high-priority `DECISION` and `MITIGATION` events are never dropped. Drop counts are tracked and rate-limit logged.
6. **Forwarding Flow Expiration (`flow.idle_timeout_seconds: 10`)**: Legitimate forwarding flows installed in the reactive PacketIn path now expire after 10 seconds of inactivity, preventing table bloat under randomized spoofed attacks while leaving proactive DROP mitigations under hard timeouts.
7. **Grace Period & Robust Yield Checks**: `build_live_dataset.py` applies `--grace-seconds 10` after each scenario's `end_epoch` to capture flow statistics reported in the next poll cycle, and `collect_traffic.py` enforces per-scenario timeouts (120s) with active process termination and live yield verification tables.

---

## 6. Known Limitations

1. **Synthetic Attack Generation:** Attacks are produced via standard lab utilities (`hping3`, `nmap`) rather than organic multi-stage advanced persistent threats.
2. **Single Topology:** Data is sourced from the project's single-switch topology (`s1` connecting `h1`, `h2`, `h3`). Cross-switch transit effects are not present.
3. **VM Environment:** Traffic timing and rates reflect the host virtual machine's CPU scheduling.
4. **Lab Scope:** Results describe testbed performance and should not be claimed as broad internet-scale intrusion detection performance.

---

## 7. Roadmap to Part 2 (Model Retraining)

With the live dataset pipeline in place, Part 2 will:
1. Combine the clean Mininet live dataset with calibrated subsets of InSDN to prevent catastrophic forgetting.
2. Retrain the Random Forest model and regenerate `preprocessor.joblib`, `rf_intrusion_detector.joblib`, and `model_metadata.json`.
3. Validate that small TCP benign flows score $\text{AI Probability} < 0.30$ while high-rate SYN/UDP attacks remain detected with $\text{Recall} \ge 95\%$.
4. Re-evaluate against the live baseline report in `reports/baseline_live_metrics.json`.


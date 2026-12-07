# Demo Script & Guide Talking Points

This document provides exact, reproducible steps for demonstrating the **Self-Healing Zero-Trust Network** in a live lab environment, along with honest talking points for academic reviews and guide presentations.

---

## 1. Important Context & Honest Framing

> [!IMPORTANT]
> **Read this before presenting:**
> The live demonstration uses a **deterministic, rule-based rate detector** (`flood_rate`), **NOT** the AI/Random Forest model.
> - The live demo proves that **detection can drive an automated OpenFlow DROP rule** through the project's real SDN controller, FlowManager, barrier confirmation, and frontend event pipeline, that traffic from the isolated host is truly blocked while benign hosts remain unaffected, and that OpenFlow hard-timeout automatically restores connectivity.
> - The machine learning model (Random Forest + SHAP) was evaluated separately on offline and live Mininet traffic (measured live recall: ~5.6%, false positive rate: ~47.3%).
> - **Do NOT present this demo as proof that the ML model detects attacks.** State clearly that the live demo is an end-to-end architectural demonstration of the self-healing and isolation loop using a deterministic rate-based detector.

---

## 2. Prerequisites & Setup

Open **three separate terminal windows** on your machine.

### Terminal 1: FastAPI Backend
```bash
cd ~/Project
source .venv_linux/bin/activate
PYTHONPATH=. python backend/main.py
```
*Expected output:* `Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)`

### Terminal 2: SDN Controller
Verify `config/demo_mode.yaml` has `enabled: true` and `detector: "flood_rate"`:
```yaml
demo_mode:
  enabled: true
  detector: "flood_rate"
```
Then start the controller:
```bash
cd ~/Project
source .venv_linux/bin/activate
PYTHONPATH=. python sdn/controller/run_controller.py
```
*Expected output:* A startup warning:
`[DEMO] DEMO MODE ENABLED (detector=flood_rate): a predefined rate-based detector (NOT the AI model) will isolate any host opening >= 30 new TCP flows in 3.0s on dpid=1 for 30s`

### Terminal 3: Mininet Network Topology
```bash
sudo mn --controller=remote,ip=127.0.0.1,port=6633 --switch=ovsk,protocols=OpenFlow13 --topo=single,3
```
*Hosts created:* `h1` (10.0.0.1), `h2` (10.0.0.2), `h3` (10.0.0.3) connected through Open vSwitch `s1`.

### Terminal 4 (Optional): Frontend Dashboard
```bash
cd ~/Project/frontend
npm run dev
```
Open `http://localhost:5173` in your browser. The connection badge at top right should show green **Connected**.

---

## 3. Step-by-Step Demo Flow: Three-Tier Rate-Based States (TRUSTED / MONITOR / BLOCK)

Demo Mode v3 monitors real TCP and UDP flow arrival rates and categorizes each source host into three deterministic states:
- **`TRUSTED`**: Normal baseline traffic (e.g. bulk transfers, low-rate requests, single flows). No enforcement.
- **`MONITOR`**: Elevated rate crossing `monitor_new_flows` (default: 10 flows in 3s). Flagged with amber badge. No enforcement. Returns to `TRUSTED` only after `calm_seconds` (default: 10s) hysteresis.
- **`BLOCK`**: Aggressive rate crossing `block_new_flows` (default: 30 flows in 3s). Automated OpenFlow DROP rule installed, verified via switch barrier, and expires after 30s hard-timeout.

---

### Step 1: TRUSTED Tier Demonstration (TCP & UDP)
Verify that typical normal traffic remains in `TRUSTED` without triggering warnings or blocks.

1. **TCP Bulk Throughput (`iperf3`):**
   ```bash
   mininet> h2 iperf3 -s &
   mininet> h1 iperf3 -c 10.0.0.2 -t 5
   ```
   *Expected Observation:* High throughput transfer succeeds. Because `iperf3` uses a single established TCP stream, it counts as 1 flow in the 3s window. The dashboard emits **`RULE-BASED TRUSTED (not AI)`** on first observation and maintains `TRUSTED`.

2. **UDP Bulk Stream (`iperf3 -u`):**
   ```bash
   mininet> h1 iperf3 -c 10.0.0.2 -u -b 2M -t 5
   ```
   *Expected Observation:* UDP datagram stream is routed cleanly. Retransmissions/packets of the same flow 5-tuple are deduplicated within the window, keeping flow count at 1. Stays in `TRUSTED`.

3. **Benign Low-Rate Traffic (1 flow per second) & ICMP:**
   ```bash
   mininet> h1 bash -c "for i in {1..5}; do nc -z -w 1 10.0.0.2 80; sleep 1; done"
   mininet> h1 ping -c 4 10.0.0.2
   ```
   *Expected Observation:* ICMP is completely ignored by the rate tracker. 1 flow per second generates at most 3 flows in a 3s window (well below the monitor threshold of 10). Stays `TRUSTED`.

---

### Step 2: MONITOR Tier Demonstration (TCP & UDP)
Generate moderate flow rates to cross `monitor_new_flows` (>= 10 flows / 3s) without reaching the block threshold (< 30 flows / 3s).

1. **TCP Moderate Rate (`hping3` with 250ms interval):**
   ```bash
   mininet> h1 hping3 -S -p 80 -i u250000 -c 40 10.0.0.2
   ```
   *Expected Observation:*
   - Controller immediately detects rate >= 10 new TCP SYNs in 3s and transitions `h1` from `TRUSTED` to `MONITOR`.
   - Controller publishes event `RULE_MONITOR`.
   - **Dashboard:** Row appears with amber badge **`RULE-BASED MONITOR (not AI)`** and Action **`MONITOR`**.
   - **No Enforcement:** All packets continue to be forwarded; no DROP rules are installed on switch `s1`.
   - **Hysteresis:** Once the command finishes, `h1` remains in `MONITOR` for 10 seconds (`calm_seconds`). When 10s have elapsed below threshold, the controller transitions `h1` back to `TRUSTED` and emits `RULE_TRUSTED`.

2. **UDP Moderate Rate (`hping3 --udp` with 250ms interval):**
   ```bash
   mininet> h1 hping3 --udp -p 5002 -i u250000 -c 40 10.0.0.2
   ```
   *Expected Observation:*
   - UDP datagrams with incrementing source ports generate distinct new flow PacketIns.
   - At 10 flows in 3s, transitions to `MONITOR` with badge **`RULE-BASED MONITOR (not AI)`**.
   - Traffic continues unimpeded. After 10s calm period, automatically returns to `TRUSTED`.

---

### Step 3: BLOCK Tier Demonstration (TCP & UDP)
Trigger automated, switch-enforced isolation by exceeding `block_new_flows` (>= 30 flows in 3s).

1. **Launch Continuous Ping to Monitor Isolation:**
   ```bash
   mininet> h1 ping -c 40 10.0.0.2 &
   ```

2. **Trigger TCP Flood Attack:**
   ```bash
   mininet> h1 hping3 -S -p 80 --faster -c 300 10.0.0.2
   ```
   *(Or for UDP attack: `mininet> h1 hping3 --udp -p 5002 --faster -c 300 10.0.0.2`)*

3. **Expected Controller & Switch Action:**
   - At flow 30, state rises immediately to `BLOCK`.
   - Controller emits `DEMO_DETECTION` with detailed evidence (30 flows, window: 3s, distinct ports/IPs).
   - Controller installs OpenFlow DROP: `match=eth_type=0x0800,ipv4_src=10.0.0.1, priority=20, hard_timeout=30s, cookie=0xDE00DE00`.
   - Barrier reply confirms rule installation on switch; controller publishes `DEMO_APPLIED`.
   - Duplicate suppression activates: any subsequent packets while blocked produce zero redundant events.

4. **Dashboard Observations:**
   - **Main Table:** Red badge **`RULE-BASED BLOCK (not AI)`** with Action **`BLOCK`**.
   - **Source Column:** Labeled **`RULE`** (distinct from AI rows).
   - **AI Row Dimming:** AI rows involving `10.0.0.1` are automatically dimmed while the rule-based block is active. The toggle *"Show AI rows"* allows viewing or filtering.
   - **KPI Cards:** `Active Mitigations` increments to `1` (red border).
   - **AI/SHAP Panel:** Clicking the rule row displays:
     > **Rule-based detection: no AI model or SHAP explanation involved**
     along with the full flow count and endpoint breakdown.

5. **Network Isolation Verification:**
   - `h1`'s background ping immediately drops: `Destination Host Unreachable` or 100% packet loss.
   - Verify `h3` is unaffected:
     ```bash
     mininet> h3 ping -c 3 10.0.0.2
     ```
     `h3` pings succeed with 0% loss!
   - Verify hardware flow in Open vSwitch:
     ```bash
     sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep 0xde00de00
     ```

---

### Step 4: Automatic Expiry & Network Recovery

1. Wait for the 30-second `hard_timeout` countdown to reach zero.
2. Open vSwitch evicts the flow rule and sends an `OFPFlowRemoved` notification.
3. Controller logs: `[DEMO] EXPIRED: isolation of 10.0.0.1 ended on dpid=1: hard_timeout elapsed`.
4. Dashboard records table row **`RULE-BASED EXPIRED (not AI)`** and `Active Mitigations` drops back to `0`.
5. `h1` traffic is restored:
   ```bash
   mininet> h1 ping -c 3 10.0.0.2
   ```
   Pings succeed immediately with 0% packet loss!

---

## 4. Threshold Tuning Guide (`config/demo_mode.yaml`)

The three-tier parameters are configured under `demo_mode.tiers` in `config/demo_mode.yaml`:

```yaml
demo_mode:
  enabled: true
  detector: "flood_rate"
  tiers:
    monitor_new_flows: 10     # Threshold to enter MONITOR tier
    block_new_flows: 30       # Threshold to enter BLOCK tier (must be > monitor_new_flows)
    window_seconds: 3         # Sliding window duration (seconds)
    calm_seconds: 10          # Hysteresis duration to return from MONITOR to TRUSTED
    protocols:                # Protocols monitored
      - TCP
      - UDP
```

### Tuning Rules & Practical Advice:
1. **`monitor_new_flows` vs `block_new_flows`**:
   - `monitor_new_flows` must be strictly less than `block_new_flows`.
   - Default `10` flows in 3s equates to ~3.3 new flows/second. Normal browsing or curl transfers rarely exceed this.
   - If benign multi-tab web testing causes unintended MONITOR states, raise `monitor_new_flows` to `15` or `20`.
2. **`window_seconds`**:
   - Default `3.0`s balances fast reaction with low memory. Range: `0.1` to `300`s.
   - A shorter window (e.g. `2.0`s) responds faster to brief bursts but requires higher peak rates to trigger.
3. **`calm_seconds`**:
   - Controls hysteresis. Default `10.0`s ensures that once a host triggers `MONITOR`, it does not bounce rapidly between states while intermittent bursts subside.
   - If demonstrations feel sluggish returning to `TRUSTED`, reduce `calm_seconds` to `5.0`s.
4. **`protocols`**:
   - Supported values: `TCP`, `UDP`. If UDP testing is not desired, set `protocols: [TCP]`.

---

## 5. What to Say: Academic & Guide Presentation Talking Points

### Opening Statement:
> *"Today we are demonstrating the closed-loop self-healing capability of our Zero-Trust Software-Defined Network. To ensure total transparency and reliability, the live demonstration uses a three-tier, rate-based state tracker (TRUSTED, MONITOR, BLOCK) running on real OpenFlow PacketIns, clearly labeled 'RULE-BASED (not AI)'."*

### Key Points to Address Honestly:
1. **Rule-Based Tiers vs Experimental AI Model:**
   - *"The three visible tiers — TRUSTED (green), MONITOR (amber), and BLOCK (red) — are deterministic rate measurements calculated over a sliding window for both TCP and UDP. They are not outputs of our Random Forest model."*
   - *"We intentionally separate the two: our AI/SHAP pipeline was evaluated independently on live traffic and demonstrated a measured ~47% false positive rate and ~5.6% recall due to feature distribution shifts. Rather than presenting flawed ML predictions as truth, we demonstrate the architectural self-healing loop using verifiable rule-based tiers while labeling every row honestly."*

2. **Why Three Tiers with Hysteresis:**
   - *"A binary allow/drop system creates severe operational thrashing. By introducing the MONITOR tier, network administrators gain early visibility into anomalous rate surges before enforcement occurs. The calm period hysteresis prevents rapid flapping between states."*

3. **Closed-Loop OpenFlow Enforcement:**
   - *"When the BLOCK threshold is crossed, the controller constructs a priority 20 OpenFlow 1.3 DROP rule with cookie `0xDE00DE00` and submits a barrier request. Only when the switch hardware confirms the rule installation does the mitigation register as active. After 30 seconds, switch hard-timeout autonomously restores connectivity without controller polling."*

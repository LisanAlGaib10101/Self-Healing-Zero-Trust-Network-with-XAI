# Demo Mode — Reproducible, Isolated Detection → Isolation → Recovery Demo

> **Read this first.** Demo mode is a **predefined, deterministic rule**. It is **not** the
> trained Random Forest and **not** an AI prediction. It proves that *detection can drive a
> real OpenFlow DROP rule through the project's own controller, flow manager and mitigation
> event pipeline, that the rule really blocks traffic, and that it expires on its own.*
> It says **nothing** about the accuracy of the trained model.

It is **disabled by default** and lives in its own file, `config/demo_mode.yaml`.
`config/config.yaml`, the model, preprocessor, SHAP, risk weights, thresholds,
block-confirmation settings, block scope and `dry_run` are not touched and not used by it.

## 1. What it does

| Stage | What happens | Real? |
| :-- | :-- | :-- |
| Trigger | `h1` opens a TCP connection to `h2` on reserved port **9999** (a TCP SYN seen in the controller's PacketIn handler) | Real packet, deterministic rule |
| Detection | Controller logs `[DEMO] DEMO_DETECTION … predefined demonstration rule, NOT an AI prediction` | Rule, labelled as such |
| Isolation | Controller sends a real OpenFlow 1.3 flow-mod: match `eth_type=0x0800, ipv4_src=10.0.0.1`, **empty `APPLY_ACTIONS`** (drop), priority **20**, `hard_timeout` **30 s**, `OFPFF_SEND_FLOW_REM`, cookie `0xDE00DE00` | Real flow-mod |
| Confirmation | Controller sends an `OFPBarrierRequest`; the **barrier reply** proves the switch processed the flow-mod. Only then is the dashboard event published | Real |
| Event | `MITIGATION` event with `status=DEMO_APPLIED`, reason text states it is a demonstration rule, `risk_score=0.0` | Labelled demo |
| Expiry | Open vSwitch removes the rule at `hard_timeout`; the switch sends FlowRemoved → `DEMO_EXPIRED` event. No controller restart or manual unblock | Real |

Design points:

* **Trigger is exact.** SYN (ACK clear), source `10.0.0.1`, destination another `10.0.0.x` host,
  TCP port 9999, on datapath 1 only. Traffic to port 80/5001/8080/… never triggers it.
  The trigger SYN itself is consumed (not forwarded), so that first connection fails by design.
* **Host-level DROP.** The match has no ports, protocol or destination, so *all* IPv4 from `h1`
  is dropped: new TCP source ports, UDP and ICMP (ping) included. ARP is not IPv4 and is not dropped.
* **No duplicates.** While a rule is active or awaiting confirmation, further triggers send no
  flow-mod and publish no event. A new trigger is accepted after FlowRemoved (or local expiry).
* **Honest reporting.** A switch error, a failed send, or a missing barrier reply within
  `confirm_timeout_seconds` publishes `DEMO_FAILED` — never a success.
* **No AI side effects.** No `DECISION`/`LIFECYCLE` events, no trust-state change. The stats
  monitor skips the demo flow (by cookie) so it is never scored or counted as AI enforcement.
* **Not a general block API.** There is no HTTP endpoint. The only input is the reserved TCP
  connection. Config validation limits the source to `10.0.0.0/24`, the port to a reserved
  value outside the normal-service list, the timeout to 1–300 s, and a single datapath id.
* **`dry_run` is not involved.** `self_healing.dry_run` only governs the AI pipeline. Demo
  rules are always real while demo mode is enabled.

## 2. Configuration

`config/demo_mode.yaml` (shipped with `enabled: false`):

```yaml
demo_mode:
  enabled: false
  trigger:
    source_ip: "10.0.0.1"
    tcp_port: 9999
  isolation:
    datapath_id: 1
    priority: 20
    hard_timeout_seconds: 30
    confirm_timeout_seconds: 5
```

An invalid file leaves demo mode **disabled** (logged as `[DEMO] invalid demo configuration`).
When enabled, the controller prints a `[DEMO] DEMO MODE ENABLED …` warning at startup.

## 3. Files involved

| File | Role |
| :-- | :-- |
| `config/demo_mode.yaml` | Separate, disabled-by-default configuration |
| `sdn/controller/demo_mode.py` | Config validation, trigger, rule construction, confirmation, events |
| `sdn/controller/controller.py` | Loads the demo module, PacketIn hook, barrier/error/flow-removed relays |
| `sdn/controller/flow_manager.py` | `drop_flow` gained optional `cookie`/`flags` + `send_barrier()` (defaults unchanged) |
| `sdn/controller/stats_monitor.py` | Skips the demo flow by cookie (inactive unless demo mode is on) |
| `frontend/src/…` (3 files) | `DEMO_APPLIED` is shown as an active block labelled **DEMO RULE (not AI)** |
| `tests/test_demo_mode.py` | Automated tests (no Mininet/sudo) |

## 4. Manual live test (run on Omarchy, in your own terminals)

Everything below needs your Mininet environment; none of it was executed by the assistant.

### 4.0 Enable demo mode (temporarily)

Edit `~/Project/config/demo_mode.yaml` and set `enabled: true`. Leave `config/config.yaml` alone.

### 4.1 Terminal 1 — backend

```bash
cd ~/Project
source .venv_linux/bin/activate
PYTHONPATH=. python backend/main.py
```

### 4.2 Terminal 2 — controller

```bash
cd ~/Project
source .venv_linux/bin/activate
PYTHONPATH=. python sdn/controller/run_controller.py
```

Expected: a line `[DEMO] DEMO MODE ENABLED: a predefined rule (NOT the AI model) will isolate 10.0.0.1 for 30s when it opens a TCP connection to port 9999 on dpid=1`.
If it is missing, demo mode is **not** active (check the YAML and look for `invalid demo configuration`).

### 4.3 Terminal 3 — dashboard (optional)

```bash
cd ~/Project/frontend
npm run dev
```

Open http://localhost:5173.

### 4.4 Terminal 4 — Mininet

```bash
sudo mn --controller=remote,ip=127.0.0.1,port=6633 --switch=ovsk,protocols=OpenFlow13 --topo=single,3
```

Expected: controller log `Switch connected: dpid=1`. Inside the `mininet>` prompt:

### 4.5 Stage 1 — normal traffic works

```text
mininet> pingall
mininet> h2 nc -l -p 5001 &
mininet> h1 bash -c 'echo hello | nc -w 2 10.0.0.2 5001'; echo rc=$?
```

Expected: `0% dropped (6/6 received)`; `rc=0`. No `[DEMO]` log lines.
Troubleshooting: 100 % loss → controller not connected (check Terminal 2, port 6633).

### 4.6 Stage 2 — start a listener and trigger the demo rule

```text
mininet> h2 nc -l -p 9999 &
mininet> h1 bash -c 'echo trigger | nc -w 2 10.0.0.2 9999'; echo rc=$?
```

Expected (Terminal 2), in this order:

```text
[DEMO] DEMO_DETECTION: 10.0.0.1:<port> -> 10.0.0.2:9999 matched the reserved demo trigger (predefined demonstration rule, NOT an AI prediction); isolating 10.0.0.1 for 30s
[DEMO] DROP flow-mod SENT dpid=1 match=eth_type=0x0800,ipv4_src=10.0.0.1 priority=20 hard_timeout=30s xid=…; awaiting barrier reply xid=… to confirm installation
[DEMO] APPLIED: 10.0.0.1 isolated on dpid=1 (confirmed by barrier reply)
```

`rc` is non-zero: the trigger connection itself is dropped by design.
The dashboard shows **DEMO RULE (not AI)** with a 30 s countdown (backend log shows the ingested MITIGATION).
Troubleshooting: no `DEMO_DETECTION` → demo not enabled, or the connection did not produce a
PacketIn (run `h1 ping -c1 10.0.0.2` first so MACs are learned; a stale flow with the same
source port is not re-sent, so just retry). `DEMO_FAILED` → read the reason; controller/switch OpenFlow 1.3 mismatch is the usual cause.

### 4.7 Stage 3 — verify the real rule is on the switch and blocks the host

In a **new shell** (not Mininet CLI):

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -E 'priority=20'
```

Expected one line like (counters vary, `hard_timeout=30`, `n_packets` grows as h1 tries):

```text
cookie=0xde00de00, duration=…s, table=0, n_packets=…, n_bytes=…, send_flow_rem priority=20,ip,nw_src=10.0.0.1 actions=drop
```

The exact formatting depends on your Open vSwitch version (the line may include `hard_timeout=30`).
What matters: a `priority=20` entry with `nw_src=10.0.0.1`, `actions=drop` and cookie `0xde00de00`
exists, and its `duration=` counts up until the entry disappears at about 30 s.
(Output format not verified by the assistant — it needs your switch.)

Then, inside Mininet, within the 30 s window:

```text
mininet> h1 ping -c 3 -W 1 10.0.0.2
mininet> h1 bash -c 'echo new-port | nc -w 2 10.0.0.2 5001'; echo rc=$?
mininet> h2 ping -c 2 -W 1 10.0.0.1
mininet> h3 ping -c 2 -W 1 10.0.0.2
```

Expected: first three **fail** (100 % loss / non-zero `rc`) — new TCP source port and ICMP
prove host-level isolation, not a single 5-tuple block (`h2 → h1` fails because `h1`'s
replies are dropped). The last one (`h3 → h2`) **works**: only `h1` is isolated.
Re-running `h1 … nc … 9999` now prints `[DEMO] trigger ignored: isolation of 10.0.0.1 already active/pending` and sends **no** second flow-mod.

### 4.8 Stage 4 — rule expires by itself

Wait ~35 seconds (no controller restart, no manual unblock). Then:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -c 'priority=20'
```

Expected: `0`. Terminal 2 shows:

```text
[DEMO] EXPIRED: isolation of 10.0.0.1 ended on dpid=1: hard_timeout elapsed
```

and the dashboard moves the entry to history (status `DEMO_EXPIRED`).
Troubleshooting: if the line count is not 0 after 35 s, expiry did not happen — report it, do not
delete flows silently.

### 4.9 Stage 5 — traffic works again

```text
mininet> h1 ping -c 3 10.0.0.2
mininet> h1 bash -c 'echo again | nc -w 2 10.0.0.2 5001'; echo rc=$?
```

Expected: 0 % loss, `rc=0`. (Re-run Stage 2 to repeat the demo.)

### 4.10 Reset / recovery procedure

* Normal: nothing to do — the rule expires after `hard_timeout_seconds`.
* To repeat: wait for `DEMO_EXPIRED`, then trigger again.
* If you must clear it early (lab only, your own terminal):
  `sudo ovs-ofctl -O OpenFlow13 del-flows s1 'cookie=0xde00de00/-1'`
  The controller keeps its local state until the original hard timeout would have elapsed,
  so wait that long (or restart the controller) before triggering again.
* To disable demo mode: set `enabled: false` in `config/demo_mode.yaml` and restart the controller.
  The `[DEMO] DEMO MODE ENABLED` line must no longer appear.

## 5. Automated tests (no Mininet / sudo)

```bash
cd ~/Project
timeout 90 ./.venv_linux/bin/pytest tests/test_demo_mode.py -q -p no:cacheprovider
```

They cover: disabled by default, no-op when disabled, trigger specificity and host identification,
the exact flow-mod (source-IP match, priority, hard timeout, empty `APPLY_ACTIONS`, round-trip through
the OpenFlow parser), configured timeout, duplicate suppression, staged and labelled events, switch
error / unconfirmed handling, expiry, the stats monitor ignoring the demo flow, and unchanged normal
configuration and model/SHAP output.

## 6. Known limitations

* Verified with a fake datapath using the real OpenFlow 1.3 serializer; the live switch behaviour
  (barrier reply, FlowRemoved, actual drops) is verified only by your manual run above.
* The trigger needs a PacketIn, i.e. no existing forwarding flow with the same 5-tuple (a new
  connection always uses a new source port, so this holds in practice).
* ARP is deliberately not dropped (the rule is IPv4-only).
* The dashboard shows demo rules in the existing mitigation panel/topology; they never create AI
  decision rows or SHAP explanations.

# The live intrusion model

## Why the InSDN model is not used live
The InSDN-trained Random Forest is accurate on InSDN (ROC-AUC 0.998), but it does not
transfer to the Mininet lab. On a held-out collection run from the lab its ROC-AUC is
about 0.4–0.5, worse than chance: benign `nc` connections score ~0.8 attack and SYN
floods score ~0.2–0.4. Reasons:

- In InSDN, 85% of tiny TCP flows are attacks (Probe/Web), so any short TCP connection
  looks like an attack.
- 68% of InSDN attack rows have `Tot Fwd Pkts = 0` (a CICFlowMeter direction artefact)
  that OpenFlow counters never produce.
- OpenFlow `byte_count` counts whole frames; InSDN `TotLen Fwd Pkts` counts payload.
- A fixed-port flood is one long OpenFlow flow; InSDN attack flows are tiny.

Class balancing does not fix this: it moves every score the same way. The InSDN model
stays in the project as an offline benchmark (`python -m ai.training.train`).

## Features (10)
The 7 per-flow features shared with InSDN, plus 3 computed by the controller:

| Feature | Meaning | Why |
|---|---|---|
| `Src Flow Count` | flows from the same source with new packets in this poll | a flood is many flows from one source; one small UDP packet and one packet of a UDP flood look identical per flow |
| `Src Dst Port Count` | distinct (destination IP, port) pairs those flows target | a scan targets many ports |
| `Is Reply` | 1 if the reverse 5-tuple reached the controller first | a victim's SYN-ACKs/RSTs look, per flow, just like the attacker's SYNs; OpenFlow stats carry no TCP flags, but the controller sees which side spoke first |

The controller reads the feature list from `ai/models/model_metadata.json`, so an
InSDN model (7 features) and a live model (10 features) both load without code changes.

## Training data
`tools/collect_traffic.py` runs 12 benign and 6 attack scenarios between h1 and h2 and
writes their time windows to `data/labels_live/run_*.jsonl`; the controller records every
flow to `data/flow_records.csv`. `ai/training/build_live_dataset.py` joins them:

- forward flows get the scenario's label; **reply flows are always benign** (the
  replying host is not attacking);
- every row gets `sample_weight = 1 / snapshots of that flow`, because the controller
  writes a cumulative snapshot of each flow on every 5-second poll;
- the last run is the test split; the model is never evaluated on runs it trained on.

`ai/training/train_live.py` trains a Random Forest with per-flow weights rescaled so
both classes weigh the same and, inside each class, every scenario weighs the same (so
a 1,200-flow flood does not drown out a port scan), prints per-scenario results for the old and new model on
the held-out run, keeps the previous model in `ai/models/previous/`, and writes
`reports/live_training_report.json`.

## Collect and train
Terminal 1 (controller):
```bash
cd ~/majorProject && source .venv/bin/activate
PYTHONPATH=. python sdn/controller/run_controller.py
```
Terminal 2:
```bash
cd ~/majorProject
bash tools/collect_and_train.sh        # RUNS=3 for a shorter collection
```
The script puts self-healing in dry-run during collection (asks you to restart the
controller), collects, builds the dataset, trains, and restores the config. Restart the
controller afterwards to load the new model.

## Limits to state in the report
The live model is trained and tested on scripted traffic from one small topology. It
learns this lab, partly including the scripts; held-out-run metrics show it generalises
across runs of the same scenarios, not to arbitrary networks.

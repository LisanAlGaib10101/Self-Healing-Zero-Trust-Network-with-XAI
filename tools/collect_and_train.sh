#!/usr/bin/env bash
# tools/collect_and_train.sh
#
# Collect labelled traffic from the Mininet lab, build the live dataset and
# train the live model, in one go.
#
# BEFORE running: start the controller in another terminal (it records the
# flows this script generates):
#     cd ~/majorProject && source .venv/bin/activate
#     PYTHONPATH=. python sdn/controller/run_controller.py
#
# Then, from the project root:
#     bash tools/collect_and_train.sh            # 5 runs (default)
#     RUNS=3 bash tools/collect_and_train.sh     # fewer runs
#
# What it does:
#   1. Switches self-healing to dry_run so the CURRENT model cannot block h1 in
#      the middle of collection (restored at the end, even on failure).
#   2. Moves the old flow_records.csv aside and runs the collector.
#      You must RESTART the controller after step 1 for dry_run to take effect;
#      the script waits for you to do that.
#   3. Builds data/live_dataset.csv and trains the live model (ai/models/).
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
RUNS="${RUNS:-5}"
LABELS="data/labels_live"
CONFIG="config/config.yaml"
PY="${PY:-$ROOT/.venv/bin/python}"
[ -x "$PY" ] || PY="$(command -v python3)"

restore_dry_run() {
  # Hand collector output back to the user even if the run was interrupted.
  [ -d "$LABELS" ] && sudo -n chown -R "$USER": "$LABELS" 2>/dev/null || true
  if [ -f "$CONFIG.collect_backup" ]; then
    mv "$CONFIG.collect_backup" "$CONFIG"
    echo "Restored $CONFIG (self_healing.dry_run and the captive portal back to their previous values)."
  fi
}
trap restore_dry_run EXIT

echo "== 1/4  Turn enforcement into dry-run for the collection =="
cp "$CONFIG" "$CONFIG.collect_backup"
sed -i 's/^\(    dry_run:\) false/\1 true/' "$CONFIG"
# The collector's hosts do not sign in: turn the captive portal off too.
sed -i 's/^\(    enabled:\) true\(   # captive-portal-switch\)/\1 false\2/' "$CONFIG"
grep -n "dry_run\|captive-portal-switch" "$CONFIG"
echo
echo ">>> Restart the controller now (Ctrl+C it in its tab and start it again),"
echo ">>> then check its log shows 'dry_run=true' in the [ZT-CONFIG] line"
echo ">>> and '[PORTAL] captive portal disabled'."
read -r -p ">>> Press Enter when the controller is running again... " _

if ! (exec 3<>/dev/tcp/127.0.0.1/6633) 2>/dev/null; then
  echo "No controller listening on 127.0.0.1:6633. Start it and run this script again."
  exit 1
fi

echo "== 2/4  Collect $RUNS runs of labelled traffic (about 12 minutes per run) =="
sudo mn -c >/dev/null 2>&1 || true
if [ -f data/flow_records.csv ]; then
  mv data/flow_records.csv "data/flow_records.before-live-$(date +%Y%m%d-%H%M%S).csv"
fi
# Label files from an interrupted run belong to root (the collector runs with sudo).
sudo rm -rf "$LABELS"
sudo env PYTHONPATH="$ROOT" python3 tools/collect_traffic.py \
  --runs "$RUNS" --out "$LABELS" --idle-gap 10
sudo chown -R "$USER": "$LABELS" data/flow_records.csv 2>/dev/null || true

echo "== 3/4  Build the labelled dataset =="
PYTHONPATH=. "$PY" -m ai.training.build_live_dataset \
  --flow-records data/flow_records.csv --labels-dir "$LABELS" --out data/live_dataset.csv

echo "== 4/4  Train the live model (previous model is kept in ai/models/previous/) =="
PYTHONPATH=. "$PY" -m ai.training.train_live

echo
echo "Done. Restart the controller so it loads the new model."
echo "Report: reports/live_training_report.json"

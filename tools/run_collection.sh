#!/usr/bin/env bash
# tools/run_collection.sh
# Helper script for root-only traffic collection execution in Mininet.

set -euo pipefail

# 1. Clean up any leftover Mininet state, stale interfaces, or switch bridges
sudo mn -c

# 2. Run the labeled traffic generator across 3 runs with 15s idle gaps
sudo python3 tools/collect_traffic.py --runs 3 --out data/labels --idle-gap 15

# 3. Restore ownership of generated label files so non-root tools can access them
sudo chown -R "$USER": data/labels

# 4. Signal completion for the automated pipeline
touch data/labels/COLLECTION_DONE
echo "COLLECTION DONE"

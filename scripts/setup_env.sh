#!/usr/bin/env bash
# =============================================================================
# Self-Healing Zero-Trust Network — Environment Setup (Linux / macOS)
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "=================================================="
echo "  Self-Healing Zero-Trust Network — Setup"
echo "=================================================="
echo "Project root: $PROJECT_ROOT"
echo ""

# Create virtual environment
if [ ! -d "$PROJECT_ROOT/venv" ]; then
    echo "[1/3] Creating virtual environment..."
    python3 -m venv "$PROJECT_ROOT/venv"
else
    echo "[1/3] Virtual environment already exists."
fi

# Activate
echo "[2/3] Installing dependencies..."
source "$PROJECT_ROOT/venv/bin/activate"
pip install --upgrade pip -q
pip install -r "$PROJECT_ROOT/requirements.txt" -q

# Run tests
echo "[3/3] Running tests..."
cd "$PROJECT_ROOT"
pytest tests/ -v

echo ""
echo "=================================================="
echo "  Setup complete!"
echo "  Activate with: source venv/bin/activate"
echo "=================================================="

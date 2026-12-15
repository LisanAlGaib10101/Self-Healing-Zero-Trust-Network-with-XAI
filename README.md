# Self-Healing Zero-Trust Network using Explainable AI

A BTech final-year project implementing an intelligent network security system that combines Software-Defined Networking (SDN), Zero Trust Architecture, AI-based intrusion detection with explainability (SHAP), and automated self-healing — all monitored through a real-time web dashboard.

## Architecture

```
Mininet Simulated Network
        │
    Open vSwitch
        │
  Ryu SDN Controller          ← sdn/controller/
        │
  Flow/Statistics Collection   ← sdn/monitoring/
        │
  AI Intrusion Detection       ← ai/inference/
        │
  SHAP Explanation             ← security/explainability/
        │
  Zero Trust Policy Engine     ← security/zero_trust/
        │
  Self-Healing Engine          ← security/self_healing/
        │
  FastAPI Backend              ← backend/
        │
  React Dashboard              ← frontend/
```

## Technology Stack

| Layer | Technologies |
|---|---|
| Network Simulation | Mininet, Open vSwitch |
| SDN Controller | Ryu |
| AI/ML | TensorFlow/Keras, Scikit-learn, SHAP |
| Data Processing | Pandas, NumPy |
| Backend API | FastAPI, Uvicorn |
| Frontend | React, Vite |
| Database | SQLite |
| Traffic Analysis | Wireshark, tcpdump |
| Language | Python 3.11+ |

## Directory Structure

```
project-root/
├── README.md                  # This file
├── .gitignore
├── requirements.txt           # Python dependencies
├── config/                    # Configuration system
│   ├── __init__.py
│   ├── config.py              # Config loader with env-var overrides
│   ├── config.yaml            # Central YAML configuration
│   └── logging_config.py      # Logging setup
├── ai/                        # AI/ML components
│   ├── __init__.py
│   ├── data/                  # Training data and preprocessing
│   ├── models/                # Saved model artifacts
│   ├── training/              # Model training scripts
│   └── inference/             # Real-time inference engine
├── sdn/                       # Software-Defined Networking
│   ├── __init__.py
│   ├── controller/            # Ryu SDN controller application
│   ├── topology/              # Mininet topology definitions
│   └── monitoring/            # Flow statistics collection
├── security/                  # Security subsystems
│   ├── __init__.py
│   ├── zero_trust/            # Zero Trust policy engine
│   ├── detection/             # Threat detection logic
│   ├── explainability/        # SHAP-based explanation
│   └── self_healing/          # Automated response & rollback
├── backend/                   # FastAPI backend server
│   ├── __init__.py
│   ├── api/                   # API route handlers
│   ├── services/              # Business logic services
│   └── models/                # Database models (SQLite)
├── frontend/                  # React + Vite dashboard
├── tests/                     # Test suite (pytest)
│   ├── conftest.py            # Shared fixtures
│   ├── test_config.py
│   ├── test_logging.py
│   └── test_imports.py
└── scripts/                   # Setup and utility scripts
    ├── setup_env.sh           # Linux/macOS setup
    └── setup_env.ps1          # Windows PowerShell setup
```

## Quick Start

### Prerequisites

- Python 3.11 or higher
- pip
- Git

### Setup (Windows PowerShell)

```powershell
# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Run tests to verify setup
pytest tests/ -v
```

### Setup (Linux / macOS)

```bash
# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run tests to verify setup
pytest tests/ -v
```

### Using Setup Scripts

```powershell
# Windows
.\scripts\setup_env.ps1
```

```bash
# Linux / macOS
chmod +x scripts/setup_env.sh
./scripts/setup_env.sh
```

## Configuration

All settings are centralised in `config/config.yaml`. Any YAML value can be overridden via environment variables using the pattern:

```
PROJECT_<SECTION>_<KEY>=value
```

For example, to override the logging level:

```bash
export PROJECT_LOGGING_LEVEL=DEBUG
```

## Phase 2 — SDN Controller

The first functional SDN layer has been established using Mininet, Open vSwitch, and os-ken (Ryu).

### Architecture
```
Mininet Simulated Network (h1, h2, h3)
        │
    Open vSwitch (s1)
        │ (OpenFlow 1.3)
   os-ken (Ryu) Controller
```

### Required Dependencies
- WSL2 (Ubuntu 26.04 LTS)
- Mininet
- Open vSwitch
- os-ken (Ryu)
- Python 3.11+

### Running the SDN Layer

**1. Start the Controller**
Run the programmatic launcher in a WSL terminal from the project root:
```bash
PYTHONPATH=. python3 sdn/controller/run_controller.py
```
*(Note: OS-Ken 4.2.1 no longer provides the `osken-manager` CLI script, so we use a custom launcher that programmatically instantiates the OSKenApp via `AppManager`.)*

**2. Start Mininet**
In a separate WSL terminal, start the Mininet topology:
```bash
sudo PYTHONPATH=. python3 sdn/topology/basic_topology.py
```

**3. Test Connectivity (Mininet CLI)**
```bash
mininet> pingall
mininet> h1 ping -c 5 h2
```

**4. Inspect OpenFlow Flows**
Open another WSL terminal and inspect the flows on `s1`:
```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

**5. Observe Statistics**
Flow statistics and connection events will be logged in the controller terminal periodically.

**6. Cleanup**
When finished, stop the controller (Ctrl+C) and Mininet (`exit`), then clean up Mininet:
```bash
sudo mn -c
```

### Captive portal (sign-in before access)
The controller now starts from zero trust: a host can reach only the sign-in
portal (10.0.0.254, added by `basic_topology.py`) until a user signs in. Sessions
expire, a self-healing block ends the session, and a host whose risk stays in
the MONITOR band must sign in again. Demo logins: `alice / alice123`, `bob / bob123`.
```
mininet> h1 curl -s -d username=alice -d password=alice123 http://10.0.0.254:8000/portal/login
```
See [docs/captive_portal.md](docs/captive_portal.md). Turn it off for one run with
`CAPTIVE_PORTAL=off` on the controller (and `--no-portal` on the topology).

### Troubleshooting
- **No connection between switch and controller:** Ensure the controller is listening on `127.0.0.1:6633` and `basic_topology.py` sets the controller correctly.
- **Mininet fails to start:** Ensure you have root privileges (`sudo`) and run `sudo mn -c` to clear stale resources.
- **os-ken imports fail:** Ensure `os-ken` is installed in your python environment.

## Development Phases

| Phase | Description | Status |
|---|---|---|
| 1 | Project Foundation & Config | ✅ Complete |
| 2 | Mininet Topology & Ryu Controller | ✅ Complete |
| 3 | Traffic Collection & Flow Statistics | ✅ Complete |
| 4A | AI Model Training (Offline) | ✅ Complete |
| 4B | AI Model Integration (Live) | 🔲 Pending |
| 5 | SHAP Explainability | 🔲 Pending |
| 6 | Zero Trust Policy Engine | 🔲 Pending |
| 7 | Self-Healing with Rollback | 🔲 Pending |
| 8 | FastAPI Backend | 🔲 Pending |
| 9 | React Dashboard | 🔲 Pending |
| 10 | Integration & Testing | 🔲 Pending |

## License

This project is developed as part of a BTech final-year academic project.

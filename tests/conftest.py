"""
Shared pytest fixtures for the Self-Healing Zero-Trust Network test suite.
"""

import os
import sys
from pathlib import Path

import pytest

# Ensure the project root is on sys.path so all packages are importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def project_config():
    """Load and return the project configuration dictionary."""
    from config import load_config
    return load_config()


@pytest.fixture
def project_root():
    """Return the project root Path."""
    return PROJECT_ROOT


@pytest.fixture
def tmp_log_dir(tmp_path):
    """Provide a temporary directory for log files during tests."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    return log_dir

"""
Configuration package for the Self-Healing Zero-Trust Network project.

Provides centralised configuration loading and logging setup.

Usage:
    from config import load_config, setup_logging

    config = load_config()
    setup_logging(config)
"""

from config.config import get_project_root, load_config
from config.logging_config import setup_logging

__all__ = ["load_config", "setup_logging", "get_project_root"]

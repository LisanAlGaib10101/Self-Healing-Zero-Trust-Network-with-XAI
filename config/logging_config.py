"""
Logging configuration for the Self-Healing Zero-Trust Network project.

Reads logging settings from the project config and configures Python's
logging module accordingly. Supports console and optional file output.
"""

import logging
import os
from pathlib import Path


def setup_logging(config: dict | None = None) -> logging.Logger:
    """
    Configure the root logger based on project configuration.

    Args:
        config: Full project config dict (as returned by load_config).
                If None, uses sensible defaults.

    Returns:
        logging.Logger: The configured root logger.
    """
    # Extract logging section with defaults
    log_config = {}
    if config and "logging" in config:
        log_config = config["logging"]

    level_name = log_config.get("level", "INFO").upper()
    log_format = log_config.get(
        "format",
        "%(asctime)s | %(name)-25s | %(levelname)-8s | %(message)s"
    )
    date_format = log_config.get("date_format", "%Y-%m-%d %H:%M:%S")
    file_enabled = log_config.get("file_enabled", False)
    file_path = log_config.get("file_path", "logs/app.log")

    # Map string level to logging constant
    level = getattr(logging, level_name, logging.INFO)

    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Remove existing handlers to avoid duplicates on re-init, keeping pytest caplog intact
    for h in list(root_logger.handlers):
        if "pytest" not in h.__class__.__module__:
            root_logger.removeHandler(h)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    console_formatter = logging.Formatter(log_format, datefmt=date_format)
    console_handler.setFormatter(console_formatter)
    root_logger.addHandler(console_handler)

    # Optional file handler
    if file_enabled:
        log_file = Path(file_path)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(str(log_file), encoding="utf-8")
        file_handler.setLevel(level)
        file_formatter = logging.Formatter(log_format, datefmt=date_format)
        file_handler.setFormatter(file_formatter)
        root_logger.addHandler(file_handler)

    # Log the initialisation
    logger = logging.getLogger("config.logging")
    logger.debug("Logging configured — level=%s, file=%s", level_name, file_enabled)

    return root_logger

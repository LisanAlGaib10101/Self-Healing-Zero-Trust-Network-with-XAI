"""
Configuration loader for the Self-Healing Zero-Trust Network project.

Reads config/config.yaml and supports environment variable overrides
using the pattern: PROJECT_<SECTION>_<KEY>=value

Example:
    PROJECT_LOGGING_LEVEL=DEBUG
    PROJECT_BACKEND_PORT=9000
"""

import os
from pathlib import Path

import yaml


def get_project_root() -> Path:
    """
    Return the project root directory.

    Computed relative to this file's location (config/ is one level below root).
    Never hard-codes an absolute path.
    """
    return Path(__file__).resolve().parent.parent


def load_config(config_path: str | None = None) -> dict:
    """
    Load configuration from YAML and apply environment variable overrides.

    Args:
        config_path: Optional explicit path to config.yaml.
                     Defaults to <project_root>/config/config.yaml.

    Returns:
        dict: Merged configuration dictionary.

    Raises:
        FileNotFoundError: If the config file does not exist.
    """
    if config_path is None:
        config_path = get_project_root() / "config" / "config.yaml"
    else:
        config_path = Path(config_path)

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    if config is None:
        config = {}

    # Apply environment variable overrides
    _apply_env_overrides(config)

    # Validate configuration sections
    _validate_config(config)

    return config


def _validate_config(config: dict) -> None:
    """Validate configuration sections such as stats and flow."""
    if "stats" in config and config["stats"] is not None:
        stats = config["stats"]
        if not isinstance(stats, dict):
            raise ValueError(f"stats section must be a dictionary, got {type(stats).__name__}")
        if "max_flows_per_poll" in stats:
            val = stats["max_flows_per_poll"]
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"stats.max_flows_per_poll must be an integer > 0, got {val!r}")
        if "yield_every" in stats:
            val = stats["yield_every"]
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"stats.yield_every must be an integer > 0, got {val!r}")

    if "flow" in config and config["flow"] is not None:
        flow = config["flow"]
        if not isinstance(flow, dict):
            raise ValueError(f"flow section must be a dictionary, got {type(flow).__name__}")
        if "idle_timeout_seconds" in flow:
            val = flow["idle_timeout_seconds"]
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"flow.idle_timeout_seconds must be an integer >= 0, got {val!r}")


def _apply_env_overrides(config: dict, prefix: str = "PROJECT") -> None:
    """
    Override config values using environment variables.

    Scans for env vars matching PROJECT_<SECTION>_<KEY> and updates
    the corresponding nested config value. Supports one level of nesting.

    Type coercion:
        - "true" / "false" → bool
        - Strings that look like integers → int
        - Strings that look like floats → float
    """
    for env_key, env_value in os.environ.items():
        if not env_key.startswith(f"{prefix}_"):
            continue

        parts = env_key[len(prefix) + 1:].lower().split("_", maxsplit=1)

        if len(parts) == 2:
            section, key = parts
            if section in config and isinstance(config[section], dict):
                config[section][key] = _coerce_type(env_value)
        elif len(parts) == 1:
            key = parts[0]
            config[key] = _coerce_type(env_value)


def _coerce_type(value: str):
    """
    Coerce a string environment variable value to an appropriate Python type.
    """
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value

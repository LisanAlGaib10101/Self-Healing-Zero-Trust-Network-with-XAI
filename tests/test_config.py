"""
Tests for the configuration system.
"""

import os
from pathlib import Path

import pytest


class TestLoadConfig:
    """Tests for config loading from YAML."""

    def test_load_config_returns_dict(self, project_config):
        """Config loader should return a dictionary."""
        assert isinstance(project_config, dict)

    def test_config_has_required_sections(self, project_config):
        """Config must contain all top-level sections."""
        expected_sections = [
            "project", "logging", "database",
            "sdn", "ai", "security", "backend"
        ]
        for section in expected_sections:
            assert section in project_config, f"Missing config section: {section}"

    def test_project_metadata(self, project_config):
        """Project section should have name and version."""
        project = project_config["project"]
        assert "name" in project
        assert "version" in project
        assert isinstance(project["name"], str)
        assert len(project["name"]) > 0

    def test_database_is_sqlite(self, project_config):
        """Database type must always be SQLite."""
        db = project_config["database"]
        assert db["type"] == "sqlite"

    def test_logging_has_level(self, project_config):
        """Logging section must specify a level."""
        assert "level" in project_config["logging"]

    def test_self_healing_has_recovery(self, project_config):
        """Self-healing config must have hard timeout and priority."""
        sh = project_config["security"]["self_healing"]
        assert "hard_timeout_seconds" in sh
        assert "priority" in sh


class TestProjectRoot:
    """Tests for project root resolution."""

    def test_project_root_exists(self):
        """get_project_root() should return a real directory."""
        from config.config import get_project_root
        root = get_project_root()
        assert root.exists()
        assert root.is_dir()

    def test_project_root_contains_config(self):
        """Project root should contain the config/ directory."""
        from config.config import get_project_root
        root = get_project_root()
        assert (root / "config").is_dir()
        assert (root / "config" / "config.yaml").is_file()


class TestEnvOverrides:
    """Tests for environment variable overrides."""

    def test_env_override_logging_level(self, monkeypatch):
        """PROJECT_LOGGING_LEVEL env var should override YAML value."""
        monkeypatch.setenv("PROJECT_LOGGING_LEVEL", "DEBUG")

        from config.config import load_config
        config = load_config()

        assert config["logging"]["level"] == "DEBUG"

    def test_env_override_backend_port(self, monkeypatch):
        """PROJECT_BACKEND_PORT env var should override and coerce to int."""
        monkeypatch.setenv("PROJECT_BACKEND_PORT", "9000")

        from config.config import load_config
        config = load_config()

        assert config["backend"]["port"] == 9000
        assert isinstance(config["backend"]["port"], int)

    def test_env_override_bool_coercion(self, monkeypatch):
        """Boolean env var values should be coerced properly."""
        monkeypatch.setenv("PROJECT_BACKEND_DEBUG", "false")

        from config.config import load_config
        config = load_config()

        assert config["backend"]["debug"] is False


class TestConfigFileNotFound:
    """Tests for missing config file handling."""

    def test_missing_config_raises_error(self):
        """Loading a non-existent config file should raise FileNotFoundError."""
        from config.config import load_config
        with pytest.raises(FileNotFoundError):
            load_config("/nonexistent/path/config.yaml")

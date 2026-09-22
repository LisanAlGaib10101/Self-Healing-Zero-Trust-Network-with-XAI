"""
Tests for the logging configuration system.
"""

import logging


class TestSetupLogging:
    """Tests for logging initialisation."""

    def test_setup_logging_returns_logger(self, project_config):
        """setup_logging should return a Logger instance."""
        from config.logging_config import setup_logging
        logger = setup_logging(project_config)
        assert isinstance(logger, logging.Logger)

    def test_setup_logging_with_defaults(self):
        """setup_logging should work with None config (defaults)."""
        from config.logging_config import setup_logging
        logger = setup_logging(None)
        assert isinstance(logger, logging.Logger)

    def test_console_handler_exists(self, project_config):
        """Root logger should have at least one StreamHandler."""
        from config.logging_config import setup_logging
        setup_logging(project_config)
        root = logging.getLogger()
        stream_handlers = [
            h for h in root.handlers
            if isinstance(h, logging.StreamHandler)
        ]
        assert len(stream_handlers) >= 1

    def test_log_level_set_correctly(self, project_config):
        """Root logger level should match config."""
        from config.logging_config import setup_logging
        setup_logging(project_config)
        root = logging.getLogger()
        expected_level = project_config["logging"]["level"].upper()
        assert root.level == getattr(logging, expected_level)

    def test_log_output_captured(self, project_config, caplog):
        """A log message at the configured level should be captured."""
        from config.logging_config import setup_logging
        setup_logging(project_config)

        test_logger = logging.getLogger("test.logging")
        with caplog.at_level(logging.INFO):
            test_logger.info("Foundation test message")

        assert "Foundation test message" in caplog.text

    def test_no_duplicate_handlers(self, project_config):
        """Calling setup_logging twice should not duplicate handlers."""
        from config.logging_config import setup_logging
        setup_logging(project_config)
        handler_count_1 = len(logging.getLogger().handlers)

        setup_logging(project_config)
        handler_count_2 = len(logging.getLogger().handlers)

        assert handler_count_1 == handler_count_2

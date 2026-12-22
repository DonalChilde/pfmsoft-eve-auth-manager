"""Tests for application logging configuration."""

import logging
import logging.handlers
from pathlib import Path

import pytest

import pfmsoft.eve_auth_manager.logging_config as logging_config_module


def test_setup_logging_creates_directory_and_installs_dict_config(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Logging setup should create the directory and pass a full dictConfig."""
    captured: dict[str, object] = {}
    log_dir = tmp_path / "logs"

    def fake_dict_config(config: dict[str, object]) -> None:
        captured["config"] = config

    monkeypatch.setattr(
        logging_config_module.logging.config, "dictConfig", fake_dict_config
    )

    logging_config_module.setup_logging(log_dir=log_dir, log_level="ERROR")

    assert log_dir.is_dir()
    config = captured["config"]
    assert isinstance(config, dict)
    assert config["version"] == 1
    assert config["disable_existing_loggers"] is False
    assert config["loggers"][""]["level"] == "ERROR"
    assert config["handlers"]["file"]["filename"] == log_dir / "debug.log"
    assert (
        config["handlers"]["rot_file_info"]["filename"] == log_dir / "rotating_info.log"
    )
    assert (
        config["handlers"]["rot_file_warn"]["filename"] == log_dir / "rotating_warn.log"
    )
    assert config["loggers"][""]["handlers"] == [
        "rot_file_info",
        "rot_file_warn",
        "console",
    ]


def test_deferred_handler_replays_and_removes_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deferred logging should replay records to configured real handlers."""
    root_logger = logging.getLogger()
    original_handlers = root_logger.handlers[:]
    original_level = root_logger.level
    real_handler = logging.handlers.BufferingHandler(capacity=10)
    monkeypatch.setattr(root_logger, "handlers", [real_handler])

    logging_config_module.init_deferred_handler()
    record = logging.LogRecord(
        "test", logging.WARNING, __file__, 1, "buffered", (), None
    )
    deferred = next(
        handler
        for handler in root_logger.handlers
        if isinstance(handler, logging_config_module.DeferredHandler)
    )
    deferred.handle(record)

    logging_config_module.flush_deferred_handler()

    assert real_handler.buffer == [record]
    assert not any(
        isinstance(handler, logging_config_module.DeferredHandler)
        for handler in root_logger.handlers
    )
    monkeypatch.setattr(root_logger, "handlers", original_handlers)
    root_logger.setLevel(original_level)

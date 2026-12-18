"""Logging configuration helpers for Eve Auth Manager.

Provides the default dictConfig-based logging setup used by the application,
including console output and rotating file handlers.

Notes:
    The logging configuration dictionary is intended to be customized in the
    handlers and loggers sections if the application needs different output
    destinations or verbosity.
"""

import logging
import logging.config
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


def setup_logging(*, log_dir: Path, log_level: str = "INFO") -> None:
    """Configure application logging handlers and formatters.

    Creates the target log directory when needed, then installs the default
    dictConfig-based logging setup for console and rotating file output.

    Args:
        log_dir: Directory where log files should be created.
        log_level: Root logger threshold for configured application logging.

    Notes:
        The root logger applies `log_level` before handler thresholds. The info
        and warning files then accept INFO and WARNING respectively, while the
        console accepts CRITICAL.
    """
    log_dir.mkdir(parents=True, exist_ok=True)

    root_logger = logging.getLogger()
    deferred_handlers = [
        handler
        for handler in root_logger.handlers
        if isinstance(handler, DeferredHandler)
    ]

    log_config: dict[str, Any] = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "consoleFormatter": {
                "format": "%(asctime)s | %(name)s | %(levelname)s : %(message)s",
            },
            "fileFormatter": {
                "format": "%(asctime)s | %(name)s | %(levelname)-8s : %(message)s",
            },
            "brief": {
                "datefmt": "%H:%M:%S",
                "format": "%(levelname)-8s; %(name)s; %(message)s;",
            },
            "single-line": {
                "datefmt": "%H:%M:%S",
                "format": "%(levelname)-8s; %(asctime)s; %(name)s; %(module)s:%(funcName)s;%(lineno)d: %(message)s",
            },
            "multi-process": {
                "datefmt": "%H:%M:%S",
                "format": "%(levelname)-8s; [%(process)d]; %(name)s; %(module)s:%(funcName)s;%(lineno)d: %(message)s",
            },
            "multi-thread": {
                "datefmt": "%H:%M:%S",
                "format": "%(levelname)-8s; %(threadName)s; %(name)s; %(module)s:%(funcName)s;%(lineno)d: %(message)s",
            },
            "verbose": {
                "format": "%(levelname)-8s; [%(process)d]; %(threadName)s; %(name)s; %(module)s:%(funcName)s;%(lineno)d"
                ": %(message)s"
            },
            "multiline": {
                "format": "Level: %(levelname)s\nTime: %(asctime)s\nProcess: %(process)d\nThread: %(threadName)s\nLogger"
                ": %(name)s\nPath: %(module)s:%(lineno)d\nFunction :%(funcName)s\nMessage: %(message)s\n"
            },
            "mine": {
                "format": "%(asctime)s | %(levelname)-8s | %(funcName)s | %(message)s | [in %(pathname)s | %(lineno)d]"
            },
            "mine-multi": {
                "format": "%(asctime)s | %(levelname)-8s | %(funcName)s | [in %(pathname)s | %(lineno)d]\n\t %(message)s"
            },
        },
        "handlers": {
            "file": {
                "filename": log_dir / "debug.log",
                "level": "DEBUG",
                "class": "logging.FileHandler",
                "formatter": "mine",
            },
            "console": {
                "level": "CRITICAL",
                "class": "logging.StreamHandler",
                "formatter": "consoleFormatter",
            },
            "rot_file_info": {
                "class": "logging.handlers.RotatingFileHandler",
                "formatter": "mine-multi",
                "level": "INFO",
                "filename": log_dir / "rotating_info.log",
                "mode": "a",
                "encoding": "utf-8",
                "maxBytes": 10000000,
                "backupCount": 10,
            },
            "rot_file_warn": {
                "class": "logging.handlers.RotatingFileHandler",
                "formatter": "mine-multi",
                "level": "WARNING",
                "filename": log_dir / "rotating_warn.log",
                "mode": "a",
                "encoding": "utf-8",
                "maxBytes": 500000,
                "backupCount": 4,
            },
        },
        "loggers": {
            "": {
                "handlers": ["rot_file_info", "rot_file_warn", "console"],
                "level": log_level,
            },
        },
    }
    logging.config.dictConfig(log_config)

    for deferred in deferred_handlers:
        if deferred not in root_logger.handlers:
            root_logger.addHandler(deferred)


class DeferredHandler(logging.Handler):
    """Buffer log records until real handlers are configured."""

    def __init__(self, level: int = logging.NOTSET) -> None:
        """Initialize an in-memory log record buffer."""
        super().__init__(level)
        self.buffer: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        """Store a record for later replay."""
        self.buffer.append(record)

    def flush_to(self, handlers: list[logging.Handler]) -> None:
        """Replay buffered records through compatible handlers, then clear."""
        for record in self.buffer:
            for handler in handlers:
                if record.levelno >= handler.level:
                    handler.handle(record)
        self.buffer.clear()


def init_deferred_handler() -> None:
    """Capture logging before the application configures real handlers."""
    root_logger = logging.getLogger()
    if any(isinstance(handler, DeferredHandler) for handler in root_logger.handlers):
        return
    root_logger.setLevel(logging.DEBUG)
    root_logger.addHandler(DeferredHandler())


def flush_deferred_handler() -> None:
    """Replay buffered records to configured handlers and remove the buffer."""
    root_logger = logging.getLogger()
    deferred_handlers = [
        handler
        for handler in root_logger.handlers
        if isinstance(handler, DeferredHandler)
    ]
    if not deferred_handlers:
        return

    real_handlers = [
        handler
        for handler in root_logger.handlers
        if not isinstance(handler, DeferredHandler)
    ]
    for deferred in deferred_handlers:
        deferred.flush_to(real_handlers)
        root_logger.removeHandler(deferred)

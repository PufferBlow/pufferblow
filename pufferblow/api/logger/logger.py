import logging
import os
import sys

from loguru import logger

try:
    from gunicorn.app.base import BaseApplication
    from gunicorn.glogging import Logger

    GUNICORN_AVAILABLE = True
except ImportError:
    BaseApplication = object
    Logger = object
    GUNICORN_AVAILABLE = False

JSON_LOGS = True if os.environ.get("JSON_LOGS", "0") == "1" else False


def WORKERS(workers_number) -> int:
    """WORKERS."""
    return int(os.environ.get("GUNICORN_WORKERS", workers_number))


class InterceptHandler(logging.Handler):
    """InterceptHandler class."""

    def emit(self, record):
        # get corresponding Loguru level if it exists
        """Emit."""
        try:
            level = logger.level(record.levelname).name
        except ValueError:
            level = record.levelno

        # find caller from where originated the logged message
        frame, depth = sys._getframe(6), 6
        while frame and frame.f_code.co_filename == logging.__file__:
            frame = frame.f_back
            depth += 1

        logger.opt(depth=depth, exception=record.exc_info).log(
            level, record.getMessage()
        )


class StubbedGunicornLogger(Logger):
    """StubbedGunicornLogger class."""

    log_level: str = None

    def setup(self, cfg):
        """Setup."""
        handler = logging.NullHandler()
        self.error_logger = logging.getLogger("gunicorn.error")
        self.error_logger.addHandler(handler)
        self.access_logger = logging.getLogger("gunicorn.access")
        self.access_logger.addHandler(handler)
        self.error_logger.setLevel(self.log_level)
        self.access_logger.setLevel(self.log_level)


class StandaloneApplication(BaseApplication):
    """Our Gunicorn application."""

    def __init__(self, app, options=None):
        """Initialize the instance."""
        if not GUNICORN_AVAILABLE:
            raise RuntimeError(
                "Gunicorn is not installed. Install the production dependencies "
                "or use the development server mode."
            )
        self.options = options or {}
        self.application = app
        super().__init__()

    def load_config(self):
        """Load config."""
        config = {
            key: value
            for key, value in self.options.items()
            if key in self.cfg.settings and value is not None
        }
        for key, value in config.items():
            self.cfg.set(key.lower(), value)

    def load(self):
        """Load."""
        return self.application

import logging
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler

from core.config import config

_console = Console(stderr=True)

_level = getattr(logging, config.log_level, logging.INFO)

_handlers: list[logging.Handler] = [
    RichHandler(console=_console, show_time=True, show_path=False, markup=True),
]

if config.log_file:
    Path(config.log_file).parent.mkdir(parents=True, exist_ok=True)
    _handlers.append(logging.FileHandler(config.log_file, encoding="utf-8"))

logging.basicConfig(
    level=_level,
    format="%(message)s",
    datefmt="[%X]",
    handlers=_handlers,
)

logger = logging.getLogger("autorecon")

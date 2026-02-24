"""Logging configuration for detection plugin."""

import logging
import logging.config
from pathlib import Path
import yaml

def setup_logging() -> None:
    path = Path(__file__).parent / "logging.yaml"

    if not path.exists():
        return

    with path.open("r") as f:
        logging.config.dictConfig(yaml.safe_load(f))

"""Logging configuration for detection plugin."""

import logging
import logging.config
from pathlib import Path
import yaml
from .expr import AndCondition, OrCondition


def setup_logging() -> None:
    path = Path(__file__).parent / "logging.yaml"

    if not path.exists():
        return

    with path.open("r") as f:
        logging.config.dictConfig(yaml.safe_load(f))


def log_tree(logger, obj, indent=0):
    try:
        prefix = "  " * indent

        if isinstance(obj, dict):
            logger.info(f"{prefix}dict ({len(obj)} items)")
            for k, v in obj.items():
                logger.info(f"{prefix}  key: {repr(k)} ({type(k).__name__})")
                log_tree(logger, v, indent + 2)

        elif isinstance(obj, list):
            logger.info(f"{prefix}list ({len(obj)} items)")
            for i, item in enumerate(obj):
                logger.info(f"{prefix}  index [{i}]")
                log_tree(logger, item, indent + 2)

        elif isinstance(obj, tuple):
            logger.info(f"{prefix}tuple ({len(obj)} items)")
            for i, item in enumerate(obj):
                logger.info(f"{prefix}  index [{i}]")
                log_tree(logger, item, indent + 2)

        elif isinstance(obj, AndCondition):
            logger.info(f"{prefix}AndCondition")
            for item in [obj.left, obj.right]:
                log_tree(logger, item, indent + 2)

        elif isinstance(obj, OrCondition):
            logger.info(f"{prefix}OrCondition")
            for item in [obj.left, obj.right]:
                log_tree(logger, item, indent + 2)
        else:
            logger.info(f"{prefix}{repr(obj)} ({type(obj).__name__})")
    except RecursionError:
        logger.warning("Recursion Error")

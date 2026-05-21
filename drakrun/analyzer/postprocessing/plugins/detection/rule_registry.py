import importlib
import logging
import pkgutil
from typing import List, Type

from .rules.base import BaseRule

logger = logging.getLogger(__name__)

rules: List[Type[BaseRule]] = []


def rule(rule_cls: Type[BaseRule]) -> Type[BaseRule]:
    """Decorator to add a rule class to the registry."""
    rules.append(rule_cls)
    return rule_cls


def _load_rules() -> None:
    """Import all rule modules to trigger @rule decorators."""
    from . import rules as rules_package

    if hasattr(rules_package, "__path__"):
        for _, name, _ in pkgutil.walk_packages(
            rules_package.__path__, rules_package.__name__ + "."
        ):
            try:
                importlib.import_module(name)
            except Exception as e:
                logger.error(f"Failed to load rule module {name}: {e}")


# Auto-load rules when this module is imported
_load_rules()

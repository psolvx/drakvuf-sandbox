from abc import ABC
from typing import Callable, Optional, Type, Union

from ..expr import Condition
from ..models import Finding, RegistrySetEvent


class BaseRule(ABC):
    """
    Base class for all rules with configurable behavior.
    """

    # Rule metadata (override in subclasses)
    name: str = None  # Required
    title: str = None
    description: str = None
    tags: list = []
    author: str = None
    id: str = None

    # Reporting behavior
    report_once: bool = True  # Report once per process, or on every match
    per_process_instance: bool = False  # Create separate instance per process

    def finalize(self) -> Union[None, Finding, list[Finding]]:
        return None


def on(event_type: Type, condition: Optional[Condition] = None):
    """
    Tags a method for subscription.
    Callback subscriptions are kept in function attribute:
    _subscriptions: list[tuple[Type, Condition | None]]

    Usage:
      # Subscribe to all Calls
      @on(Call)
      def handle(call): ...

      # Subscribe to specific method (indexed)
      @on(Call, f.method == "NtSetValueKey")

      # Subscribe to specific event action (indexed)
      @on(MemoryEvent, f.action == MemoryAction.WRITE)

      # Complex filtering (not indexed, uses expression)
      @on(RegistrySetEvent, f.target_object.icontains("\\Run"))
    """

    def decorator(func: Callable):
        if not hasattr(func, "_subscriptions"):
            func._subscriptions = []

        func._subscriptions.append((event_type, condition))
        return func

    return decorator

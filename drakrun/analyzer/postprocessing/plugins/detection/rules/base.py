from abc import ABC
from typing import Callable, Optional, Type, Union

from ..expr import Condition
from ..models import Finding


class BaseRule(ABC):
    """
    Base class for all rules.
    Maintains the subscription list via the decorator.
    """

    # This will be populated by the @on decorator
    _subscriptions: list[tuple[Type, Condition | None]]

    def finalize(self) -> Union[None, Finding, list[Finding]]:
        return None


def on(item_type: Type, condition: Optional[Condition] = None):
    """
    Tags a method for subscription.

    Usage:
      # Subscribe to all Calls
      @on(Call)
      def handle(call): ...

      # Subscribe to specific method (indexed)
      @on(Call, f.method == "NtSetValueKey")

      # Subscribe to specific event action (indexed)
      @on(MemoryEvent, f.action == MemoryAction.WRITE)

      # Complex filtering (not indexed, uses expression)
      @on(RegistryEvent, f.key_path.icontains("\\Run"))
    """

    def decorator(func: Callable):
        if not hasattr(func, "_subscriptions"):
            func._subscriptions = []

        func._subscriptions.append((item_type, condition))
        return func

    return decorator

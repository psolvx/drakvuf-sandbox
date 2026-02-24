from abc import ABC
from typing import Any, Callable, List, Optional, Type, Union

from ..context import AnalysisContext
from ..expr import Condition
from ..models import Finding


class BaseRule(ABC):
    """
    Base class for all rules.
    Maintains the subscription list via the decorator.
    """

    # This will be populated by the @on decorator
    # List[Tuple[Type, Condition | None]]
    _subscriptions: List[Any]

    def finalize(self, context: AnalysisContext) -> Union[None, Finding, List[Finding]]:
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

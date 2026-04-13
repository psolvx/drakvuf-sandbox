"""
Detection engine for behavioral analysis.

Uses simple indexing:
- Call: indexed by method name
- Event: indexed by action value
"""

from dataclasses import dataclass
import inspect
import logging
from collections import defaultdict, deque
from typing import Protocol, Optional, List, Any, Type, Union
from ..plugin_base import PostprocessContext
from . import context
from .expr import Condition
from .models import Call, Event, Finding


logger = logging.getLogger(__name__)


class RuleProtocol(Protocol):
    """Unified interface for all rule types (Sigma and Python rules)."""

    name: str  # Rule identifier
    title: Optional[str] = None  # Human-readable title
    description: Optional[str] = None  # Detailed description
    tags: List[str] = []  # Rule tags/categories
    author: Optional[str] = None  # Rule author
    id: Optional[str] = None  # Rule ID (e.g., Sigma UUID)

    # Configuration for Python rules
    report_once: bool = False  # If True, report only once per process
    per_process_instance: bool = False  # If True, create separate instance per seqid


@dataclass(frozen=True)
class CallbackInfo:
    event_type: Type[Event]
    condition: Condition
    callback: callable
    rule: RuleProtocol  # Changed: now uses unified protocol
    pass_to_callback: bool = False  # pass this class to callback as 2nd argument
    report_once: bool = True
    per_process_instance: bool = False


    @property
    def rule_name(self) -> str:
        """Convenience property for backward compatibility."""
        return self.rule.title if hasattr(self.rule, "title") else self.rule.name


class DetectionEngine:
    """
    Stream-based detection engine with indexed dispatch.

    Indexing strategy:
    - Call: indexed by `method` field (e.g., "NtWriteVirtualMemory")
    - Event: indexed by `action` field (e.g., MemoryAction.WRITE)

    Expressions are used for all non-indexed filtering.
    """

    def __init__(self, postprocess_context: PostprocessContext):
        context.process_tree = postprocess_context.process_tree
        self.queue = deque()
        self.rules = []

        # Call index: method -> [handlers]
        self._call_index: dict[str, list[dict]] = defaultdict(list)

        # Event index: (event_type, action) -> [handlers]
        self._event_index: dict[tuple[Type, Any], list[dict]] = defaultdict(list)

        # Type-only handlers: type -> [handlers]
        self._type_index: dict[Type, list[dict]] = defaultdict(list)
        self.processed_events = 0
        self.callbacks_called = 0
        self.max_queue_size = 100000  # Safety limit to prevent infinite loops

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            self.finish()
        except Exception as e:
            logger.error(f"Error during engine finalization: {e}")
        return False

    def register_rule(self, rule_instance: Any):
        """
        Registers a rule class instance, by registering all callbacks defined in the rule.
        """
        self.rules.append(rule_instance)
        rule_name = type(rule_instance).__name__
        logger.debug(f"Registering rule: {rule_name}")

        subscription_count = 0
        for name, method in inspect.getmembers(
            rule_instance, predicate=inspect.ismethod
        ):
            if hasattr(method, "_subscriptions"):
                for item_type, condition in method._subscriptions:
                    self.register_callback(
                        CallbackInfo(
                            event_type=item_type,
                            condition=condition,
                            callback=method,
                            rule=rule_instance,
                        )
                    )
                    subscription_count += 1
        logger.debug(
            f"Rule {rule_name} registered with {subscription_count} subscription(s)"
        )

    def register_callback(self, callback_info: CallbackInfo):
        """
        Registers a callback function for an Event with optional Condition.
        """
        # Determine index based on type and condition
        index_key = self._get_index_key(
            callback_info.event_type, callback_info.condition
        )
        if index_key is not None:
            self._add_to_index(callback_info.event_type, index_key, callback_info)
        else:
            self._type_index[callback_info.event_type].append(callback_info)

    def _get_index_key(self, item_type: Type, condition: Condition | None) -> Any:
        """
        Extract index key from condition.
        Returns the method name for Call or action value for other Events.
        """
        if condition is None:
            return None

        hint = condition.get_index_hint()
        if hint is None:
            return None

        field_name, field_value = hint

        # For Call, index on 'method'
        if item_type == Call and field_name == "method":
            return field_value

        # For other Events, index on 'action'
        elif issubclass(item_type, Event) and field_name == "action":
            return field_value

        return None

    def _add_to_index(self, item_type: Type, key: Any, callback_info: CallbackInfo):
        """Add handler to the appropriate index."""
        if item_type == Call:
            self._call_index[key].append(callback_info)
        elif issubclass(item_type, Event):
            # Key by (event_type, action)
            self._event_index[(item_type, key)].append(callback_info)
        else:
            # Fallback to type index
            self._type_index[item_type].append(callback_info)

    def process(self, item: Event):
        """Main entry point for streaming logs."""
        self.queue.append(item)
        self._drain()

    def finish(self):
        logger.info("Finalizing rules...")

        for rule in self.rules:
            try:
                results = rule.finalize()
                if results:
                    self._process_results(results)

            except Exception as e:
                logger.error(f"Error finalizing rule {type(rule).__name__}: {e}")

        self._drain()
        logger.info(f"Processed {self.processed_events} events, called {self.callbacks_called} callbacks")

    def _drain(self):
        """Depth-First processing of the queue with indexed filtering."""
        iteration_count = 0
        max_iterations = 10000000  # Safety limit

        while self.queue:
            iteration_count += 1
            if iteration_count > max_iterations:
                logger.error(f"Processing exceeded maximum iterations ({max_iterations}), breaking to prevent infinite loop")
                break

            if self.processed_events % 10000 == 0:
                logger.info(f"Processed {self.processed_events} events, queue size: {len(self.queue)}")

            self.processed_events += 1
            item = self.queue.popleft()

            item_type = type(item)

            # Get candidates using index
            candidates = self._get_candidates(item, item_type)

            # DEBUG: Log when we have many candidates for a single event
            if len(candidates) > 100:
                logger.warning(f"Event {self.processed_events} ({item_type.__name__}) has {len(candidates)} candidates")

            for callback_info in candidates:
                handler = callback_info.callback
                condition = callback_info.condition

                # DEBUG: Log which callback we're about to check
                #if self.processed_events >= 745655:
                #    logger.info(f"Checking callback: {callback_info.rule_name}, {item}")

                # Apply expression filter
                if condition is not None and not condition.evaluate(item):
                    continue

                try:
                    if callback_info.pass_to_callback:
                        results = handler(item, callback_info)
                    else:
                        results = handler(item)

                    self.callbacks_called += 1
                    if results:
                        self._process_results(results)

                except Exception as e:
                    rule_name = callback_info.rule_name
                    method_name = callback_info.callback.__name__
                    logger.exception(f"Error in rule {rule_name}.{method_name}: {e}")

    def _get_candidates(self, item: Event, item_type: Type) -> list[CallbackInfo]:
        """Get candidate handlers for an item using indexes."""
        candidates = []
        seen_handlers = set()

        # Type-only handlers
        if item_type in self._type_index:
            for callback_info in self._type_index[item_type]:
                h_id = id(callback_info)
                if h_id not in seen_handlers:
                    candidates.append(callback_info)
                    seen_handlers.add(h_id)

        # Indexed handlers
        elif item_type == Call:
            # Call is indexed by method
            call_handlers = self._call_index.get(item.method)
            if call_handlers:
                for callback_info in call_handlers:
                    h_id = id(callback_info)
                    if h_id not in seen_handlers:
                        candidates.append(callback_info)
                        seen_handlers.add(h_id)

        elif isinstance(item, Event):
            # other Events are indexed by (type, action)
            key = (item_type, item.action)
            event_handlers = self._event_index.get(key)
            if event_handlers:
                for callback_info in event_handlers:
                    h_id = id(callback_info)
                    if h_id not in seen_handlers:
                        candidates.append(callback_info)
                        seen_handlers.add(h_id)

        return candidates

    def _process_results(
        self, results: Union[Event, Finding, list[Union[Event, Finding]]]
    ):
        if not isinstance(results, list):
            results = [results]

        items_to_queue = []
        findings_count = 0

        for res in results:
            if isinstance(res, Finding):
                context.findings.append(res)
                findings_count += 1
                logger.info(
                    f"Finding added: {res.title} (confidence: {res.confidence})"
                )

            elif isinstance(res, Event):
                items_to_queue.append(res)
                logger.debug(f"Queueing {type(res).__name__} for further processing")

        if items_to_queue:
            self.queue.extendleft(reversed(items_to_queue))
            logger.debug(f"Added {len(items_to_queue)} item(s) to processing queue")

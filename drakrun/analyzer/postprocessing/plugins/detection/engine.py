"""
Detection engine for behavioral analysis.

Uses dynamic field-based indexing:
- Exact match index: any field with exact value comparison
- Hyperscan index: regex patterns per field
- Type index: fallback for non-indexable conditions
"""

from dataclasses import dataclass
import inspect
import logging
from collections import defaultdict, deque
from typing import Protocol, Optional, List, Any, Type, Union

from ..plugin_base import PostprocessContext
from . import context
from .expr import Condition, extract_indexable_atoms, IndexHint
from .models import Call, Event, FindingInstance


logger = logging.getLogger(__name__)


class RuleProtocol(Protocol):
    """Unified interface for all rule types (Sigma and Python rules)."""

    name: str  # Rule identifier
    title: Optional[str] = None  # Human-readable title
    description: Optional[str] = None  # Detailed description
    tags: List[str] = []  # Rule tags/categories
    author: Optional[str] = None  # Rule author
    id: Optional[str] = None  # Rule ID (e.g., Sigma UUID)

@dataclass(frozen=True)
class CallbackInfo:
    event_type: Type[Event]
    condition: Condition
    callback: callable
    rule: RuleProtocol  # Changed: now uses unified protocol
    pass_to_callback: bool = False  # pass this class to callback as 2nd argument
    converted_rule: Optional[Any] = None  # ConvertedRule for sigma rules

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

        # Normalize Windows paths in process tree for sigma rule exclusions
        if postprocess_context.process_tree:
            from .path_utils import normalize_process_tree_paths
            normalize_process_tree_paths(postprocess_context.process_tree)

        self.queue = deque()
        self.rules = []

        # Type-only handlers: type -> [handlers]
        self._type_index: dict[Type, list[dict]] = defaultdict(list)

        # Dynamic field index: {event_type: {field_name: {field_value: [handlers]}}}
        self._field_index: dict[Type, dict[str, dict[str, list[CallbackInfo]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(list))
        )

        # Hyperscan index per field: {event_type: {field_name: MultiPatternMatcher}}
        from .matcher import MultiPatternMatcher
        self._hyperscan_index: dict[Type, dict[str, MultiPatternMatcher]] = defaultdict(
            lambda: defaultdict(MultiPatternMatcher)
        )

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
    
    def log_stats(self):
        logger.info(f"rules: {self.rules}")
        logger.info(f"type index len: {[{t: len(l)} for t,l in self._type_index.items()]}")
        logger.info(f"field index len: {[[{(t, f): len(l)} for f,l in ti.items()] for t,ti in self._field_index.items()]}")
        logger.info(f"hyperscan index: {[[{(t, f): len(i._patterns)} for f,i in ti.items()] for t,ti in self._hyperscan_index.items()]}")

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

    def _assign_pattern_ids(self, condition: Condition, event_type: Type) -> None:
        """
        Assign pattern IDs to all FieldConditions with regex patterns.

        This ensures that both indexed and non-indexed patterns have IDs
        so they can be registered with field-specific matchers.
        """
        from .expr import FieldCondition, AndCondition, OrCondition, NotCondition

        if isinstance(condition, FieldCondition):
            # Assign pattern ID to regex FieldConditions
            if hasattr(condition, 'op') and condition.op in ('re', 'ire'):
                if condition._pattern_id is None:
                    # Get the field-specific matcher for this event type and field
                    # Support nested fields: "args.Name" from path ("args", "Name")
                    field_name = ".".join(condition.path) if condition.path else None
                    if field_name:
                        try:
                            hs_matcher = self._hyperscan_index[event_type][field_name]
                            # Assign pattern ID (registers pattern without callback)
                            condition._pattern_id = hs_matcher.add_pattern(condition.value, condition)
                        except Exception as e:
                            logger.warning(f"Failed to assign pattern ID for field {field_name}: {e}")

        elif isinstance(condition, (AndCondition, OrCondition, NotCondition)):
            # Recursively assign pattern IDs to all children
            # Important: Also handle NotCondition so patterns in NOT expressions get IDs!
            for arg in condition.args:
                self._assign_pattern_ids(arg, event_type)

    def register_callback(self, callback_info: CallbackInfo):
        """
        Registers a callback function for an Event with optional Condition.

        Registers under ALL applicable indexes for OR conditions.
        Registers under best index for AND conditions.
        Falls back to type-only index if no indexable atoms.
        """
        if callback_info.condition is None:
            # No condition - use type index
            self._type_index[callback_info.event_type].append(callback_info)
            return

        # verify that condition is in NNF form (no nested NOTs)
        try:
            nnf_condition = callback_info.condition.to_nnf()
        except Exception as e:
            logger.exception(f"callback info {callback_info}, {e}")

        # NEW: Assign pattern IDs to ALL regex FieldConditions first
        # This ensures both indexed and non-indexed patterns have IDs
        self._assign_pattern_ids(nnf_condition, callback_info.event_type)

        # Extract all indexable atoms from NNF condition
        atoms = extract_indexable_atoms(nnf_condition)

        if not atoms:
            # No indexable atoms - use type index
            self._type_index[callback_info.event_type].append(callback_info)
            return

        # Register under each indexable atom
        registered = False
        for atom in atoms:
            hint = atom.get_index_hint()
            if hint:
                if self._register_under_field_index(
                    callback_info.event_type, hint, callback_info, atom
                ):
                    registered = True

        # If couldn't register under any field index, use type index
        if not registered:
            self._type_index[callback_info.event_type].append(callback_info)

    def _extract_all_field_conditions(self, condition: Condition) -> list:
        """
        Extract all FieldCondition objects from a compound condition.

        This is used to register non-indexed patterns with field-specific matchers.
        """
        from .expr import FieldCondition, AndCondition, OrCondition

        if isinstance(condition, FieldCondition):
            return [condition]
        elif isinstance(condition, (AndCondition, OrCondition)):
            result = []
            for arg in condition.args:
                result.extend(self._extract_all_field_conditions(arg))
            return result
        else:
            return []

    def _register_under_field_index(
        self, item_type: Type, hint: IndexHint, callback_info: CallbackInfo, atom: Condition = None
    ) -> bool:
        """
        Register callback under a specific field index using type-safe IndexHint.

        Supports:
        - Dynamic field indexes: any field with exact match
        - Hyperscan indexes: regex patterns per field (includes indexed + non-indexed)

        Returns True if successfully registered, False otherwise.
        """
        if hint.type == "exact":
            # Dynamic field index for exact matches
            self._field_index[item_type][hint.field_name][str(hint.value)].append(callback_info)
            return True

        elif hint.type == "regex":
            # Register in hyperscan index for this field
            hs_matcher = self._hyperscan_index[item_type][hint.field_name]

            # Register the indexed pattern with callback
            if atom and hasattr(atom, 'op') and atom.op in ('re', 'ire'):
                try:
                    # Register indexed pattern with callback
                    hs_matcher.register_pattern_with_callback(atom.value, callback_info, atom)

                    # NEW: Also register non-indexed patterns from compound conditions
                    # Extract all FieldConditions from the full condition
                    all_conditions = self._extract_all_field_conditions(callback_info.condition)

                    # Register other regex patterns on the same field (non-indexed)
                    for cond in all_conditions:
                        if (hasattr(cond, 'op') and cond.op in ('re', 'ire') and
                            hasattr(cond, 'path') and len(cond.path) == 1 and
                            cond.path[0] == hint.field_name and
                            cond is not atom and  # Don't re-register the indexed one
                            hasattr(cond, '_pattern_id')):  # Has a pattern ID

                            # Register pattern ID only (no callback) for non-indexed patterns
                            # Use the same pattern ID that was already assigned
                            if cond._pattern_id is not None:
                                try:
                                    hs_matcher.register_pattern_id(cond.value, cond._pattern_id, cond)
                                except ValueError as e:
                                    # Pattern ID collision or other error - skip
                                    logger.debug(f"Could not register non-indexed pattern: {e}")

                except ValueError as e:
                    logger.error(f"Failed to register pattern: {e}")
                    return False
            return True

        return False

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
        max_iterations = 10_000_000  # Safety limit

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
            candidates, matched_patterns = self._get_candidates(item, item_type)

            # DEBUG: Log when we have many candidates for a single event
            if len(candidates) > 100:
                logger.warning(f"Event {self.processed_events} ({item_type.__name__}) has {len(candidates)} candidates")

            for callback_info in candidates:
                handler = callback_info.callback
                condition = callback_info.condition

                # Apply expression filter, passing matched patterns to avoid rescanning
                if condition is not None and not condition.evaluate(item, matched_patterns=matched_patterns):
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

    def _get_candidates(self, item: Event, item_type: Type) -> tuple[list[CallbackInfo], dict[str, set[int]]]:
        """
        Get candidate handlers for an item using indexes.

        Returns:
            (candidates, matched_patterns) where matched_patterns maps field_name -> set of matched pattern IDs
        """
        from .expr import _get_nested_value
        candidates = []
        seen_handlers = set()
        matched_patterns = {}  # field_name -> set of matched pattern IDs

        def add_handler(handler):
            h_id = id(handler)
            if h_id not in seen_handlers:
                candidates.append(handler)
                seen_handlers.add(h_id)

        # Type-only handlers (always checked)
        if item_type in self._type_index:
            for callback_info in self._type_index[item_type]:
                add_handler(callback_info)

        # Dynamic field indexes (exact matches)
        if item_type in self._field_index:
            for field_name, field_values in self._field_index[item_type].items():
                # Support nested field access: "args.Name" -> ["args", "Name"]
                path_tuple = tuple(field_name.split("."))
                field_value = _get_nested_value(item, path_tuple)

                if field_value is not None:
                    str_value = str(field_value)
                    if str_value in field_values:
                        for callback_info in field_values[str_value]:
                            add_handler(callback_info)

        # Hyperscan indexes (regex patterns per field)
        if item_type in self._hyperscan_index:
            for field_name, hs_matcher in self._hyperscan_index[item_type].items():
                # Support nested field access
                path_tuple = tuple(field_name.split("."))
                field_value = _get_nested_value(item, path_tuple)

                if isinstance(field_value, str):
                    matching_ids = hs_matcher.match(field_value)
                    if matching_ids:
                        # Track matched patterns for evaluation to use
                        matched_patterns[field_name] = matching_ids
                    for pattern_id in matching_ids:
                        for callback_info in hs_matcher.get_callbacks_for_pattern(pattern_id):
                            add_handler(callback_info)

        return candidates, matched_patterns

    def _process_results(
        self, results: Union[Event, FindingInstance, list[Union[Event, FindingInstance]]]
    ):
        if not isinstance(results, list):
            results = [results]

        items_to_queue = []
        findings_count = 0

        for res in results:
            if isinstance(res, FindingInstance):  # Changed from Finding
                # Instance is already registered to definition by callback
                findings_count += 1
                logger.info(
                    f"Finding instance added (confidence: {res.confidence})"
                )

            elif isinstance(res, Event):
                items_to_queue.append(res)
                #logger.debug(f"Queueing {type(res).__name__} for further processing")

        if items_to_queue:
            self.queue.extendleft(reversed(items_to_queue))
            #logger.debug(f"Added {len(items_to_queue)} item(s) to processing queue")

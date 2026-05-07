"""
Multi-pattern regex matching using Intel Hyperscan with fallback to standard regex.

This module provides efficient multi-pattern matching for the detection engine.
Field-specific matchers avoid redundant pattern scanning.
"""

import re
import logging
from collections import defaultdict
from typing import Any, Tuple, Dict, Set
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class IndexHint:
    """Type-safe index hint for condition registration."""
    field_name: str
    type: 'Literal["exact", "regex"]'
    value: Any = None
    pattern_id: int = None

try:
    import hyperscan
    HYPERSCAN_AVAILABLE = True
except ImportError:
    HYPERSCAN_AVAILABLE = False


class MultiPatternMatcher:
    """Efficient multi-pattern regex matching using Hyperscan or fallback.

    Used by field-specific matchers to avoid redundant scanning.
    Each matcher contains ALL patterns (indexed + non-indexed) for its field.
    """

    def __init__(self):
        self._patterns: Dict[str, int] = {}  # pattern -> condition_id
        self._conditions: Dict[int, "FieldCondition"] = {}  # condition_id -> condition
        self._pattern_callbacks: Dict[int, list] = defaultdict(list)  # pattern_id -> [callbacks]
        self._hs_db = None
        self._hs_scratch = None
        self._next_id = 0
        self._db_built = False  # Track if database has been built

    def add_pattern(self, pattern: str, condition: "FieldCondition") -> int:
        """Add a regex pattern and return its ID."""
        if not pattern:
            raise ValueError(f"Cannot add empty pattern for field {condition.path}")

        # Check if pattern can match empty string (Hyperscan limitation)
        try:
            if re.fullmatch(pattern, "") or pattern == ".*":
                logger.warning(f"Pattern {pattern!r} matches empty buffer - Hyperscan may fail. "
                               f"Consider using HS_FLAG_ALLOWEMPTY or fixing the pattern. "
                               f"Field: {condition.path}")
        except re.error:
            pass  # Invalid regex, will fail during compilation

        if pattern not in self._patterns:
            pattern_id = self._next_id
            self._patterns[pattern] = pattern_id
            self._conditions[pattern_id] = condition
            self._next_id += 1
            self._db_built = False  # Mark database as needing rebuild
        return self._patterns[pattern]

    def register_pattern_with_callback(self, pattern: str, callback_info: Any, condition: "FieldCondition") -> int:
        """
        Register pattern and add callback in one atomic operation.

        Returns pattern ID (existing if pattern was already registered, new if not).
        """
        if not pattern:
            raise ValueError(f"Cannot register empty pattern for field {condition.path}")

        # Register pattern if not exists
        if pattern not in self._patterns:
            pattern_id = self._next_id
            self._patterns[pattern] = pattern_id
            self._conditions[pattern_id] = condition
            self._next_id += 1
            self._db_built = False  # Mark database as needing rebuild
        else:
            # Pattern already exists, use existing ID
            pattern_id = self._patterns[pattern]

        # Add callback (no risk of adding to non-existent pattern)
        self._pattern_callbacks[pattern_id].append(callback_info)
        return pattern_id

    def register_pattern_id(self, pattern: str, pattern_id: int, condition: "FieldCondition") -> None:
        """Register a pattern with a specific ID (used by engine's field-specific matchers)."""
        if not pattern:
            raise ValueError(f"Cannot register empty pattern for field {condition.path}")

        # Check if pattern string is already registered
        if pattern in self._patterns:
            # Already registered - this is fine, just update the condition's pattern ID
            existing_id = self._patterns[pattern]
            if existing_id != pattern_id:
                logger.warning(f"Pattern '{pattern[:50]}...' already registered with ID {existing_id}, but trying to register with ID {pattern_id}. Using existing ID {existing_id}")
            condition._pattern_id = existing_id
            return

        # Check if pattern_id is already taken by a different pattern
        if pattern_id in self._conditions:
            # Find which pattern has this ID
            for existing_pattern, existing_id in self._patterns.items():
                if existing_id == pattern_id:
                    # Pattern ID collision - this is a BUG!
                    logger.error(f"Pattern ID collision: ID {pattern_id} is already taken by '{existing_pattern[:50]}...', but trying to assign to different pattern '{pattern[:50]}...'. Pattern will NOT be registered and will fall back to re.search()!")
                    # Don't register the pattern - it will fall back to re.search during evaluation
                    condition._pattern_id = None  # Clear the invalid pattern ID
                    return
            # Shouldn't reach here
            return

        # Register with the requested pattern ID
        self._patterns[pattern] = pattern_id
        self._conditions[pattern_id] = condition
        condition._pattern_id = pattern_id
        # Update next_id if needed
        if pattern_id >= self._next_id:
            self._next_id = pattern_id + 1
        self._db_built = False  # Mark database as needing rebuild

    def get_callbacks_for_pattern(self, pattern_id: int) -> list:
        """Get all callbacks registered for a pattern ID."""
        return self._pattern_callbacks.get(pattern_id, [])

    def _build_hyperscan(self):
        """Build Hyperscan database once if available."""
        if self._db_built or not HYPERSCAN_AVAILABLE or not self._patterns:
            return

        patterns = list(self._patterns.keys())
        patterns_bytes = [p.encode("utf-8") for p in patterns]
        ids = list(self._patterns.values())
        # Use SINGLEMATCH to stop after first match per pattern (reduces callback overhead)
        flags = [hyperscan.HS_FLAG_CASELESS | hyperscan.HS_FLAG_DOTALL | hyperscan.HS_FLAG_SINGLEMATCH] * len(patterns)

        # Try without ALLOWEMPTY first (faster)
        try:
            self._hs_db = hyperscan.Database()
            self._hs_db.compile(
                expressions=patterns_bytes,
                ids=ids,
                elements=len(patterns),
                flags=flags
            )
            self._hs_scratch = hyperscan.Scratch(self._hs_db)
            self._db_built = True
        except Exception as e:
            error_msg = str(e)
            if "empty buffer" in error_msg.lower() and "allowempty" in error_msg.lower():
                # Retry with HS_FLAG_ALLOWEMPTY for all patterns
                logger.warning("Pattern matches empty buffer, retrying with HS_FLAG_ALLOWEMPTY")
                flags = [hyperscan.HS_FLAG_CASELESS | hyperscan.HS_FLAG_DOTALL | hyperscan.HS_FLAG_SINGLEMATCH | hyperscan.HS_FLAG_ALLOWEMPTY] * len(patterns)
                try:
                    self._hs_db = hyperscan.Database()
                    self._hs_db.compile(
                        expressions=patterns_bytes,
                        ids=ids,
                        elements=len(patterns),
                        flags=flags
                    )
                    self._hs_scratch = hyperscan.Scratch(self._hs_db)
                    self._db_built = True
                except Exception as e2:
                    logger.warning(f"Warning: Hyperscan initialization failed: {e2}, falling back to standard regex")
                    self._hs_db = None
                    self._hs_scratch = None
                    self._db_built = True
            else:
                logger.warning(f"Warning: Hyperscan initialization failed: {e}, falling back to standard regex")
                self._hs_db = None
                self._hs_scratch = None
                self._db_built = True

    def match(self, text: str) -> Set[int]:
        """Match all patterns against text and return set of matching pattern IDs."""
        if not text:
            return set()

        # Build Hyperscan database once on first use
        if not self._db_built:
            self._build_hyperscan()

        if self._hs_db is not None and self._hs_scratch is not None:
            return self._hs_match(text)

        # Fallback to standard regex
        return self._regex_match(text)

    def _hs_match(self, text: str) -> Set[int]:
        """Match using Hyperscan."""
        matches = set()

        def on_match(id, start, end, flags, context):
            matches.add(id)
            return 0  # Must return 0 to continue scanning

        try:
            self._hs_db.scan(
                text.encode("utf-8", errors="ignore"),
                on_match,
                flags=0,
                context=None,
                scratch=self._hs_scratch
            )
        except Exception as e:
            logger.exception(e)

        return matches

    def _regex_match(self, text: str) -> Set[int]:
        """Fallback to standard regex matching."""
        logger.exception(f"tried to use regex")
        raise
        matches = set()
        for pattern, pattern_id in self._patterns.items():
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    matches.add(pattern_id)
            except re.error:
                pass
        return matches


def _get_nested_value(obj: Any, path: Tuple[str, ...]) -> Any:
    """Get a nested attribute/key from an object."""
    value = obj
    for part in path:
        if value is None:
            return None

        if isinstance(value, dict):
            value = value.get(part)
        else:
            value = getattr(value, part, None)

    return value

"""
Expression DSL for declarative filter conditions.

Usage:
    from .expr import f

    @on(Call, f.method == "NtCreateUserProcess")
    def handle_call(call): ...

    @on(RegistryEvent, f.key_path.contains("\\Run"))
    def handle_registry(event): ...
"""

from __future__ import annotations

import re
from typing import Any, Tuple, Dict, Set

try:
    import hyperscan
    HYPERSCAN_AVAILABLE = True
except ImportError:
    HYPERSCAN_AVAILABLE = False


class MultiPatternMatcher:
    """Efficient multi-pattern regex matching using Hyperscan or fallback."""

    def __init__(self):
        self._patterns: Dict[str, int] = {}  # pattern -> condition_id
        self._conditions: Dict[int, 'FieldCondition'] = {}  # condition_id -> condition
        self._hs_db = None
        self._hs_scratch = None
        self._next_id = 0
        self._db_built = False  # Track if database has been built

    def add_pattern(self, pattern: str, condition: 'FieldCondition') -> int:
        """Add a regex pattern and return its ID."""
        if pattern not in self._patterns:
            pattern_id = self._next_id
            self._patterns[pattern] = pattern_id
            self._conditions[pattern_id] = condition
            self._next_id += 1
            self._db_built = False  # Mark database as needing rebuild
        return self._patterns[pattern]

    def _build_hyperscan(self):
        """Build Hyperscan database once if available."""
        if self._db_built or not HYPERSCAN_AVAILABLE or not self._patterns:
            return

        try:
            patterns = list(self._patterns.keys())
            flags = [hyperscan.HS_FLAG_CASELESS | hyperscan.HS_FLAG_DOTALL] * len(patterns)
            ids = list(self._patterns.values())

            self._hs_db = hyperscan.Database()
            self._hs_db.compile(
                expressions=patterns,
                ids=ids,
                elements=len(patterns),
                flags=flags
            )
            self._hs_scratch = hyperscan.Scratch(self._hs_db)
            self._db_built = True
        except Exception as e:
            # Fallback to standard regex if Hyperscan fails
            print(f"Warning: Hyperscan initialization failed: {e}, falling back to standard regex")
            self._hs_db = None
            self._hs_scratch = None
            self._db_built = True  # Don't try again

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

        try:
            self._hs_db.scan(
                text.encode('utf-8', errors='ignore'),
                self._hs_scratch,
                on_match,
                None
            )
        except Exception:
            pass  # Handle encoding errors gracefully

        return matches

    def _regex_match(self, text: str) -> Set[int]:
        """Fallback to standard regex matching."""
        matches = set()
        for pattern, pattern_id in self._patterns.items():
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    matches.add(pattern_id)
            except re.error:
                pass
        return matches


# Global multi-pattern matcher for all regex patterns
_multi_pattern_matcher = MultiPatternMatcher()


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


class Condition:
    """Base class for filter conditions."""

    def __and__(self, other: Condition) -> AndCondition:
        return AndCondition(self, other)

    def __or__(self, other: Condition) -> OrCondition:
        return OrCondition(self, other)

    def __invert__(self) -> NotCondition:
        return NotCondition(self)

    def evaluate(self, obj: Any) -> bool:
        raise NotImplementedError

    def get_index_hint(self) -> Tuple[str, Any] | None:
        """Return (field_name, value) if this condition can use an index."""
        return None


class FieldCondition(Condition):
    """Condition comparing a field to a value."""

    __slots__ = ("path", "op", "value", "_compiled_regex", "_pattern_id")

    def __init__(self, path: Tuple[str, ...], op: str, value: Any):
        self.path = path
        self.op = op
        self.value = value
        self._pattern_id = None
        # Pre-compile regex patterns for performance
        self._compiled_regex = None
        if op in ("re", "ire"):
            flags = re.IGNORECASE if op == "ire" else 0
            try:
                self._compiled_regex = re.compile(value, flags)
                # Register with global multi-pattern matcher for all regex patterns
                self._pattern_id = _multi_pattern_matcher.add_pattern(value, self)
            except re.error:
                # If regex is invalid, keep it None and handle at evaluation time
                pass

    def evaluate(self, obj: Any) -> bool:
        actual = _get_nested_value(obj, self.path)

        if actual is None:
            # Special handling for None comparisons
            if self.op == "ne":
                return self.value is not None
            if self.op == "exact":
                return self.value is None
            return False

        op = self.op
        expected = self.value

        # Fast path for regex patterns using multi-pattern matcher
        if op in ("re", "ire") and self._pattern_id is not None and isinstance(actual, str):
            matches = _multi_pattern_matcher.match(actual)
            return self._pattern_id in matches

        match op:
            case "exact":
                return actual == expected
            case "ne":
                return actual != expected
            case "gt":
                return actual > expected
            case "gte":
                return actual >= expected
            case "lt":
                return actual < expected
            case "lte":
                return actual <= expected
            case "contains":
                return isinstance(actual, str) and expected in actual
            case "startswith":
                return isinstance(actual, str) and actual.startswith(expected)
            case "endswith":
                return isinstance(actual, str) and actual.endswith(expected)
            case "icontains":
                return isinstance(actual, str) and expected.lower() in actual.lower()
            case "istartswith":
                return isinstance(actual, str) and actual.lower().startswith(
                    expected.lower()
                )
            case "iendswith":
                return isinstance(actual, str) and actual.lower().endswith(
                    expected.lower()
                )
            case "in":
                return actual in expected
            case "re":
                if not isinstance(actual, str):
                    return False
                if self._compiled_regex:
                    return bool(self._compiled_regex.search(actual))
                return bool(re.search(expected, actual))
            case "ire":
                if not isinstance(actual, str):
                    return False
                if self._compiled_regex:
                    return bool(self._compiled_regex.search(actual))
                return bool(re.search(expected, actual, re.IGNORECASE))
            case _:
                raise ValueError(f"Unknown operator: {op}")

    def get_index_hint(self) -> Tuple[str, Any] | None:
        # Only exact matches on top-level fields can use index
        if self.op == "exact" and len(self.path) == 1:
            return (self.path[0], self.value)
        return None

    def __repr__(self) -> str:
        path_str = ".".join(self.path)
        return f"({path_str} {self.op} {self.value!r})"


class AndCondition(Condition):
    """Logical AND of two conditions."""

    __slots__ = ("left", "right")

    def __init__(self, left: Condition, right: Condition):
        self.left = left
        self.right = right

    def evaluate(self, obj: Any) -> bool:
        # Iterative evaluation to avoid recursion on deeply nested AND chains
        stack = [self]
        while stack:
            condition = stack.pop()
            if isinstance(condition, AndCondition):
                stack.append(condition.left)
                stack.append(condition.right)
            else:
                result = condition.evaluate(obj)
                if not result:
                    return False
        return True

    def get_index_hint(self) -> Tuple[str, Any] | None:
        # Prefer "method" field for indexing, otherwise take first available
        left_hint = self.left.get_index_hint()
        right_hint = self.right.get_index_hint()

        if right_hint and right_hint[0] == "method":
            return right_hint
        if left_hint and left_hint[0] == "method":
            return left_hint
        return left_hint or right_hint

    def __repr__(self) -> str:
        return f"({self.left} & {self.right})"


class OrCondition(Condition):
    """Logical OR of two conditions."""

    __slots__ = ("left", "right")

    def __init__(self, left: Condition, right: Condition):
        self.left = left
        self.right = right

    def evaluate(self, obj: Any) -> bool:
        # Iterative evaluation to avoid recursion on deeply nested OR chains
        stack = [self]
        while stack:
            condition = stack.pop()
            if isinstance(condition, OrCondition):
                # Evaluate right first (due to stack LIFO)
                stack.append(condition.left)
                stack.append(condition.right)
            else:
                result = condition.evaluate(obj)
                if result:
                    return True
        return False

    def __repr__(self) -> str:
        return f"({self.left} | {self.right})"


class NotCondition(Condition):
    """Logical NOT of a condition."""

    __slots__ = ("inner",)

    def __init__(self, inner: Condition):
        self.inner = inner

    def evaluate(self, obj: Any) -> bool:
        return not self.inner.evaluate(obj)

    def __repr__(self) -> str:
        return f"~{self.inner}"


class FieldProxy:
    """Proxy for building field conditions via operators."""

    __slots__ = ("_path",)

    def __init__(self, path: Tuple[str, ...] = ()):
        self._path = path

    def __getattr__(self, name: str) -> FieldProxy:
        if name.startswith("_"):
            raise AttributeError(name)
        return FieldProxy(self._path + (name,))

    # Comparison operators
    def __eq__(self, other: Any) -> FieldCondition:  # type: ignore[override]
        return FieldCondition(self._path, "exact", other)

    def __ne__(self, other: Any) -> FieldCondition:  # type: ignore[override]
        return FieldCondition(self._path, "ne", other)

    def __gt__(self, other: Any) -> FieldCondition:
        return FieldCondition(self._path, "gt", other)

    def __ge__(self, other: Any) -> FieldCondition:
        return FieldCondition(self._path, "gte", other)

    def __lt__(self, other: Any) -> FieldCondition:
        return FieldCondition(self._path, "lt", other)

    def __le__(self, other: Any) -> FieldCondition:
        return FieldCondition(self._path, "lte", other)

    # String methods
    def contains(self, value: str) -> FieldCondition:
        """Check if field contains substring."""
        return FieldCondition(self._path, "contains", value)

    def startswith(self, value: str) -> FieldCondition:
        """Check if field starts with prefix."""
        return FieldCondition(self._path, "startswith", value)

    def endswith(self, value: str) -> FieldCondition:
        """Check if field ends with suffix."""
        return FieldCondition(self._path, "endswith", value)

    def icontains(self, value: str) -> FieldCondition:
        """Case-insensitive contains."""
        return FieldCondition(self._path, "icontains", value)

    def istartswith(self, value: str) -> FieldCondition:
        """Case-insensitive startswith."""
        return FieldCondition(self._path, "istartswith", value)

    def iendswith(self, value: str) -> FieldCondition:
        """Case-insensitive endswith."""
        return FieldCondition(self._path, "iendswith", value)

    def re(self, pattern: str) -> FieldCondition:
        """Match field against regex pattern."""
        return FieldCondition(self._path, "re", pattern)

    def ire(self, pattern: str) -> FieldCondition:
        """Case-insensitive regex match."""
        return FieldCondition(self._path, "ire", pattern)

    def isin(self, values: list | set | tuple) -> FieldCondition:
        """Check if field value is in a collection."""
        return FieldCondition(self._path, "in", values)

    def __repr__(self) -> str:
        return f"f.{'.'.join(self._path)}" if self._path else "f"


# Global field proxy instance
f = FieldProxy()

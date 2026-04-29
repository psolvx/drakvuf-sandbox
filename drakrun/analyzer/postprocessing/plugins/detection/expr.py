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
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Tuple, Dict, Set, Literal
from sympy.logic.boolalg import Boolean, And, Or, Not, BooleanFunction, false, true
import logging

logger = logging.getLogger(__name__)


@dataclass
class IndexHint:
    """Type-safe index hint for condition registration."""
    field_name: str
    type: Literal['exact', 'regex']
    value: Any = None
    pattern_id: int = None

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
        self._pattern_callbacks: Dict[int, list] = defaultdict(list)  # pattern_id -> [callbacks]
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

    def register_pattern_with_callback(self, pattern: str, callback_info: Any, condition: 'FieldCondition') -> int:
        """
        Register pattern and add callback in one atomic operation.

        Returns pattern ID (existing if pattern was already registered, new if not).
        """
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

    def register_pattern_id(self, pattern: str, pattern_id: int, condition: 'FieldCondition') -> None:
        """Register a pattern with a specific ID (used by engine's field-specific matchers)."""
        # Check if pattern string is already registered
        if pattern in self._patterns:
            return  # Already registered, don't override

        # Check if pattern_id is already taken by a different pattern
        if pattern_id in self._conditions:
            # Find which pattern has this ID
            for existing_pattern, existing_id in self._patterns.items():
                if existing_id == pattern_id:
                    raise ValueError(
                        f"Pattern ID {pattern_id} is already taken by pattern '{existing_pattern}'"
                    )
            # Shouldn't reach here, but just in case
            raise ValueError(f"Pattern ID {pattern_id} is already taken")

        self._patterns[pattern] = pattern_id
        self._conditions[pattern_id] = condition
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

        try:
            patterns = list(self._patterns.keys())
            # Encode patterns to bytes - Hyperscan requires byte strings
            patterns_bytes = [p.encode('utf-8') for p in patterns]
            flags = [hyperscan.HS_FLAG_CASELESS | hyperscan.HS_FLAG_DOTALL] * len(patterns)
            ids = list(self._patterns.values())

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
            # Fallback to standard regex if Hyperscan fails
            logger.warning(f"Warning: Hyperscan initialization failed: {e}, falling back to standard regex")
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
            return 0  # Must return 0 to continue scanning

        try:
            self._hs_db.scan(
                text.encode('utf-8', errors='ignore'),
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
        matches = set()
        for pattern, pattern_id in self._patterns.items():
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    matches.add(pattern_id)
            except re.error:
                pass
        return matches


# Global multi-pattern matcher for evaluation fast path
# Used by FieldCondition.evaluate() for efficient regex matching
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


class Condition(Boolean):
    """Base class for filter conditions."""

    # SymPy-required attributes
    is_Atom = True
    is_Symbol = False
    is_Not = False

    def __and__(self, other: Condition) -> AndCondition:
        return AndCondition(self, other)

    def __or__(self, other: Condition) -> OrCondition:
        return OrCondition(self, other)

    def __invert__(self) -> NotCondition:
        return NotCondition(self)

    def evaluate(self, obj: Any) -> bool:
        raise NotImplementedError

    def get_index_hint(self) -> IndexHint | None:
        """Return IndexHint if this condition can use an index."""
        return None

    def is_indexable(self) -> bool:
        """Check if this condition can be indexed."""
        return False

    def __hash__(self) -> int:
        """Make conditions hashable for SymPy's internal operations."""
        return hash((type(self).__name__, id(self)))

    def __eq__(self, other: object) -> bool:
        """Conditions are compared by identity."""
        return self is other


def _is_condition_indexable(condition: Condition) -> bool:
    """
    Check if a condition is indexable.
    Easy to extend - add more types here as needed.
    """
    return condition.is_indexable()


def _selectivity_score(condition: Condition) -> int:
    """
    Score a condition's selectivity (higher = more selective).
    Used to pick best atom from AND conditions.

    Scoring:
    - Exact match on method/action: 100 (most selective)
    - Exact match on other field: 70
    - Regex on method/action: 50
    - Regex on other field: 30
    """
    if isinstance(condition, FieldCondition) and len(condition.path) == 1:
        field_name = condition.path[0]

        # Exact matches
        if condition.op == "exact":
            if field_name in ("method", "action"):
                return 100  # Most selective
            return 70  # Still selective

        # Regex patterns
        if condition.op in ("re", "ire"):
            if field_name in ("method", "action"):
                return 50  # Less selective than exact
            return 30  # Least selective

    return 0


def extract_indexable_atoms(condition: Condition) -> list[Condition]:
    """
    Extract indexable atoms from a condition for registration.

    Strategy:
    - AND: Pick ONE best atom (can be selective, non-indexable children skipped)
    - OR: Collect ALL atoms (must be exhaustive, any non-indexable branch → entire OR non-indexable)

    Returns list of indexable atomic conditions.
    Empty list means condition should use type-only index.
    """
    if isinstance(condition, AndCondition):
        # AND: Pick best indexable atom
        # Non-indexable children are skipped (false short-circuits AND anyway)
        best_atom = None
        best_score = -1

        for arg in condition.args:
            if isinstance(arg, AndCondition):
                # Nested AND: recurse
                child_atoms = extract_indexable_atoms(arg)
                if child_atoms:
                    atom = child_atoms[0]
                    score = _selectivity_score(atom)
                    if score > best_score:
                        best_atom = atom
                        best_score = score

            elif isinstance(arg, OrCondition):
                # OR inside AND: need to collect all atoms from OR
                child_atoms = extract_indexable_atoms(arg)
                if not child_atoms:
                    # OR branch is non-indexable, skip
                    continue
                # Pick best from this OR
                for atom in child_atoms:
                    score = _selectivity_score(atom)
                    if score > best_score:
                        best_atom = atom
                        best_score = score

            elif isinstance(arg, NotCondition):
                # Negation: non-indexable, skip
                continue

            else:
                # Atomic condition
                if _is_condition_indexable(arg):
                    score = _selectivity_score(arg)
                    if score > best_score:
                        best_atom = arg
                        best_score = score

        return [best_atom] if best_atom else []

    elif isinstance(condition, OrCondition):
        # OR: Collect ALL indexable atoms
        # If ANY branch is non-indexable, entire OR is non-indexable
        atoms = []

        for arg in condition.args:
            if isinstance(arg, OrCondition):
                # Nested OR: recurse
                child_atoms = extract_indexable_atoms(arg)
                if not child_atoms:
                    # Nested OR is non-indexable, entire OR is non-indexable
                    return []
                atoms.extend(child_atoms)

            elif isinstance(arg, AndCondition):
                # AND inside OR: recurse to get best atom
                child_atoms = extract_indexable_atoms(arg)
                if not child_atoms:
                    # AND branch is non-indexable, entire OR is non-indexable
                    return []
                atoms.extend(child_atoms)

            elif isinstance(arg, NotCondition):
                # Negation: non-indexable, entire OR is non-indexable
                return []

            else:
                # Atomic condition
                if not _is_condition_indexable(arg):
                    # Non-indexable atom, entire OR is non-indexable
                    return []
                atoms.append(arg)

        return atoms

    elif isinstance(condition, NotCondition):
        # Negation: non-indexable
        return []

    else:
        # Atomic condition
        if _is_condition_indexable(condition):
            return [condition]
        return []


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
                # Register with global multi-pattern matcher for evaluation fast path
                self._pattern_id = _multi_pattern_matcher.add_pattern(value, self)
            except re.error:
                # If regex is invalid, keep it None and handle at evaluation time
                pass

    def __hash__(self) -> int:
        """Hash based on path, op, and value (if hashable)."""
        try:
            return hash((self.path, self.op, self.value))
        except TypeError:
            # Value is not hashable (e.g., list, dict), use identity
            return Condition.__hash__(self)

    def __eq__(self, other: object) -> bool:
        """Compare fields and values."""
        if not isinstance(other, FieldCondition):
            return False
        return self.path == other.path and self.op == other.op and self.value == other.value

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

        # Fast path for regex patterns using global multi-pattern matcher
        if op in ("re", "ire") and self._pattern_id is not None and isinstance(actual, str):
            matches = _multi_pattern_matcher.match(actual)
            return self._pattern_id in matches

        # Fallback regex matching using pre-compiled regex
        if op in ("re", "ire") and isinstance(actual, str):
            if self._compiled_regex:
                return bool(self._compiled_regex.search(actual))
            return bool(re.search(expected, actual, re.IGNORECASE if op == "ire" else 0))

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

    def get_index_hint(self) -> IndexHint | None:
        """Return type-safe index hint for registration."""
        # Exact matches on single fields
        if self.op == "exact" and len(self.path) == 1:
            return IndexHint(self.path[0], "exact", value=self.value)

        # Regex patterns - mark for hyperscan indexing
        if self.op in ("re", "ire") and len(self.path) == 1:
            if self._pattern_id is not None:
                return IndexHint(self.path[0], "regex", pattern_id=self._pattern_id)

        return None

    def is_indexable(self) -> bool:
        """Check if this condition can be indexed."""
        # Exact matches on single fields
        if self.op == "exact" and len(self.path) == 1:
            return True

        # Regex patterns on single fields (using hyperscan)
        if self.op in ("re", "ire") and len(self.path) == 1:
            return True

        return False

    def __repr__(self) -> str:
        path_str = ".".join(self.path)
        return f"({path_str} {self.op} {self.value!r})"

  
class AndCondition(Condition, BooleanFunction):
    """Logical AND of two conditions - inherits from both Condition and And."""
    zero = false
    identity = true
    is_Atom = False  # Compound expression, not atomic

    def __new__(cls, *conditions):
        return BooleanFunction.__new__(cls, *conditions)

    def evaluate(self, obj: Any) -> bool:  
        stack = [self]  
        while stack:  
            condition = stack.pop()  
            if isinstance(condition, AndCondition):  
                stack.extend(condition.args)
            else:  
                result = condition.evaluate(obj)  
                if not result:  
                    return False  
        return True  
    
    def get_index_hint(self) -> IndexHint | None:
        """Return best index hint from AND condition."""
        atoms = extract_indexable_atoms(self)
        if atoms:
            return atoms[0].get_index_hint()
        return None

    def __repr__(self) -> str:
        if len(self.args) == 2:
            return f"({self.args[0]} & {self.args[1]})"
        return "({})".format(" & ".join(str(arg) for arg in self.args))
  
class OrCondition(Condition, BooleanFunction):
    """Logical OR of two conditions."""

    zero = false
    identity = true
    is_Atom = False  # Compound expression, not atomic

    def __new__(cls, *conditions):
        return BooleanFunction.__new__(cls, *conditions)

    def evaluate(self, obj: Any) -> bool:  
        stack = [self]  
        while stack:  
            condition = stack.pop()  
            if isinstance(condition, OrCondition):  
                stack.extend(condition.args)  
            else:  
                result = condition.evaluate(obj)  
                if result:  
                    return True  
        return False  
    
    def __repr__(self) -> str:
        if len(self.args) == 2:
            return f"({self.args[0]} | {self.args[1]})"
        return "({})".format(" | ".join(str(arg) for arg in self.args))

    def get_index_hint(self) -> IndexHint | None:
        """Return index hint for OR condition (returns first available, or None)."""
        atoms = extract_indexable_atoms(self)
        if atoms:
            # Return first atom's hint (engine will register under ALL atoms)
            return atoms[0].get_index_hint()
        return None
  
class NotCondition(Condition, BooleanFunction):
    """Logical NOT of a condition."""
    zero = true
    identity = false
    is_Atom = False  # Compound expression, not atomic

    def __new__(cls, *condition):
        return BooleanFunction.__new__(cls, *condition)

    def evaluate(self, obj: Any) -> bool:
        return not self.args[0].evaluate(obj)

    def to_nnf(self, simplify=True):
        """Convert to NNF by applying De Morgan's law."""
        from sympy.logic.boolalg import is_literal

        if is_literal(self):
            return self

        expr = self.args[0]

        if isinstance(expr, AndCondition):
            return OrCondition(*[NotCondition(arg) for arg in expr.args])

        if isinstance(expr, OrCondition):
            return AndCondition(*[NotCondition(arg) for arg in expr.args])

        # For other cases, call parent implementation
        return super().to_nnf(simplify)

    def __repr__(self) -> str:
        return f"~{self.args[0]}"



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

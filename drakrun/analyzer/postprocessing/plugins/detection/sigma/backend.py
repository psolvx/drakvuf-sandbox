from typing import ClassVar, Optional, Union, Any, Callable
from dataclasses import dataclass
import logging

from sigma.conversion.base import Backend
from collections import defaultdict
import re

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import (
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.conditions import (
    ConditionOR,
    ConditionAND,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
from sigma.types import (
    SigmaString,
    SigmaRegularExpression,
    SigmaCIDRExpression,
    SpecialChars,
)
from sigma.conversion.state import ConversionState

logger = logging.getLogger(__name__)

from ..expr import (
    f,
    Condition,
    FieldProxy,
)

class DrakvufSandboxBackend(Backend):
    # Track current rule being processed for logging
    current_rule: ClassVar[Optional[SigmaRule]] = None

    def convert_rule(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        output_format: Optional[str] = None,
        callback: Optional[
            Callable[
                [
                    Union[SigmaRule, SigmaCorrelationRule],
                    Optional[str],
                    int,
                    Any,
                    Any,
                ],
                Any,
            ]
        ] = None,
    ) -> list[Any]:
        """Override convert_rule to track current rule for logging."""
        if isinstance(rule, SigmaRule):
            self.__class__.current_rule = rule

        try:
            return super().convert_rule(rule, output_format, callback)
        finally:
            # Clear current rule after conversion
            self.__class__.current_rule = None
    """
    Base class for Sigma conversion backends. A backend is made up from the following elements:

    * Some metadata about the properties of the backend.
    * A processing pipeline stored in backend_processing_pipeline that is applied to each Sigma
      rule that is converted by the backend. This is the location where you add generic
      transformations that should be applied to all Sigma rules before conversion.
    * An additional processing pipeline can be passed to the constructor and is applied after
      the backend pipeline. This one is configured by the user to implement transformations
      required in the environment (e.g. field renaming).
    * If collect_errors is set to True, exceptions will not be thrown, but collected in (sigma_rule, exception)
      tuples in the errors property.
    * The method convert is the entry point for a conversion of a rule set. By default it converts
      each rule and invokes the finalization step for the whole set of converted rules. There are better
      locations to implement backend functionality.
    * convert_rule converts a single rule. By default it converts all conditions and invokes the rule
      finalization.
    * convert_condition is the entry point for conversion of a rule condition into a query. It dispatches
      to the condition element classes.
    * convert_condition_* methods must be implemented and handle the conversion of condition elements. The
      result might be an intermediate representation which is finalized by finalize_query.
    * finalize_query finalizes the conversion result of a converted rule condition. By default it simply
      passes the generated queries.
    * finalize_output_<format> finalizes the conversion result of a whole rule set in the specified format.
      By default finalize_output_default is called and outputs a list of all queries. Further formats can be
      implemented in similar methods. The default format can be specified in the class variable default_format.

    Implementation of a backend:

    1. Implement conversion of condition elements in convert_condition_*. The output can be an intermediate
       or the final query representation.
    2. If required, implement a per-query finalization step in finalize_query. Each Sigma rule condition
       results in a query. This can embed the generated query into other structures (e.g. boilerplate code,
       prefix/postfix query parts) or convert the intermediate into a final query representation.
    3. If required, implement a finalization step working on all generated queries in finalize. This can
       embed the queries into other data structures (e.g. JSON or XML containers for import into the target
       system) or perform the conversion of an intermediate to the final query representation.

    Some hints and conventions:

    * Use processing pipelines to apply transformations instead of implementing transformations in the backend
      itself. Implement generic transformations if they aren't too backend-specific.
    * Use TextQueryBackend as base class for backends that output text-based queries.
    * Use intermediate representations for queries and query sets for formats that require state information,
      e.g. if the target query language results in a different structure than given by the condition.
    """

    name: ClassVar[str] = "Base backend"  # A descriptive name of the backend
    formats: ClassVar[
        dict[str, str]
    ] = {  # Output formats provided by the backend as name -> description mapping. The name should match to finalize_output_<name>.
        "default": "Default output format",
    }
    requires_pipeline: ClassVar[bool] = (
        False  # Does the backend requires that a processing pipeline is provided?
    )

    # Backends can offer different methods of correlation query generation. That are described by
    # correlation_methods:
    correlation_methods: ClassVar[Optional[dict[str, str]]] = None
    # The following class variable defines the default method that should be chosen if none is provided.
    default_correlation_method: ClassVar[str] = "default"

    processing_pipeline: Optional[ProcessingPipeline]
    last_processing_pipeline: ProcessingPipeline
    backend_processing_pipeline: ClassVar[ProcessingPipeline] = ProcessingPipeline()
    output_format_processing_pipeline: ClassVar[dict[str, ProcessingPipeline]] = (
        defaultdict(ProcessingPipeline)
    )
    default_format: ClassVar[str] = "default"
    collect_errors: bool = False
    errors: list[tuple[SigmaRule, SigmaError]]

    # Perform finalization on all queries used in a correl
    finalize_correlation_subqueries = False

    # in-expressions
    convert_or_as_in: ClassVar[bool] = False  # Convert OR as in-expression
    convert_and_as_in: ClassVar[bool] = False  # Convert AND as in-expression
    in_expressions_allow_wildcards: ClassVar[bool] = (
        False  # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    )

    # not exists: convert as "not exists-expression" or as dedicated expression
    explicit_not_exists_expression: ClassVar[bool] = False

    # use not_eq_token, not_eq_expression, etc. to implement != as a separate expression instead of not_token in ConditionNOT
    convert_not_as_not_eq: ClassVar[bool] = False

    # Return value for empty AND and OR expressions
    empty_or_expression: ClassVar[Optional[str]] = (
        None  # Value returned when OR expression has no arguments
    )
    empty_and_expression: ClassVar[Optional[str]] = (
        None  # Value returned when AND expression has no arguments
    )

    # ── Boolean combinators ──────────────────────────────────────────────────

    def convert_condition_and(
        self, cond: ConditionAND, state: ConversionState
    ) -> Condition:
        parts = [self.convert_condition(c, state) for c in cond.args]
        parts = [p for p in parts if p is not None]
        if not parts:
            return None
        result = parts[0]
        for part in parts[1:]:
            result = result & part
        return result

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> Condition:
        parts = [self.convert_condition(c, state) for c in cond.args]
        parts = [p for p in parts if p is not None]
        if not parts:
            return None
        result = parts[0]
        for part in parts[1:]:
            result = result | part
        return result

    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> Condition:
        inner = self.convert_condition(cond.args[0], state)
        return ~inner if inner is not None else None

    def convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> Condition:
        # All args share the same field — grab it from the first one
        first = cond.args[0]
        field_proxy: FieldProxy = getattr(f, first.field)
        values = [arg.value.to_plain() for arg in cond.args]
        return field_proxy.isin(values)

    # ── Field = value ────────────────────────────────────────────────────────

    from sigma.types import SpecialChars

    @classmethod
    def has_wildcards(cls, value: SigmaString) -> bool:
        return any(
            part in (SpecialChars.WILDCARD_MULTI, SpecialChars.WILDCARD_SINGLE)
            for part in value
        )

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        field_proxy: FieldProxy = getattr(f, cond.field)
        value: SigmaString = cond.value
        plain_value = value.to_plain()

        # Log rule information for problematic patterns
        rule_info = ""
        if self.current_rule:
            rule_info = f" [Rule: {self.current_rule.title} (ID: {self.current_rule.id})]"

        if self.has_wildcards(value):
            pattern = ""
            for part in value:
                if isinstance(part, str):
                    pattern += re.escape(part)
                elif part == SpecialChars.WILDCARD_MULTI:
                    pattern += ".*"
                elif part == SpecialChars.WILDCARD_SINGLE:
                    pattern += "."
            # Anchor the pattern to match the full string
            # This ensures *.exe only matches strings ending with .exe
            pattern = f"^{pattern}$"

            # Warn about patterns that match everything or empty strings
            if pattern in ("^.*$", "^$", "^.{0,}$"):
                logger.warning(f"Created overly broad pattern '{pattern}' for field '{cond.field}'{rule_info}")

            return field_proxy.ire(pattern)

        # Check for literal wildcards * and ? in the plain string value
        # Sigma sometimes sends wildcards as literal characters instead of SpecialChars
        if '*' in plain_value or '?' in plain_value:
            # Convert literal wildcards to regex pattern
            pattern = ""
            for char in plain_value:
                if char == '*':
                    pattern += ".*"
                elif char == '?':
                    pattern += "."
                else:
                    pattern += re.escape(char)
            # Anchor the pattern
            pattern = f"^{pattern}$"

            # Warn about patterns that match everything
            if pattern == "^.*$":
                logger.warning(f"Created wildcard-only pattern '{pattern}' for field '{cond.field}'{rule_info}")

            return field_proxy.ire(pattern)

        # Warn about empty strings
        if not plain_value:
            logger.warning(f"Created empty string pattern for field '{cond.field}'{rule_info}")
            # Return simple equality check for empty strings
            return field_proxy == ""

        # No wildcards and no modifiers: use case-insensitive exact match
        # Use anchored regex for case-insensitive exact match
        # This forces sigma rule authors to be explicit with contains/startswith/endswith modifiers
        pattern = f"^{re.escape(plain_value)}$"
        return field_proxy.ire(pattern)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        field_proxy: FieldProxy = getattr(f, cond.field)
        value: SigmaString = cond.value

        if self.has_wildcards(value):
            pattern = ""
            for part in value:
                if isinstance(part, str):
                    pattern += re.escape(part)
                elif part == SpecialChars.WILDCARD_MULTI:
                    pattern += ".*"
                elif part == SpecialChars.WILDCARD_SINGLE:
                    pattern += "."
            # Anchor the pattern to match the full string
            pattern = f"^{pattern}$"
            return field_proxy.re(pattern)

        # Check for literal wildcards * and ? in the plain string value
        plain_value = value.to_plain()
        if '*' in plain_value or '?' in plain_value:
            # Convert literal wildcards to regex pattern
            pattern = ""
            for char in plain_value:
                if char == '*':
                    pattern += ".*"
                elif char == '?':
                    pattern += "."
                else:
                    pattern += re.escape(char)
            # Anchor the pattern
            pattern = f"^{pattern}$"
            return field_proxy.re(pattern)

        return field_proxy == value.to_plain()

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) == cond.value.to_plain()

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) == bool(cond.value)

    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) == None  # noqa: E711 — intentional None comparison

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        value: SigmaRegularExpression = cond.value
        return getattr(f, cond.field).re(value.regexp.to_plain_regex())

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        value: SigmaCIDRExpression = cond.value
        fp: FieldProxy = getattr(f, cond.field)
        return fp.isin(value.expand())

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        op_map = {
            "gt": lambda fp, v: fp > v,
            "gte": lambda fp, v: fp >= v,
            "lt": lambda fp, v: fp < v,
            "lte": lambda fp, v: fp <= v,
        }
        field_proxy = getattr(f, cond.field)
        handler = op_map.get(cond.op.name.lower())
        if handler is None:
            raise NotImplementedError(f"Comparison operator not supported: {cond.op}")
        return handler(field_proxy, cond.value.to_num())

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) == getattr(f, cond.value.field)

    def convert_condition_field_eq_val_timestamp_part(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        raise NotImplementedError(
            "Timestamp part expressions are not supported by the expr DSL"
        )

    def convert_condition_field_eq_query_expr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        raise NotImplementedError("Query expressions are not supported by the expr DSL")

    # ── Field exists / not-exists ────────────────────────────────────────────

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) != None  # noqa: E711

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Condition:
        return getattr(f, cond.field) == None  # noqa: E711

    # Value-only conditions (no field) ─────────────────────────────────────

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Condition:
        raise SigmaFeatureNotSupportedByBackendError(
            "Value only conditions not supported"
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Condition:
        raise SigmaFeatureNotSupportedByBackendError(
            "Value only conditions not supported"
        )

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Condition:
        raise SigmaFeatureNotSupportedByBackendError(
            "Value only conditions not supported"
        )

    def convert_condition_query_expr(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Condition:
        raise SigmaFeatureNotSupportedByBackendError(
            "Value only conditions not supported"
        )

    # Correlation rules

    def convert_correlation_event_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an event count correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The event count correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_value_count_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value count correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value count correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a temporal correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The temporal correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an ordered temporal correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The ordered temporal correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_extended_temporal_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an extended temporal correlation rule into the target data structure (usually query).
        Extended temporal correlation rules support boolean conditions with 'and', 'or', and 'not'
        operators for combining rule references.

        Args:
            rule (SigmaCorrelationRule): The extended temporal correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_extended_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert an extended ordered temporal correlation rule into the target data structure (usually query).
        Extended temporal ordered correlation rules support boolean conditions with 'and', 'or', and 'not'
        operators while maintaining the ordering requirement for non-negated rules.

        Args:
            rule (SigmaCorrelationRule): The extended ordered temporal correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_value_sum_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value sum correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value sum correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_value_avg_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value average correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value average correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_value_percentile_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value percentile correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value percentile correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def convert_correlation_value_median_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> list[Any]:
        """
        Convert a value median correlation rule into the target data structure (usually query).

        Args:
            rule (SigmaCorrelationRule): The value median correlation rule to be converted.
            output_format (Optional[str]): The output format for the conversion. Defaults to None.
            method (Optional[str]): The correlation method to be used. Defaults to None.

        Returns:
            Any: The converted data structure.
        """
        raise SigmaFeatureNotSupportedByBackendError

    def finalize_query_default(
        self, rule: SigmaRule, query: Any, index: int, state: ConversionState
    ) -> Any:
        """
        Finalize conversion result of a query. Handling of deferred query parts must be implemented by overriding
        this method.
        """
        if event_type := rule.custom_attributes.get("drakvuf_event_type"):
            # Extract original sigma condition
            original_cond = str(rule.detection) if hasattr(rule, 'detection') else None

            # Handle multiple event types (for registry_event category)
            if isinstance(event_type, list):
                return [
                    ConvertedRule(rule, et, query.to_nnf(), original_cond)
                    for et in event_type
                ]
            else:
                return ConvertedRule(rule, event_type, query.to_nnf(), original_cond)

    def finalize_output_default(self, queries: list[Any]) -> Any:
        """
        Default finalization.

        This is the place where syntactic elements of the target format for the whole output are added,
        e.g. putting individual queries into a XML file.
        """
        return queries

@dataclass
class ConvertedRule:
    rule: SigmaRule
    event_type: type
    query: Condition
    original_condition: str | None = None  # Store original sigma condition
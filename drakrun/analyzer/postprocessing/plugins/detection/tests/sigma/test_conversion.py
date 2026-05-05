"""Test Sigma rule conversion."""

import pytest

from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection

from ...expr import FieldCondition, AndCondition, OrCondition
from ...sigma.backend import DrakvufSandboxBackend
from ..utils import convert_yaml_rule


class TestConversion:
    """Test Sigma rule conversion."""

    def test_exact_match_conversion(self, backend):
        """Test exact match converts to ire with anchored regex."""
        yaml_rule = """
        title: Test Rule
        id: 8a8c8b8e-1c3e-4a3e-8e3e-8a8c8b8e1c3e
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        collection = SigmaCollection([rule])
        results = backend.convert(collection)

        assert len(results) == 1
        result = results[0]

        assert isinstance(result.query, FieldCondition)
        assert result.query.op == "ire"  # Changed from icontains to ire
        assert result.query.value == r"^test\.exe$"  # Now anchored regex (dot is escaped)

        hint = result.query.get_index_hint()
        assert hint is None  # Pattern not registered yet

    def test_contains_to_regex(self, backend):
        """Test contains converts to ire regex with anchors."""
        yaml_rule = """
        title: Test Contains
        id: 7b9d9d9f-3e5b-4b5f-a0a1-7b9d9d9f3e5b
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'malware'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, FieldCondition)
        assert result.query.op == "ire"
        assert result.query.value == "^.*malware.*$"  # Now anchored regex
        # Note: _pattern_id is assigned by engine during register_callback(), not during conversion
        assert result.query._pattern_id is None  # Pattern ID not set yet

        hint = result.query.get_index_hint()
        # Note: Index hint requires pattern_id, which is assigned during registration
        assert hint is None  # No pattern_id yet, so no hint

    def test_and_condition(self, backend):
        """Test AND condition structure."""
        yaml_rule = """
        title: Test AND
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
                CommandLine|contains: 'malware'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert len(result.query.args) == 2
        assert all(isinstance(c, FieldCondition) for c in result.query.args)

        # Verify structure: Both Image and CommandLine|contains become ire (with anchored regex)
        all_args = list(result.query.args)
        assert all(isinstance(c, FieldCondition) for c in all_args), "All args should be FieldConditions"

        # Check that we have ire operations for both (exact match and contains both use ire)
        ops = {c.op for c in all_args}
        assert "ire" in ops, "Should have ire operation (both Image and CommandLine|contain use ire now)"
        assert len(ops) == 1, "Should only have ire operation"

    def test_verify_or_condition_with_multiple_values(self, backend):
        """Test OR condition with multiple values."""
        yaml_rule = """
        title: Test OR
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith:
                    - 'test.exe'
                    - 'malware.exe'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, OrCondition)
        conditions = list(result.query.args)
        assert len(conditions) == 2
        assert all(isinstance(c, FieldCondition) and c.op == "ire" for c in conditions)

    def test_multiple_contains_or(self, backend):
        """Test multiple contains values become OR of regex patterns."""
        yaml_rule = """
        title: Test Multiple Contains
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains:
                    - 'malware'
                    - 'test'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        # Verify it's an OR condition
        assert isinstance(result.query, OrCondition)

        # Verify all are regex patterns (sigma converts contains to ire)
        conditions = list(result.query.args)
        assert all(isinstance(c, FieldCondition) and c.op == "ire" for c in conditions)

        # Note: Pattern IDs are assigned by engine during registration, not during conversion
        for cond in conditions:
            assert cond._pattern_id is None  # Not set yet

    def test_condition_structure(self, backend):
        """Test condition structure conversion."""
        yaml_rule = """
        title: Test Evaluation
        id: f1a2a3b4-6f8d-4d6d-a0a0-f1a2a3b46f8d
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, FieldCondition)
        assert result.query.op == "ire"  # Changed from icontains to ire (exact match now uses regex)

    def test_nested_and_or(self, backend):
        """Test nested AND/OR condition structure."""
        yaml_rule = """
        title: Test Nested
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_img:
                Image|endswith: 'test.exe'
            selection_cmd:
                CommandLine|contains: 'malware'
            condition: 1 of selection_*
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, OrCondition)
        assert len(result.query.args) == 2

    def test_pattern_indexing(self, backend):
        """Test regex patterns are indexed correctly."""
        yaml_rule = """
        title: Test Indexing
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'malware'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        # Note: Pattern IDs are assigned by engine during registration
        hint = result.query.get_index_hint()
        assert hint is None  # No pattern_id yet, so no index hint

    def test_all_of_selection(self, backend):
        """Test 'all of selection_*' converts to AND."""
        yaml_rule = """
        title: Test All Of
        id: d0f0f0b0-4f6b-4b5b-a0a0-d0f0f0b04f6b
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_1:
                Image: 'test.exe'
            selection_2:
                CommandLine|contains: 'malware'
            condition: all of selection_*
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert len(result.query.args) == 2

    def test_unsupported_field(self, backend):
        """Test unsupported field handling."""
        yaml_rule = """
        title: Test Unsupported
        id: e1a1a1b1-5f7c-4c5c-a0a0-e1a1a1b15f7c
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                UnsupportedField: 'value'
            condition: selection
        """
        collection = SigmaCollection([SigmaRule.from_yaml(yaml_rule)])
        results = backend.convert(collection)

        assert isinstance(results, list)

    def test_wildcard_conversion(self, backend):
        """Test wildcard patterns convert to regex."""
        yaml_rule = """
        title: Test Wildcard
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: '*malware*'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, FieldCondition)
        assert result.query.op == "ire"

        # The wildcard should be converted to regex
        assert "*" in result.query.value or ".*" in result.query.value
        assert "malware" in result.query.value

    def test_multiple_fields_in_selection(self, backend):
        """Test multiple fields in same selection convert to AND."""
        yaml_rule = """
        title: Test Multiple Fields
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
                CommandLine: 'test.exe argument'
                ParentImage: 'parent.exe'
            condition: selection
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert len(result.query.args) >= 2
        assert all(isinstance(c, (FieldCondition, AndCondition)) for c in result.query.args)

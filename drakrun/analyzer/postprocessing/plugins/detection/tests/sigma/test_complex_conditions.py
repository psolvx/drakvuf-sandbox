"""Test Sigma rule condition structures."""

import pytest
from pathlib import Path

from sigma.rule import SigmaRule

from ...expr import FieldCondition, AndCondition, OrCondition, NotCondition, extract_indexable_atoms, IndexHint

from ..utils import convert_yaml_rule


class TestSigmaConditions:
    """Test Sigma rule condition structures."""

    def test_powershell_detection(self, backend):
        yaml_rule = """
        title: Suspicious Process Creation
        id: 8a8c8b8e-1c3e-4a3e-8e3e-8a8c8b8e1c3e
        status: test
        description: Detects suspicious process creation patterns
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith:
                    - 'powershell.exe'
                    - 'pwsh.exe'
                CommandLine|contains:
                    - 'Invoke-Expression'
                    - 'IEX'
                    - 'DownloadString'
            condition: selection
        falsepositives:
            - Legitimate PowerShell scripts
        level: high
        tags:
            - attack.execution
            - attack.t1059.001
        """

        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        conditions = list(result.query.args)

        or_conditions = [c for c in conditions if isinstance(c, OrCondition)]
        assert len(or_conditions) == 2

        image_cond = next((c for c in or_conditions if len(c.args) == 2), None)
        assert image_cond is not None
        assert all(isinstance(arg, FieldCondition) and arg.op == "ire" for arg in image_cond.args)
        image_patterns = {arg.value for arg in image_cond.args}
        assert image_patterns == {r"^.*powershell\.exe$", r"^.*pwsh\.exe$"}  # Now anchored

        cmd_cond = next((c for c in or_conditions if len(c.args) == 3), None)
        assert cmd_cond is not None
        assert all(isinstance(arg, FieldCondition) and arg.op == "ire" for arg in cmd_cond.args)
        cmd_patterns = {arg.value for arg in cmd_cond.args}
        assert len(cmd_patterns) == 3
        assert all("Invoke" in p or "IEX" in p or "DownloadString" in p for p in cmd_patterns)

    def test_and_condition(self, backend):
        yaml_rule = """
        title: Complex AND Condition Test
        id: 9b9d9d9f-2d4f-4b4f-9f4f-9b9d9d9f2d4f
        status: test
        description: Tests complex AND conditions with multiple fields
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
                CommandLine|contains: 'malware'
                ParentImage|endswith: 'cmd.exe'
            condition: selection
        falsepositives:
            - Unknown
        level: medium
        """

        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert len(result.query.args) >= 2
        assert all(isinstance(c, (FieldCondition, AndCondition)) for c in result.query.args)

    def test_or_condition(self, backend):
        yaml_rule = """
        title: Complex OR Condition Test
        id: c0e0e0a0-3e5a-4c5a-a0a0-c0e0e0a03e5a
        status: test
        description: Tests complex OR conditions with multiple values
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith:
                    - 'test1.exe'
                    - 'test2.exe'
                    - 'test3.exe'
            condition: selection
        falsepositives:
            - Unknown
        level: low
        """

        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, OrCondition)
        assert len(result.query.args) >= 2
        assert all(isinstance(c, (FieldCondition, OrCondition)) for c in result.query.args)

    def test_nested_condition_structure(self, backend):
        yaml_rule = """
        title: Test Nested Structure
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_img:
                Image|endswith:
                    - 'powershell.exe'
                    - 'pwsh.exe'
            selection_cmd:
                CommandLine|contains:
                    - 'Invoke-Expression'
                    - 'IEX'
            condition: 1 of selection_* and selection_cmd
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert len(result.query.args) == 2

        for arg in result.query.args:
            assert isinstance(arg, OrCondition)

    def test_pattern_ids_assigned_correctly(self, backend):
        yaml_rule = """
        title: Test Pattern IDs
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains:
                    - 'pattern1'
                    - 'pattern2'
                    - 'pattern3'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, OrCondition)

        # Note: Pattern IDs are assigned by engine during registration, not during conversion
        all_conditions = extract_indexable_atoms(result.query)
        for arg in all_conditions:
            if isinstance(arg, FieldCondition) and arg.op == "ire":
                assert arg._pattern_id is None  # Not assigned yet

    def test_index_hints_for_different_field_types(self, backend):
        yaml_rule = """
        title: Test Index Hints
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image: 'test.exe'
                CommandLine|contains: 'malware'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)

        for arg in result.query.args:
            hint = arg.get_index_hint()
            assert isinstance(hint, IndexHint) or hint is None

            if isinstance(arg, FieldCondition) and arg.op == "exact":
                # Exact matches still work with hints
                assert isinstance(hint, IndexHint)
                assert hint.type == "exact"
            elif isinstance(arg, FieldCondition) and arg.op == "icontains":
                # icontains is not indexable
                assert hint is None
            elif isinstance(arg, FieldCondition) and arg.op == "ire":
                # Note: Regex hints require pattern_id which is assigned during registration
                assert hint is None  # No pattern_id yet

    def test_condition_evaluation_with_correct_event(self, backend):
        yaml_rule = """
        title: Test Evaluation
        id: 12345678-1234-5678-1234-567812345679
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'malware'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, FieldCondition)
        assert result.query.op == "ire"
        assert "malware" in result.query.value

    def test_condition_evaluation_with_non_matching_event(self, backend):
        yaml_rule = """
        title: Test Non-Matching
        id: 23456789-1234-5678-1234-567812345680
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
        assert result.query.value == r"^test\.exe$"  # Now anchored regex (dot is escaped)

    def test_nested_and_or_with_not(self, backend):
        yaml_rule = """
        title: Test Complex Nested
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith: 'powershell.exe'
            filter:
                CommandLine|contains: 'test'
            condition: selection and not filter
        """
        result = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(result.query, AndCondition)
        assert {type(cond) for cond in result.query.args} == {FieldCondition, NotCondition}

    def test_multiple_selection_groups(self, backend):
        yaml_rule = """
        title: Test Multiple Selections
        id: 34567890-1234-5678-1234-567812345681
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_1:
                Image: 'test1.exe'
            selection_2:
                Image: 'test2.exe'
            selection_3:
                Image: 'test3.exe'
            condition: 1 of selection_*
        """
        rule = convert_yaml_rule(backend, yaml_rule)

        assert isinstance(rule.query, OrCondition)
        assert len(rule.query.args) == 3
        # Exact match now uses anchored regex patterns
        assert {"^test1\\.exe$", "^test2\\.exe$", "^test3\\.exe$"} == {cond.value for cond in rule.query.args}


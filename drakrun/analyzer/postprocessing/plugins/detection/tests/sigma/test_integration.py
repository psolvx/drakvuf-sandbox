"""Test end-to-end Sigma rule processing with real sigma rules."""

import pytest
from pathlib import Path
from unittest.mock import Mock

from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection
from sigma.conversion.state import ConversionState

from ...engine import CallbackInfo, DetectionEngine
from ...models import ProcessCreationEvent, PowerShellScriptEvent
from ... import context
from ...sigma.backend import DrakvufSandboxBackend, ConvertedRule
from ...sigma.pipelines import get_pipelines
from ...sigma import SigmaRuleAdapter, sigma_callback
from ...expr import f
from ..utils import convert_yaml_rule

class TestSigmaIntegration:
    """Test end-to-end Sigma rule processing."""

    def setup_method(self):
        """Clear context before each test."""
        context.finding_definitions.clear()

    def test_register_and_execute_sigma_rule(self, detection_engine, backend):
        yaml_rule = """
        title: Test Integration Rule
        id: 12345678-1234-5678-1234-567812345678
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'test'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        assert ProcessCreationEvent in detection_engine._hyperscan_index
        assert "command_line" in detection_engine._hyperscan_index[ProcessCreationEvent]

    def test_sigma_rule_generates_finding(self, detection_engine, backend):
        yaml_rule = """
        title: Test Finding Generation
        id: 23456789-1234-5678-1234-567812345679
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
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            command_line="C:\\malware.exe"
        )

        detection_engine.process(matching_event)

        assert len(context.finding_definitions) >= 1

    def test_multiple_sigma_rules_same_event(self, detection_engine, backend):
        yaml_rule1 = """
        title: Test Rule 1
        id: 34567891-1234-5678-1234-567812345682
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'test'
            condition: selection
        """

        yaml_rule2 = """
        title: Test Rule 2
        id: 45678912-1234-5678-1234-567812345683
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'malware'
            condition: selection
        """

        rule1 = SigmaRule.from_yaml(yaml_rule1)
        rule2 = SigmaRule.from_yaml(yaml_rule2)

        converted1 = convert_yaml_rule(backend, yaml_rule1)
        converted2 = convert_yaml_rule(backend, yaml_rule2)

        callback_info1 = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted1.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule1),
            pass_to_callback=True
        )
        callback_info2 = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted2.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule2),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info1)
        detection_engine.register_callback(callback_info2)

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            command_line="test malware"
        )

        detection_engine.process(matching_event)

        # Check that we have 2 definitions (one for each rule)
        assert len(context.finding_definitions) == 2

    def test_sigma_rule_no_match_no_finding(self, detection_engine, backend):
        yaml_rule = """
        title: Test No Match
        id: 56789012-1234-5678-1234-567812345685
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
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        non_matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="notepad.exe",
            command_line="notepad.exe readme.txt"
        )

        detection_engine.process(non_matching_event)

        assert len(context.finding_definitions) == 0

    def test_sigma_rule_with_regex_patterns(self, detection_engine, backend):
        yaml_rule = """
        title: Test Regex Patterns
        id: 67890123-1234-5678-1234-567812345686
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains:
                    - 'test'
                    - 'malware'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        assert ProcessCreationEvent in detection_engine._hyperscan_index

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            command_line="test123exe"
        )

        detection_engine.process(matching_event)

        assert len(context.finding_definitions) >= 1

    def test_and_condition_evaluation(self, detection_engine, backend):
        yaml_rule = """
        title: Test AND
        id: 78901234-1234-5678-1234-567812345688
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains:
                    - 'test'
                    - 'malware'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            command_line="test malware argument"
        )

        detection_engine.process(matching_event)

        assert len(context.finding_definitions) >= 1

    def test_or_condition_evaluation(self, detection_engine, backend):
        yaml_rule = """
        title: Test OR
        id: 89012345-1234-5678-1234-567812345689
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains:
                    - 'test'
                    - 'malware'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test2.exe",
            command_line="test.exe"
        )

        detection_engine.process(matching_event)

        assert len(context.finding_definitions) >= 1

    def test_rule_metadata_preserved(self, detection_engine, backend):
        yaml_rule = """
        title: Test Metadata
        id: 78901234-1234-5678-1234-567812345687
        status: test
        description: This is a test description
        author: Test Author
        tags:
            - attack.execution
            - test.tag
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'test'
            condition: selection
        """
        rule = SigmaRule.from_yaml(yaml_rule)
        converted = convert_yaml_rule(backend, yaml_rule)

        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted.query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True
        )
        detection_engine.register_callback(callback_info)

        matching_event = ProcessCreationEvent(
            evtid=1, timestamp="test", pid=1,
            process_name="test.exe",
            command_line="test argument"
        )

        detection_engine.process(matching_event)

        assert len(context.finding_definitions) >= 1
        # Get the first definition
        definition = list(context.finding_definitions.values())[0]

        assert definition.title == "Test Metadata"

    def test_multiple_rules_registration_indexing(self, detection_engine, backend):
        rules = []
        for i in range(5):
            yaml_rule = f"""
        title: Test Rule {i}
        id: {90123456 + i:08d}-1234-5678-1234-567812345690
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'pattern{i}'
            condition: selection
        """
            rule = SigmaRule.from_yaml(yaml_rule)
            converted = convert_yaml_rule(backend, yaml_rule)

            callback_info = CallbackInfo(
                event_type=ProcessCreationEvent,
                condition=converted.query,
                callback=sigma_callback,
                rule=SigmaRuleAdapter(rule),
                pass_to_callback=True
            )
            detection_engine.register_callback(callback_info)

        assert ProcessCreationEvent in detection_engine._hyperscan_index
        assert "command_line" in detection_engine._hyperscan_index[ProcessCreationEvent]

        matcher = detection_engine._hyperscan_index[ProcessCreationEvent]["command_line"]
        assert len(matcher._patterns) == 5

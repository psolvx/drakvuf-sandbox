"""Test for sigma rule exclusion filter bug.

This test demonstrates that sigma rule exclusions are not working correctly
even after path normalization. Processes from C:\Windows\* should be excluded
but are still triggering detections.
"""

import pytest
from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection

from ...engine import CallbackInfo
from ...models import ProcessCreationEvent
from ...sigma import sigma_callback, SigmaRuleAdapter
from ...sigma.backend import DrakvufSandboxBackend, ConvertedRule
from ... import context


class TestSigmaRuleExclusions:
    """Test that sigma rule exclusions work correctly."""

    def test_process_excludes_c_drive_paths(self, detection_engine, backend, mock_process_tree):
        """Test that processes from C:\\Windows\\* are properly excluded.

        This is a regression test for the bug where sigma rule exclusions are not
        working even after path normalization. Rules that exclude C:\\Windows\\*
        should not trigger for processes from C:\\Windows\\explorer.exe.
        """
        yaml_rule = """
        title: Test Exclusions
        id: 81315b50-6b60-4d8f-9928-3466e102251a
        status: test
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains: 'test'
            filter:
                Image|contains: 'C:\\Windows\\'
            condition: selection and not filter
        """

        collection = SigmaCollection.from_yaml(yaml_rule)
        converted = backend.convert(collection)

        # Register sigma rule
        rule = list(collection)[0]
        callback_info = CallbackInfo(
            event_type=ProcessCreationEvent,
            condition=converted[0].query,
            callback=sigma_callback,
            rule=SigmaRuleAdapter(rule),
            pass_to_callback=True,
            converted_rule=converted[0]
        )
        detection_engine.register_callback(callback_info)

        # Test 1: Process from C:\\Windows\\explorer.exe should be EXCLUDED
        context.finding_definitions.clear()

        # Set up mock process tree to return the correct procname
        # This must be done BEFORE creating the event because __post_init__ calls get_process_for_evtid
        mock_proc = mock_process_tree.get_process(4596)
        mock_proc.procname = "C:\\Windows\\explorer.exe"

        event_excluded = ProcessCreationEvent(
            evtid=123456,
            timestamp="2024-01-01 12:00:00",
            pid=4596,
            process_name="C:\\Windows\\explorer.exe",
            command_line="C:\\Windows\\explorer.exe /test"
        )

        detection_engine.process(event_excluded)

        # EXPECTED: No finding (excluded by C:\\Windows\\*)
        # ACTUAL: Finding created (BUG)
        assert len(context.finding_definitions) == 0, \
            f"Process C:\\Windows\\explorer.exe should be excluded, but got {len(context.finding_definitions)} findings"

        # Test 2: Process from E:\\ (non-C drive) should BE DETECTED
        context.finding_definitions.clear()

        # Set up mock process tree for the suspicious process
        mock_proc_suspicious = mock_process_tree.get_process(9999)
        mock_proc_suspicious.procname = "E:\\Account Review Document1.exe"

        event_suspicious = ProcessCreationEvent(
            evtid=123457,
            timestamp="2024-01-01 12:01:00",
            pid=9999,
            process_name="E:\\Account Review Document1.exe",
            command_line="E:\\Account Review Document1.exe /test"
        )

        detection_engine.process(event_suspicious)

        # EXPECTED: Finding created (not excluded)
        assert len(context.finding_definitions) == 1, \
            "Process from E:\\ drive should trigger detection (not excluded)"

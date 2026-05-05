"""Test ProcessCreationEvent field mapping and parent lookup."""

import sys
from pathlib import Path

# Add project root to sys.path
project_root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(project_root))

import pytest
from msgspec.json import encode

from drakrun.analyzer.postprocessing.plugins.detection.parser import parse_entry
from drakrun.analyzer.postprocessing.plugins.detection.models import ProcessCreationEvent
from drakrun.analyzer.postprocessing.process_tree import Process, ProcessTree


def test_process_creation_event_represents_new_process():
    """Test that ProcessCreationEvent represents the NEW process being created, not the parent."""
    import json

    # Simulate procmon log for svchost.exe creating wmiprvse.exe
    raw_log = json.dumps({
        "Plugin": "procmon",
        "TimeStamp": "1777804611.368313",
        "PID": 744,
        "PPID": 632,
        "TID": 1000,
        "ProcessName": "C:\\Windows\\System32\\svchost.exe",
        "Method": "NtCreateUserProcess",
        "EventUID": "0x9112a",
        "NewPid": 4880,
        "CommandLine": "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding",
        "ImagePathName": "C:\\Windows\\system32\\wbem\\wmiprvse.exe"
    }).encode()

    event = parse_entry(raw_log)

    assert event is not None
    assert isinstance(event, ProcessCreationEvent)

    # The event should represent the NEW process (wmiprvse.exe), NOT the parent (svchost.exe)
    assert event.pid == 4880, "PID should be the NEW process PID (NewPid)"
    assert event.process_name == "C:\\Windows\\system32\\wbem\\wmiprvse.exe", "ProcessName should be the NEW process name"
    assert event.command_line == "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding", "CommandLine should be the NEW process command line"


def test_process_creation_event_parent_lookup_with_mock_tree():
    """Test that ProcessCreationEvent can find its parent in the process tree."""
    import json

    # Create mock process tree
    parent_process = Process(
        seqid=9,
        pid=744,
        ppid=632,
        ts_from=0.0,
        ts_to=None,
        evtid_from=0,
        evtid_to=None,
        exit_code=None,
        exit_code_str=None,
        killed_by=None,
        procname="C:\\Windows\\System32\\svchost.exe",
        args=[],
        parent=None,
        children=[]
    )

    child_process = Process(
        seqid=58,
        pid=4880,
        ppid=744,
        ts_from=0.0,
        ts_to=None,
        evtid_from=0,
        evtid_to=None,
        exit_code=None,
        exit_code_str=None,
        killed_by=None,
        procname="C:\\Windows\\system32\\wbem\\wmiprvse.exe",
        args=["C:\\Windows\\system32\\wbem\\wmiprvse.exe", "-secured", "-Embedding"],
        parent=parent_process,  # Set parent relationship
        children=[]
    )

    process_tree = ProcessTree()
    process_tree.processes = [parent_process, child_process]

    # Set process tree in context
    from drakrun.analyzer.postprocessing.plugins.detection import context
    context.process_tree = process_tree

    try:
        # Parse procmon log
        raw_log = json.dumps({
            "Plugin": "procmon",
            "TimeStamp": "1777804611.368313",
            "PID": 744,
            "PPID": 632,
            "TID": 1000,
            "ProcessName": "C:\\Windows\\System32\\svchost.exe",
            "Method": "NtCreateUserProcess",
            "EventUID": "0x9112a",
            "NewPid": 4880,
            "CommandLine": "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding",
            "ImagePathName": "C:\\Windows\\system32\\wbem\\wmiprvse.exe"
        }).encode()

        event = parse_entry(raw_log)

        assert event is not None
        assert isinstance(event, ProcessCreationEvent)

        # Verify source_process is populated
        assert event.source_process is not None, "source_process should be populated from process tree"
        assert event.source_process.pid == 4880
        assert "wmiprvse.exe" in event.source_process.procname.lower()

        # Verify parent is populated
        assert event.source_process.parent is not None, "Parent should be populated from process tree"
        assert event.source_process.parent.pid == 744
        assert "svchost.exe" in event.source_process.parent.procname.lower()

    finally:
        # Clean up context
        context.process_tree = None


def test_process_creation_event_missing_imagepathname():
    """Test ProcessCreationEvent handles missing ImagePathName (NtCreateProcessEx)."""
    import json

    raw_log = json.dumps({
        "Plugin": "procmon",
        "TimeStamp": "1777804693.712983",
        "PID": 1656,
        "PPID": 268,
        "TID": 3128,
        "ProcessName": "C:\\Windows\\System32\\WerFault.exe",
        "Method": "NtCreateProcessEx",
        "EventUID": "0x1ef768",
        "NewPid": 1684,
        "CommandLine": "C:\\Windows\\System32\\WerFault.exe"
    }).encode()

    event = parse_entry(raw_log)

    assert event is not None
    assert isinstance(event, ProcessCreationEvent)
    assert event.pid == 1684
    # Should extract ProcessName from CommandLine since ImagePathName is missing
    assert "WerFault.exe" in event.process_name


if __name__ == "__main__":
    # Run tests
    test_process_creation_event_represents_new_process()
    print("✓ ProcessCreationEvent represents NEW process (not parent)")

    test_process_creation_event_parent_lookup_with_mock_tree()
    print("✓ ProcessCreationEvent parent lookup works")

    test_process_creation_event_missing_imagepathname()
    print("✓ ProcessCreationEvent handles missing ImagePathName")

    print("\nAll tests passed!")

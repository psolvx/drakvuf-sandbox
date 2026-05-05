"""Pytest configuration and fixtures for detection plugin tests."""

from pathlib import Path
from unittest.mock import Mock
import pytest

from ..engine import DetectionEngine
from .. import context


class MockProcess:
    """Mock process object that can be configured with different procnames."""
    def __init__(self):
        self.seqid = 1
        self.procname = ""
        self.parent = None


@pytest.fixture(autouse=True)
def mock_process_tree():
    """Mock process tree for event processing."""
    process_tree = Mock()

    # Use a dict to track processes by pid
    processes = {}

    def get_process(pid):
        if pid not in processes:
            proc = MockProcess()
            processes[pid] = proc
        return processes[pid]

    def get_process_for_evtid(pid, evtid=None):
        # The real implementation takes (evtid, pid) but the call site passes (pid, evtid)
        # So param 1 is actually the pid, param 2 is the evtid
        if pid:
            return get_process(pid)
        # For simplicity, return a default process
        if 0 not in processes:
            processes[0] = MockProcess()
        return processes[0]

    process_tree.get_process = get_process
    process_tree.get_process_for_evtid = get_process_for_evtid
    process_tree._processes = processes  # Store for test access

    context.process_tree = process_tree
    context.finding_definitions = {}  # Clear findings before each test
    yield process_tree


@pytest.fixture
def detection_engine(mock_process_tree):
    """Fresh DetectionEngine instance for each test."""
    context.process_tree = mock_process_tree
    context.finding_definitions = {}

    pp_context = Mock()
    pp_context.process_tree = mock_process_tree
    pp_context.analysis_dir = Path("/tmp/test_analysis")

    with DetectionEngine(pp_context) as engine:
        yield engine


@pytest.fixture
def backend():
    """Fresh backend instance for each test."""
    from ..sigma.pipelines import get_pipelines
    from ..sigma.backend import DrakvufSandboxBackend

    return DrakvufSandboxBackend(
        processing_pipeline=get_pipelines(),
        collect_errors=True
    )

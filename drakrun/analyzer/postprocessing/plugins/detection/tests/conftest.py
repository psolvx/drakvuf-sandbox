"""Pytest configuration and fixtures for detection plugin tests."""

from pathlib import Path
from unittest.mock import Mock
import pytest

from ..engine import DetectionEngine
from .. import context
from .. import expr


@pytest.fixture(autouse=True)
def reset_global_state():
    """Reset global state before each test."""
    # Reset global multi-pattern matcher
    expr._multi_pattern_matcher = expr.MultiPatternMatcher()
    yield


@pytest.fixture(autouse=True)
def mock_process_tree(reset_global_state):
    """Mock process tree for event processing."""
    process_tree = Mock()
    process_tree.get_process.return_value = Mock(seqid=1)
    process_tree.get_process_for_evtid.return_value = Mock(seqid=1)
    context.process_tree = process_tree
    context.findings = []  # Clear findings before each test
    yield process_tree


@pytest.fixture
def detection_engine(mock_process_tree):
    """Fresh DetectionEngine instance for each test."""
    context.process_tree = mock_process_tree
    context.findings = []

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

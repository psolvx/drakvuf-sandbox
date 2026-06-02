"""Track sample execution metrics for large-scale analysis."""

import json
import logging
from pathlib import Path
from typing import Dict, Set, Optional

from ..expr import f
from ..models import Call, ProcessCreationEvent, NetworkConnectionEvent, DnsQueryEvent
from ..rule_registry import rule
from .. import context
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@rule
class SampleExecution(BaseRule):
    """Track sample-specific execution metrics."""

    name = "Sample Execution"

    def __init__(self):
        super().__init__()
        self.sample_pid: Optional[int] = None
        self.sample_name: Optional[str] = None
        self.injection_status: Optional[str] = None

        # Metrics
        self.api_calls: int = 0
        self.distinct_apis: Set[str] = set()
        self.children: list = []
        self.network_connections: int = 0
        self.dns_queries: int = 0
        self.exit_code: Optional[int] = None
        self.start_time: Optional[str] = None
        self.end_time: Optional[str] = None

        # Track processed child PIDs to avoid duplicates
        self._processed_child_pids: Set[int] = set()

        # Get analysis directory from context (available after engine init)
        self.analysis_dir: Optional[Path] = None

        # Read inject.log to identify sample
        self._read_inject_log()

    def _read_inject_log(self) -> None:
        """Read inject.log to get sample PID and injection status."""
        # Try to get analysis_dir from context.process_tree
        if context.process_tree:
            self.analysis_dir = context.analysis_dir

        if not self.analysis_dir:
            logger.warning("No analysis directory available, cannot read inject.log")
            return

        inject_log_path = self.analysis_dir / "inject.log"

        if not inject_log_path.exists():
            logger.warning(f"inject.log not found at {inject_log_path}")
            return

        try:
            with open(inject_log_path, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        if data.get("Plugin") == "inject":
                            self.sample_pid = data.get("InjectedPid")
                            self.injection_status = data.get("Status")
                            self.sample_name = data.get("ProcessName")
                            logger.info(
                                f"Sample identified: PID={self.sample_pid}, "
                                f"Status={self.injection_status}, Name={self.sample_name}"
                            )
                            break
                    except json.JSONDecodeError:
                        logger.warning(f"Failed to parse inject.log line: {line[:100]}")
        except Exception as e:
            logger.error(f"Error reading inject.log: {e}")

    def _is_sample_process(self, pid: int) -> bool:
        """Check if a PID belongs to the sample process."""
        if self.sample_pid is not None:
            return pid == self.sample_pid

        # Fallback: if no sample_pid from inject.log, we can't reliably track
        # In this case, we might track the first non-system process we see
        # But this is unreliable - better to require inject.log
        return False

    def finalize(self) -> None:
        """Write sample execution metrics to sample_execution.json.
        Always creates a file (empty if no sample identified) for API compatibility.
        """
        # Ensure we have analysis directory
        if not self.analysis_dir and context.process_tree:
            self.analysis_dir = context.process_tree.analysis_dir

        if not self.analysis_dir:
            logger.warning("No analysis directory available, skipping sample_execution.json")
            return

        # Build output (empty if no sample identified)
        if self.sample_pid is None:
            output = {"sample": None}
        else:
            # Get exit code from process tree if not already set
            if self.exit_code is None and context.process_tree:
                sample_process = context.process_tree.get_process(self.sample_pid)
                if sample_process and hasattr(sample_process, "exit_code"):
                    self.exit_code = sample_process.exit_code

            # Get timing info
            if context.process_tree:
                sample_process = context.process_tree.get_process(self.sample_pid)
                if sample_process:
                    if hasattr(sample_process, "start_time") and sample_process.start_time:
                        self.start_time = sample_process.start_time
                    if hasattr(sample_process, "end_time") and sample_process.end_time:
                        self.end_time = sample_process.end_time

            # Calculate duration
            duration_seconds = None
            if self.start_time and self.end_time:
                try:
                    # Timestamps are in format "1234567890.123456" (Unix timestamp with microseconds)
                    start = float(self.start_time)
                    end = float(self.end_time)
                    duration_seconds = int(end - start)
                except (ValueError, TypeError):
                    pass

            # Build output
            output = {
                "sample": {
                    "pid": self.sample_pid,
                    "name": self.sample_name or "unknown",
                    "injection_status": self.injection_status,
                    "exit_code": self.exit_code,
                    "api_calls": self.api_calls,
                    "distinct_apis": len(self.distinct_apis),
                    "children": self.children,
                    "child_count": len(self.children),
                    "network_connections": self.network_connections,
                    "dns_queries": self.dns_queries,
                }
            }

            if duration_seconds is not None:
                output["sample"]["duration_seconds"] = duration_seconds

        # Write to file
        output_path = self.analysis_dir / "sample_execution.json"
        try:
            with open(output_path, "w") as f:
                json.dump(output, f, indent=2)
            logger.info(f"Sample execution metrics written to {output_path}")
        except Exception as e:
            logger.error(f"Failed to write sample_execution.json: {e}")

    @on(Call)
    def track_api_calls(self, call: Call) -> None:
        """Track API calls from sample process."""
        if not self._is_sample_process(call.pid):
            return

        self.api_calls += 1
        if call.method:
            self.distinct_apis.add(call.method)

    @on(ProcessCreationEvent)
    def track_child_processes(self, event: ProcessCreationEvent) -> None:
        """Track child processes spawned by sample."""
        # Check if parent is our sample
        if not self._is_sample_process(event.ppid):
            return

        # Avoid duplicates
        if event.pid in self._processed_child_pids:
            return
        self._processed_child_pids.add(event.pid)

        self.children.append({
            "pid": event.pid,
            "name": event.process_name or "unknown",
        })

    @on(NetworkConnectionEvent)
    def track_network_connections(self, event: NetworkConnectionEvent) -> None:
        """Track network connections from sample."""
        if not self._is_sample_process(event.pid):
            return

        self.network_connections += 1

    @on(DnsQueryEvent)
    def track_dns_queries(self, event: DnsQueryEvent) -> None:
        """Track DNS queries from sample."""
        if not self._is_sample_process(event.pid):
            return

        self.dns_queries += 1

"""Detection rules for suspicious process creation methods."""

import logging
from typing import Optional, Set, Tuple

from ..expr import f
from ..models import Call, Finding
from ..registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


# @drakmon_rules.register
class ProcessCreationRule(BaseRule):
    """Detect suspicious process creation techniques."""

    def __init__(self):
        # Track reported processes to avoid duplicates: (parent_seqid, child_pid)
        self.reported_processes: Set[Tuple[int, int]] = set()

    @on(Call, f.method == "NtCreateUserProcess")
    @on(Call, f.method == "NtCreateProcessEx")
    def detect_svchost_scheduled_task(self, call: Call, context) -> Optional[Finding]:
        """
        Detect process creation via svchost.exe -k schedule (Task Scheduler).
        """
        evtid = call.evtid
        parent_pid = call.pid
        parent_proc = context.process_tree.get_process_for_evtid(parent_pid, evtid)

        if not parent_proc:
            return None
        parent_seqid = parent_proc.seqid

        # Check if parent is svchost.exe with Schedule service
        parent_name_upper = parent_proc.procname.upper()
        if "SVCHOST.EXE" not in parent_name_upper:
            return None

        # Check for -s Schedule in arguments
        has_schedule = False
        for i, arg in enumerate(parent_proc.args):
            arg_upper = arg.upper()
            if arg_upper in ("-S", "/S"):
                # Check next argument
                if (
                    i + 1 < len(parent_proc.args)
                    and "SCHEDULE" in parent_proc.args[i + 1].upper()
                ):
                    has_schedule = True
                    break
            elif arg_upper.startswith("-S") or arg_upper.startswith("/S"):
                # Format like -sSchedule
                if "SCHEDULE" in arg_upper:
                    has_schedule = True
                    break

        if not has_schedule:
            return None

        # Get child process info from Extra field
        child_pid = call.target_pid or call.dereferenced.get("ProcessHandle_PID")
        if not child_pid:
            return None

        # Check for duplicate findings
        finding_key = (parent_seqid, child_pid)
        if finding_key in self.reported_processes:
            return None
        self.reported_processes.add(finding_key)

        # Get child process name from extra
        child_image = call.dereferenced.get("ImageName", "unknown")

        # Try to find child process seqid
        child_seqid = None
        child_proc = context.process_tree.get_process_for_evtid(child_pid, evtid)
        if child_proc:
            child_seqid = child_proc.seqid

        return Finding(
            source_seqid=parent_seqid,
            target_seqid=child_seqid,
            evtid=evtid,
            title="Scheduled Task Execution",
            description=f"Task Scheduler spawned {child_image} (PID {child_pid})",
            confidence="medium",
            method=call.method,
            raw_entries=[call.raw],
        )

    @on(Call, f.method == "NtCreateUserProcess")
    @on(Call, f.method == "NtCreateProcessEx")
    def detect_wmi_process_creation(self, call: Call, context) -> Optional[Finding]:
        """
        Detect process creation via WMI (Windows Management Instrumentation).
        """
        evtid = call.evtid
        parent_pid = call.pid
        parent_proc = context.process_tree.get_process_for_evtid(parent_pid, evtid)

        if not parent_proc:
            return None
        parent_seqid = parent_proc.seqid

        # Check if parent is wmiprvse.exe
        parent_name_upper = parent_proc.procname.upper()
        if "WMIPRVSE.EXE" not in parent_name_upper:
            return None

        # Get child process info from Extra field
        child_pid = call.target_pid or call.dereferenced.get("ProcessHandle_PID")
        if not child_pid:
            return None

        # Check for duplicate findings
        finding_key = (parent_seqid, child_pid)
        if finding_key in self.reported_processes:
            return None
        self.reported_processes.add(finding_key)

        # Get child process name
        child_image = call.dereferenced.get("ImageName", "unknown")

        # Try to find child process seqid
        child_seqid = None
        child_proc = context.process_tree.get_process_for_evtid(child_pid, evtid)
        if child_proc:
            child_seqid = child_proc.seqid

        return Finding(
            source_seqid=parent_seqid,
            target_seqid=child_seqid,
            evtid=evtid,
            title="WMI Process Creation",
            description=f"WMI spawned {child_image} (PID {child_pid})",
            confidence="medium",
            method=call.method,
            raw_entries=[call.raw],
        )

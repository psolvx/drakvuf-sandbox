import logging
from typing import Dict, Optional, Set, Tuple

from intervaltree import IntervalTree

from .. import context
from ..expr import f
from ..models import Call, Finding, RegistryEvent, RegistryAction
from ..registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def parse_hex(value: str, default: int = 0) -> int:
    """Parse a hex string to int, returning default on failure."""
    if not value:
        return default
    try:
        return int(value, 16) if value.startswith("0x") else int(value)
    except (ValueError, TypeError):
        return default


@rule
class TestRule(BaseRule):
    @on(Call, f.method == "NtWriteVirtualMemory")
    def handle_write(self, call: Call):
        logger.info(f"[TEST] {call.evtid}")
    


#@rule
class ProcessInjectionRule(BaseRule):
    """Detects process injection by tracking write operations followed by code execution."""

    def __init__(self):
        super().__init__()
        # {target_pid: IntervalTree of (start, end, write_call)}
        self.dirty_memory: Dict[int, IntervalTree] = {}

        # {(source_pid, target_pid, address)} - avoid duplicate findings
        self.reported_injections: Set[Tuple[int, int, int]] = set()

    @on(Call, f.method == "NtWriteVirtualMemory")
    def track_write(self, call: Call) -> None:
        """Track cross-process memory writes."""
        source_pid = call.pid
        target_pid = call.target_pid

        if target_pid is None or source_pid == target_pid:
            return

        # Get bytes written from dereferenced NumberOfBytesWritten or region_size
        bytes_written = call.region_size
        if bytes_written <= 0:
            # Try to get from extra/dereferenced
            bytes_written = parse_hex(call.extra.get("*NumberOfBytesWritten", ""))
        if bytes_written <= 0:
            return

        address = call.base_address
        if address <= 0:
            return

        if target_pid not in self.dirty_memory:
            self.dirty_memory[target_pid] = IntervalTree()

        # Add interval [start, end) with the Call as data
        start = address
        end = address + bytes_written
        self.dirty_memory[target_pid].addi(start, end, call)

        logger.debug(
            f"Tracked dirty memory: PID {source_pid} -> PID {target_pid} "
            f"at 0x{start:x}-0x{end:x} ({bytes_written} bytes) via {call.method}"
        )

    @on(Call, f.method == "NtCreateThreadEx")
    def detect_remote_thread(self, call: Call) -> Optional[Finding]:
        """Detect execution via remote thread creation in dirty memory."""
        return self._check_execution(call, call.start_address)

    @on(Call, f.method == "NtSetContextThread")
    def detect_set_context(self, call: Call) -> Optional[Finding]:
        """Detect execution via thread context manipulation."""
        # Start address might be in args or extra
        start_addr = call.start_address
        if start_addr <= 0:
            start_addr = parse_hex(call.args.get("Eip", "") or call.args.get("Rip", ""))
        if start_addr > 0:
            return self._check_execution(call, start_addr)
        return None

    @on(Call, f.method == "NtQueueApcThread")
    def detect_apc_injection(self, call: Call) -> Optional[Finding]:
        """Detect execution via APC queue."""
        # APC routine address
        apc_routine = parse_hex(call.args.get("ApcRoutine", ""))
        if apc_routine > 0:
            return self._check_execution(call, apc_routine)
        return None

    def _check_execution(self, call: Call, exec_address: int) -> Optional[Finding]:
        """Check if execution address falls within dirty memory."""
        target_pid = call.target_pid
        if target_pid is None:
            target_pid = call.pid  # For same-process operations

        if target_pid not in self.dirty_memory:
            return None

        tree = self.dirty_memory[target_pid]
        overlapping = tree.at(exec_address)

        if not overlapping:
            return None

        # Get the first matching interval's data (write Call)
        interval = overlapping.pop()
        write_call: Call = interval.data

        # Avoid duplicate findings for the same injection
        finding_key = (write_call.pid, target_pid, exec_address)
        if finding_key in self.reported_injections:
            return None

        self.reported_injections.add(finding_key)

        source_proc = context.process_tree.get_process_for_evtid(
            write_call.pid, write_call.raw.get("EventUID", 0)
        )
        target_proc = context.process_tree.get_process_for_evtid(
            target_pid, call.raw.get("EventUID", 0)
        )

        source_name = source_proc.procname if source_proc else f"PID:{write_call.pid}"
        target_name = target_proc.procname if target_proc else f"PID:{target_pid}"

        bytes_written = interval.end - interval.begin

        description = (
            f"Process '{source_name}' (PID {write_call.pid}) wrote {bytes_written} bytes "
            f"to '{target_name}' (PID {target_pid}) at address 0x{exec_address:x} using {write_call.method}, "
            f"which was then executed via {call.method}."
        )

        logger.info(f"Injection detected: {description}")

        # Mark processes as malicious
        if write_call.source_seqid:
            context.mark_malicious(write_call.source_seqid)
        if call.target_seqid:
            context.mark_malicious(call.target_seqid)

        return Finding(
            title=f"Process Injection: {source_name} -> {target_name}",
            description=description,
            confidence="medium",
            source_pid=write_call.pid,
            evtid=call.raw.get("EventUID", 0),
            method=f"{write_call.method}+{call.method}",
            target_pid=target_pid,
            source_seqid=write_call.source_seqid,
            target_seqid=call.target_seqid,
            raw_entries=[write_call.raw, call.raw],
        )

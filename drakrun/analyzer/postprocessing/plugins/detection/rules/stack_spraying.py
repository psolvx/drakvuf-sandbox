"""Detect stack spraying and stack-based injection by tracking RSP/ESP and memory writes."""

import logging
from typing import Dict, List, Set, Tuple

from ..expr import f
from ..models import Call, Confidence, MemoryAction, MemoryEvent, create_finding
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@rule
class StackSpraying(BaseRule):
    """Detect memory writes near tracked stack pointers - possible stack spraying."""

    # Window size to check around stack pointer (bytes)
    STACK_WINDOW_SIZE = 0x1000  # 16KB window around RSP/ESP

    # Minimum number of writes in stack window to trigger
    WRITE_THRESHOLD = 1

    def __init__(self):
        super().__init__()
        # Track stack pointers: (seqid, tid) -> (call, rsp, esp)
        self.stack_pointers: Dict[Tuple[int, int], Tuple[Call, int, int]] = {}
        # Track writes: (seqid) -> [(call, rsp, esp, [writes])]
        self.stack_writes: Dict[int, List[Tuple[Call, int, int, List[MemoryEvent]]]] = {}
        # Track reported: (seqid, stack_value) to avoid duplicates
        self.reported: Set[Tuple[int, int]] = set()

    def _extract_rsp_esp(self, call: Call) -> Tuple[int, int]:
        """Extract RSP and ESP from call context."""
        rsp = 0
        esp = 0

        context = call.dereferenced.get("Context", {})
        if context:
            rsp = context.get("rsp", 0)
            esp = context.get("esp", 0)

        wow64 = call.dereferenced.get("Wow64Context", {})
        if wow64:
            esp = wow64.get("esp", 0)

        return rsp, esp

    def _is_near_stack(self, stack_ptr: int, write_addr: int) -> bool:
        """Check if write address is near stack pointer."""
        if not stack_ptr or not write_addr:
            return False
        return abs(write_addr - stack_ptr) <= self.STACK_WINDOW_SIZE

    @on(Call, f.method == "NtGetContextThread")
    @on(Call, f.method == "NtQueryInformationThread")
    def track_context_thread(self, call: Call) -> None:
        """Track NtGetContextThread/NtQueryInformationThread to capture RSP/ESP."""
        if not call.target_tid or not call.target_seqid:
            #logger.info(f"StackSpraying: Skipping {call.method}: target_tid={call.target_tid}, target_seqid={call.target_seqid}, target_pid={call.target_pid}")
            return

        rsp, esp = self._extract_rsp_esp(call)
        if not rsp and not esp:
            logger.info(f"StackSpraying: Skipping {call.method}: no RSP/ESP found")
            return

        key = (call.target_seqid, call.target_tid)
        self.stack_pointers[key] = (call, rsp, esp)
        logger.info(
            f"StackSpraying: Tracked stack pointer: TID {call.target_tid} seqid {call.target_seqid} "
            f"target_pid={call.target_pid} RSP=0x{rsp:x} ESP=0x{esp:x}"
        )

    @on(MemoryEvent, f.action == MemoryAction.WRITE)
    def detect_stack_write(self, event: MemoryEvent):
        """Detect memory writes near tracked stack pointers."""
        target_seqid = event.target_seqid

        logger.info(
            f"StackSpraying: WRITE event base_addr=0x{event.base_address:x} "
            f"target_seqid={target_seqid} target_pid={event.target_pid}"
        )

        # Check all threads in this process for stack pointers near the write
        for (seqid, tid), (call, rsp, esp) in self.stack_pointers.items():
            if seqid != target_seqid:
                continue

            stack_value = rsp if rsp else esp
            if not stack_value:
                continue

            logger.info(
                f"StackSpraying: Checking write 0x{event.base_address:x} vs stack 0x{stack_value:x}, "
                f"diff=0x{abs(event.base_address - stack_value):x}"
            )

            if not self._is_near_stack(stack_value, event.base_address):
                continue

            # Initialize tracking for this seqid if needed
            if target_seqid not in self.stack_writes:
                self.stack_writes[target_seqid] = []

            # Find or create entry for this specific thread's stack
            entry = None
            for e in self.stack_writes[target_seqid]:
                if e[0] == call:
                    entry = e
                    break

            if not entry:
                entry = (call, rsp, esp, [])
                self.stack_writes[target_seqid].append(entry)

            # Add this write to the entry
            entry[3].append(event)

            # Check threshold
            all_writes = entry[3]
            if len(all_writes) >= self.WRITE_THRESHOLD:
                report_key = (target_seqid, stack_value)
                if report_key not in self.reported:
                    self.reported.add(report_key)

                    source_name = call.process_name or "unknown"
                    target_name = call.target_process.procname if call.target_process else "unknown"

                    logger.info(f"StackSpraying: Creating finding!")
                    return create_finding(
                        "Stack spraying / stack-based injection",
                        call, *all_writes,
                        description="Memory writes near stack pointer detected",
                        instance_description=(
                            f"{len(all_writes)} write(s) within 0x{self.STACK_WINDOW_SIZE:x} bytes "
                            f"of stack pointer (0x{stack_value:x}) in {target_name} by {source_name}"
                        ),
                        confidence=Confidence.high,
                        tags=['injection', 'stack_spraying', 'stack_manipulation'],
                    )

        return None

    def finalize(self) -> None:
        """Clean up tracked state."""
        self.stack_pointers.clear()
        self.stack_writes.clear()
        self.reported.clear()

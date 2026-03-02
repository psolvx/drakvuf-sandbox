"""Detect process injection by correlating memory writes with execution."""

import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from intervaltree import IntervalTree

from .. import context
from ..expr import f
from ..models import Call, Finding, MemoryAction, MemoryEvent
from ..registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@dataclass
class ThreadContext:
    addresses: List[int] # list of potential execution addresses
    context_call: Call # most recent context modification 


@rule
class GenericProcessInjection(BaseRule):
    """Detects process injection by correlating memory writes with execution."""

    def __init__(self):
        super().__init__()
        # {target_pid: IntervalTree of (start, end, memory_event)}
        self.dirty_memory: Dict[int, IntervalTree] = {}
        # {target_tid: ThreadContext}
        self.thread_contexts: Dict[int, ThreadContext] = {}
        # Track reported injections: (source_pid, target_pid, exec_address)
        self.reported: Set[tuple[int, int, int]] = set()

    @on(MemoryEvent, f.action == MemoryAction.WRITE)
    @on(MemoryEvent, f.action == MemoryAction.MAP)
    def track_memory_write(self, event: MemoryEvent) -> None:
        """Track cross-process memory writes in IntervalTree."""
        if event.region_size == 0:
            return
        if event.target_pid not in self.dirty_memory:
            self.dirty_memory[event.target_pid] = IntervalTree()
        self.dirty_memory[event.target_pid].addi(
            event.base_address,
            event.base_address + event.region_size,
            event,
        )
        logger.debug(
            f"Tracked dirty memory: PID {event.source_pid} -> PID {event.target_pid} "
            f"at 0x{event.base_address:x}-0x{event.base_address + event.region_size:x} "
            f"({event.region_size} bytes) via {event.action.name}"
        )

    @on(Call, f.method == "NtSetContextThread")
    def track_set_context(self, call: Call) -> None:
        if not call.target_tid:
            return

        ctx = call.dereferenced.get("Context", {})
        addresses = [
            ctx.get("rip", 0),
            ctx.get("rcx", 0),
            ctx.get("eip", 0),
            ctx.get("eax", 0),
        ]
        valid_addresses = [a for a in addresses if a > 0]

        if valid_addresses:
            self.thread_contexts[call.target_tid] = ThreadContext(
                addresses=valid_addresses,
                context_call=call
            )
            logger.debug(
                f"Tracked context set for TID {call.target_tid}: "
                f"[{', '.join(f'0x{a:x}' for a in valid_addresses)}]"
            )

    @on(Call, f.method == "NtSetInformationThread")
    def track_set_information_thread(self, call: Call) -> None:
        if not call.target_tid:
            return

        wow64_ctx = call.dereferenced.get("Wow64Context", {})
        if not wow64_ctx:
            return

        addresses = [
            wow64_ctx.get("Eip", 0),
            wow64_ctx.get("Eax", 0),
        ]
        valid_addresses = [a for a in addresses if a > 0]

        if valid_addresses:
            self.thread_contexts[call.target_tid] = ThreadContext(
                addresses=valid_addresses,
                context_call=call
            )
            logger.debug(
                f"Tracked Wow64Context set for TID {call.target_tid}: "
                f"[{', '.join(f'0x{a:x}' for a in valid_addresses)}]"
            )

    @on(Call, f.method == "NtResumeThread")
    def emit_resume_executes(self, call: Call) -> List[MemoryEvent]:
        """If thread has pending context, emit memory execution events for each address."""
        if not call.target_tid or call.target_tid not in self.thread_contexts:
            return []

        thread_ctx = self.thread_contexts.pop(call.target_tid)
        addresses = thread_ctx.addresses
        context_call = thread_ctx.context_call
        if not addresses:
            return []

        events = []
        for addr in addresses:
            events.append(MemoryEvent(
                action=MemoryAction.EXECUTE,
                pid=call.target_pid or call.pid,
                evtid=call.evtid,
                timestamp=call.timestamp,
                process_name=call.process_name,
                base_address=addr,
                source_pid=call.pid,
                target_pid=call.target_pid,
                target_tid=call.target_tid,
                region_size=0,
                caused_by=[context_call, call],
            ))
            logger.debug(
                f"Emitted EXECUTE event for TID {call.target_tid} resume at 0x{addr:x}"
            )

        return events if events else None

    @on(MemoryEvent, f.action == MemoryAction.EXECUTE)
    def detect_execute(self, event: MemoryEvent) -> Optional[Finding]:
        """Check if exec address is in dirty memory."""
        target_pid = event.target_pid
        if target_pid not in self.dirty_memory:
            return None

        tree = self.dirty_memory[target_pid]
        overlapping = tree.at(event.base_address)

        if not overlapping:
            return None

        interval = overlapping.pop()
        write_event: MemoryEvent = interval.data

        finding_key = (write_event.source_pid, target_pid, event.base_address)
        if finding_key in self.reported:
            return None
        self.reported.add(finding_key)

        # Build caused_by from the Call objects in the event chains
        caused_by: List[Call] = []
        caused_by.extend(c for c in write_event.caused_by if isinstance(c, Call))
        caused_by.extend(c for c in event.caused_by if isinstance(c, Call))

        # Look up actual source process using source_pid (attacker), not pid (victim)
        source_proc = context.process_tree.get_process(write_event.source_pid)
        target_proc = event.target_process

        bytes_written = write_event.region_size
        write_method = write_event.action.name

        # Log what caused this detection
        write_call_info = ""
        if write_event.caused_by:
            write_call = write_event.caused_by[0]
            if isinstance(write_call, Call):
                write_call_info = f" via {write_call.method}"

        execute_call_info = ""
        if event.caused_by:
            execute_calls = [c for c in event.caused_by if isinstance(c, Call)]
            if execute_calls:
                call_names = " -> ".join(c.method for c in execute_calls)
                execute_call_info = f" | EXECUTE via {call_names}"

        logger.info(
            f"Injection detected: {write_method}{write_call_info} "
            f"from PID {write_event.source_pid} ({source_proc.procname if source_proc else 'unknown'}) "
            f"to PID {target_pid} ({target_proc.procname if target_proc else 'unknown'}) "
            f"| addr: 0x{event.base_address:x} | size: {bytes_written} bytes"
            f"{execute_call_info}"
        )

        description = (
            f"Process '{source_proc.procname if source_proc else f'PID:{write_event.source_pid}'}' "
            f"(PID {write_event.source_pid}) wrote {bytes_written} bytes "
            f"to '{target_proc.procname if target_proc else f'PID:{target_pid}'}' "
            f"(PID {target_pid}) at address 0x{event.base_address:x}, "
            f"which was then executed."
        )

        logger.info(f"Injection detected: {description}")

        return Finding(
            title=f"Process Injection: {source_proc.procname if source_proc else f'PID:{write_event.source_pid}'} -> {target_proc.procname if target_proc else f'PID:{target_pid}'}",
            description=description,
            confidence="medium",
            source_pid=write_event.source_pid,
            target_pid=target_pid,
            method=f"{write_method}+EXECUTE",
            source_seqid=write_event.source_seqid,
            target_seqid=event.target_seqid,
            evtid=event.evtid,
            caused_by=caused_by,
        )

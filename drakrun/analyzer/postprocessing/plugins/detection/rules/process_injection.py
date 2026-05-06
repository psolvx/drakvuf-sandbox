"""Detect process injection by correlating memory writes with execution."""

import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from intervaltree import IntervalTree

from ..expr import f
from ..models import Call, Confidence, MemoryAction, MemoryEvent, create_finding, FindingInstance
from ..registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@dataclass
class ThreadContext:
    addresses: List[int]  # list of potential execution addresses
    context_call: Call  # most recent context modification


@rule
class GenericProcessInjection(BaseRule):
    """Detects process injection by correlating memory writes with execution."""

    def __init__(self):
        super().__init__()
        # {target_pid: IntervalTree of (start, end, memory_event)}
        self.dirty_memory: Dict[int, IntervalTree] = {}
        # {target_tid: ThreadContext}
        self.thread_contexts: Dict[int, ThreadContext] = {}
        # Track reported injections: (pid, target_pid, exec_address)
        self.reported: Set[tuple[int, int, int]] = set()
        # Track window handles for tray window injection: {hwnd: Call}
        self.tray_windows: Dict[str, Call] = {}
        # Track reported window subclassing: (hwnd, new_proc)
        self.reported_windows: Set[tuple[str, int]] = set()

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
           f"Tracked dirty memory: PID {event.pid} -> PID {event.target_pid} "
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
                addresses=valid_addresses, context_call=call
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
                addresses=valid_addresses, context_call=call
            )
            logger.debug(
                f"Tracked Wow64Context set for TID {call.target_tid}: "
                f"[{', '.join(f'0x{a:x}' for a in valid_addresses)}]"
            )


    @on(Call, f.method == "NtResumeThread") 
    @on(Call, f.method == "NtAlertResumeThread")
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
            events.append(
                MemoryEvent(
                    action=MemoryAction.EXECUTE,
                    evtid=call.evtid,
                    timestamp=call.timestamp,
                    process_name=call.process_name,
                    base_address=addr,
                    pid=call.pid,
                    target_pid=call.target_pid,
                    target_tid=call.target_tid,
                    region_size=0,
                    caused_by=[context_call, call],
                )
            )
            logger.debug(
                f"Emitted EXECUTE event for TID {call.target_tid} resume at 0x{addr:x}"
            )

        return events if events else None

    @on(Call, f.method == "NtUserFindWindowEx")
    def track_tray_window(self, call: Call) -> None:
        """Track tray window handles for window subclassing injection."""
        hwnd = call.return_value
        class_name = call.args.get("ucClassName", "")

        if not hwnd or not class_name:
            return

        # Only track shell tray and notify windows
        if not any(pattern in class_name for pattern in ["Shell_TrayWnd", "TrayNotifyWnd"]):
            return

        logger.info(f"Tracked tray window: hwnd={hwnd}, class={class_name}")
        self.tray_windows[hwnd] = call

    @on(Call, f.method == "NtUserSetWindowLong")
    @on(Call, f.method == "NtUserSetWindowLongPtr")
    def detect_window_subclassing(self, call: Call) -> Optional[FindingInstance]:
        """Detect window subclassing by checking if new_proc points to dirty memory."""
        hwnd = call.args.get("hWnd", "")
        new_proc = call.args.get("dwNewLong", 0)

        if not hwnd or not new_proc:
            return None

        # Check if this is a tracked tray window
        #logger.info(f"checking {hwnd} in {self.tray_windows.keys()}")
        if hwnd not in self.tray_windows.keys():
            return None

        finding_key = (hwnd, new_proc)
        if finding_key in self.reported_windows:
            return None

        # Check if new_proc address is in any dirty memory
        for tree in self.dirty_memory.values():
            overlapping = tree.at(new_proc)
            if overlapping:
                interval = overlapping.pop()
                write_event: MemoryEvent = interval.data

                self.reported_windows.add(finding_key)

                # Build caused_by from the Call objects in the event chains
                caused_by: List[Call] = []
                caused_by.append(self.tray_windows[hwnd])
                caused_by.extend(c for c in write_event.caused_by if isinstance(c, Call))
                caused_by.append(call)

                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using window subclassing",
                    instance_description=f"Window Subclassing: NtUserSetWindowLong/Ptr called on tracked tray window with new_proc=0x{new_proc:x}, which points to memory written by {write_event.source_process.procname} -> {write_event.target_process.procname}",
                    confidence=Confidence.high,
                )

        return None

    @on(Call, f.method == "NtUserSetProp")
    def detect_propagate(self, call: Call) -> Optional[FindingInstance]:
        """Detect PROPagate injection by checking if property data points to dirty memory."""
        data = call.args.get("Data", 0)
        hwnd = call.args.get("hWnd", "")

        if not data:
            return None

        # Check if data address is in any dirty memory
        for tree in self.dirty_memory.values():
            overlapping = tree.at(data)
            if overlapping:
                interval = overlapping.pop()
                write_event: MemoryEvent = interval.data

                finding_key = ("propagate", hwnd, data)
                if finding_key in self.reported:
                    return None
                self.reported.add(finding_key)

                # Build caused_by from the Call objects in the event chains
                caused_by: List[Call] = []
                caused_by.extend(c for c in write_event.caused_by if isinstance(c, Call))
                caused_by.append(call)

                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using PROPagate (window property callback)",
                    instance_description=f"PROPagate: NtUserSetProp called with Data=0x{data:x}, which points to memory written by {write_event.source_process.procname} -> {write_event.target_process.procname}",
                    confidence=Confidence.high,
                )

        return None

    @on(MemoryEvent, f.action == MemoryAction.EXECUTE)
    def detect_execute(self, exec_event: MemoryEvent) -> Optional[FindingInstance]:
        """Check if exec address is in dirty memory."""
        target_pid = exec_event.target_pid
        if target_pid not in self.dirty_memory:
            return None

        tree = self.dirty_memory[target_pid]
        overlapping = tree.at(exec_event.base_address)

        if not overlapping:
            return None

        interval = overlapping.pop()
        write_event: MemoryEvent = interval.data

        finding_key = (write_event.pid, target_pid, exec_event.base_address)
        if finding_key in self.reported:
            return None
        self.reported.add(finding_key)

        # Build caused_by from the Call objects in the event chains
        caused_by: List[Call] = []
        caused_by.extend(c for c in write_event.caused_by if isinstance(c, Call))
        caused_by.extend(c for c in exec_event.caused_by if isinstance(c, Call))

        return create_finding(
            "Generic process injection",
            *caused_by,
            description="Process injection using memory write and execution",
            instance_description=f"Memory written at 0x{write_event.base_address:x}-0x{write_event.base_address + write_event.region_size:x} ({write_event.region_size} bytes) via {write_event.action.name}, then executed at 0x{exec_event.base_address:x} by {write_event.source_process.procname} -> {exec_event.target_process.procname}",
            confidence=Confidence.high,
        )

"""
TODO: svchost injecting into explorer during vhdx mounting, calling ntdll!RtlDispatchAPC
{"Plugin": "syscall", "TimeStamp": "1777565961.939447", "PID": 2264, "PPID": 632, "TID": 5724, "UserId": 0, "ProcessName": "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", "Method": "NtWriteVirtualMemory", "EventUID": "0x965f5", "Module": "nt", "vCPU": 1, "CR3": "0x2f91c002", "Syscall": 58, "NArgs": 5, "PreviousMode": "User", "FromModule": "\\Windows\\System32\\KernelBase.dll", "FromParentModule": null, "ReturnValue": "0x0", "Arguments": {"ProcessHandle": "0x328", "BaseAddress": "0x7df400500000", "Buffer": "0x206f64587d0", "BufferSize": "0xde6", "NumberOfBytesWritten": "0x4369b7f748"}, "Extra": {"ProcessHandle_PID": 4596, "*NumberOfBytesWritten": "0xde6"}}
{"Plugin": "syscall", "TimeStamp": "1777565961.950070", "PID": 2264, "PPID": 632, "TID": 5724, "UserId": 0, "ProcessName": "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", "Method": "NtQueueApcThreadEx2", "EventUID": "0x96702", "Module": "nt", "vCPU": 1, "CR3": "0x2f91c002", "Syscall": 359, "NArgs": 7, "PreviousMode": "User", "FromModule": "\\Windows\\System32\\KernelBase.dll", "FromParentModule": null, "ReturnValue": "0x0", "Arguments": {"ThreadHandle": "0x324", "ReserveHandle": "0x0", "ApcFlags": "0x0", "ApcRoutine": "0x7fffa974fb10", "ApcArgument1": "0x7fffa85489c0", "ApcArgument2": "0x7df400500000", "ApcArgument3": "0x0"}, "Extra": {"ThreadHandle_TID": 4732, "ThreadHandle_PID": 4596}} 
0s\\?\STORAGE#Volume#{9cb80c0b-0b23-11f1-98a0-00163e24faec}#0000000000010000#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}\\?\Volume{e875f864-0000-0000-0000-010000000000}\Documents2026NTFS{8E7BD593-6E6C-4C52-86A6-77175494DD8E}\MSVHDHBA\1&3030E83&0&01
"""
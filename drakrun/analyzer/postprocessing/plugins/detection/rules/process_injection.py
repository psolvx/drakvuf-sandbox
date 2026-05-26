"""Detect process injection by correlating memory writes with execution."""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from intervaltree import IntervalTree

from ..expr import f
from ..models import Call, Confidence, MemoryAction, MemoryEvent, create_finding, FindingInstance
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@dataclass
class MemoryRegion:
    """State of a memory region in a target process."""
    source_pid: int
    target_pid: int
    base_address: int
    end_address: int
    protection: int = 0
    allocated: bool = False
    written: bool = False
    alloc_event: Optional[MemoryEvent] = None
    write_events: List[MemoryEvent] = field(default_factory=list)
    protect_events: List[MemoryEvent] = field(default_factory=list)
    source_seqid: Optional[int] = None
    target_seqid: Optional[int] = None

    @property
    def is_executable(self) -> bool:
        """Check if current protection is executable."""
        if self.protection == 0:
            return True
        base = self.protection & 0xFF
        executable_protections = {0x10, 0x20, 0x40, 0x80}
        return base in executable_protections

@dataclass
class ThreadContext:
    addresses: List[int]  # list of potential execution addresses
    context_call: Call  # most recent context modification


# Global reference to the rule instance
process_injection_rule = None


@rule
class GenericProcessInjection(BaseRule):
    """Detects process injection by correlating memory writes with execution."""

    def __init__(self):
        super().__init__()
        # {target_seqid: IntervalTree of (start, end, MemoryRegion)}
        self.memory_regions: Dict[int, IntervalTree] = {}
        # {target_tid: ThreadContext}
        self.thread_contexts: Dict[int, ThreadContext] = {}
        # Track reported injections: (source_seqid, target_seqid, exec_address)
        self.reported: Set[tuple[int, int, int]] = set()
        # Track reported regions: (source_seqid, target_seqid, base_address)
        self.reported_regions: Set[tuple[int, int, int]] = set()
        # Track window handles for tray window injection: {hwnd: Call}
        self.tray_windows: Dict[str, Call] = {}
        # Track reported window subclassing: (hwnd, new_proc)
        self.reported_windows: Set[tuple[str, int]] = set()
        # Track reported propagate: ("propagate", hwnd, data)
        self.reported_propagate: Set[tuple[str, str, int]] = set()

        # Set global reference for access by other rules
        global process_injection_rule
        process_injection_rule = self

    def is_executable_protection(self, protection: int) -> bool:
        """Check if memory protection is executable.

        Windows memory protection constants:
        - PAGE_EXECUTE = 0x10
        - PAGE_EXECUTE_READ = 0x20
        - PAGE_EXECUTE_READWRITE = 0x40
        - PAGE_EXECUTE_WRITECOPY = 0x80
        These can have PAGE_GUARD (0x100), PAGE_NOCACHE (0x200), PAGE_WRITECOMBINE (0x400) added.

        Unknown protection (0) is treated as executable (conservative).
        """
        if protection == 0:
            return True

        # Remove modifiers and check if base protection is executable
        base = protection & 0xFF
        executable_protections = {0x10, 0x20, 0x40, 0x80}
        return base in executable_protections

    def _find_region_for_address(self, address: int, target_seqid: int) -> Optional[MemoryRegion]:
        """Find a memory region containing the given address.

        Used by execute detection and window-based injection to check if
        an address points to injected memory.
        """
        if target_seqid not in self.memory_regions:
            return None

        tree = self.memory_regions[target_seqid]
        overlapping = tree.at(address)

        if not overlapping:
            return None

        return overlapping.pop().data

    def _get_or_create_region(self, target_pid: int, target_seqid: int, base_address: int, region_size: int, source_pid: int, source_seqid: int) -> MemoryRegion:
        """Get existing MemoryRegion or create new one."""
        if target_seqid not in self.memory_regions:
            self.memory_regions[target_seqid] = IntervalTree()

        tree = self.memory_regions[target_seqid]
        overlapping = tree.overlap(base_address, base_address + region_size)

        # Merge with existing regions or create new one
        if overlapping:
            # Return the first overlapping region (simplification - should handle merging properly)
            return overlapping.pop().data
        else:
            # Create new region
            region = MemoryRegion(
                source_pid=source_pid,
                target_pid=target_pid,
                base_address=base_address,
                end_address=base_address + region_size,
                protection=0,
                source_seqid=source_seqid,
                target_seqid=target_seqid,
            )
            tree.addi(base_address, base_address + region_size, region)
            return region

    @on(MemoryEvent, f.action == MemoryAction.ALLOCATE)
    def track_memory_allocate(self, event: MemoryEvent) -> None:
        """Track cross-process memory allocations."""
        if event.region_size == 0:
            return

        region = self._get_or_create_region(
            event.target_pid,
            event.target_seqid,
            event.base_address,
            event.region_size,
            event.pid,
            event.seqid
        )

        region.allocated = True
        region.protection = event.protection
        region.alloc_event = event

        logger.debug(
            f"Tracked memory allocation: PID {event.pid} -> PID {event.target_pid} "
            f"at 0x{event.base_address:x}-0x{event.base_address + event.region_size:x} "
            f"({event.region_size} bytes, protection=0x{event.protection:x})"
        )

    @on(MemoryEvent, f.action == MemoryAction.WRITE)
    @on(MemoryEvent, f.action == MemoryAction.MAP)
    def track_memory_write(self, event: MemoryEvent) -> Optional[FindingInstance]:
        """Track cross-process memory writes in IntervalTree and detect alloc+write."""
        if event.region_size == 0:
            return None

        region = self._get_or_create_region(
            event.target_pid,
            event.target_seqid,
            event.base_address,
            event.region_size,
            event.pid,
            event.seqid,
        )
        region.protection = event.protection
        region.written = True
        region.write_events.append(event)

        # Check for symbol overwrites (DLL hooking)
        if event.symbols:
            for symbol in event.symbols:
                symbol_key = (event.target_seqid, symbol["dll_name"], symbol["func_name"])
                if symbol_key not in self.reported_regions:
                    self.reported_regions.add(symbol_key)

                    source_proc = event.source_process
                    target_proc = event.target_process
                    source_name = source_proc.procname if source_proc else "unknown"
                    target_name = target_proc.procname if target_proc else "unknown"

                    return create_finding(
                        "DLL symbol overwrite",
                        event,
                        description="Memory write overwrites known DLL function - possible hooking or code injection",
                        instance_description=(
                            f"Write at 0x{event.base_address:x} overwrites "
                            f"{symbol['dll_name']}!{symbol['func_name']} at 0x{symbol['address']:x} "
                            f"by {source_name} -> {target_name}"
                        ),
                        confidence=Confidence.high,
                    )

        target_pid = event.target_pid
        target_seqid = event.target_seqid

        # Check if this write overlaps with any allocated regions
        if target_seqid in self.memory_regions:
            tree = self.memory_regions[target_seqid]
            overlapping = tree.overlap(
                event.base_address,
                event.base_address + event.region_size
            )

            if overlapping:
                for interval in overlapping:
                    region = interval.data

                    # Only interested if this region was allocated
                    if not region.allocated:
                        continue

                    # Mark as written
                    if not region.written:
                        region.written = True
                        region.write_events.append(event)
                        logger.debug(f"Marked region as written: 0x{region.base_address:x} (protection=0x{region.protection:x})")

                    # Only create finding if region is executable
                    if region.is_executable:
                        region_key = (region.source_seqid, target_seqid, region.base_address)
                        if region_key in self.reported_regions:
                            logger.debug(f"Skipping duplicate alloc+write for region 0x{region.base_address:x}")
                            continue

                        self.reported_regions.add(region_key)

                        # Build caused_by (MemoryEvents have their own caused_by)
                        caused_by: List = []
                        if region.alloc_event:
                            caused_by.append(region.alloc_event)
                        caused_by.append(event)

                        source_proc = region.alloc_event.source_process if region.alloc_event else None
                        target_proc = region.alloc_event.target_process if region.alloc_event else None
                        source_name = source_proc.procname if source_proc else "unknown"
                        target_name = target_proc.procname if target_proc else "unknown"

                        return create_finding(
                            "Generic process injection",
                            *caused_by,
                            description="Process injection using memory allocation and write",
                            instance_description=f"Executable memory allocated at 0x{region.base_address:x} (protection=0x{region.protection:x}), then written at 0x{event.base_address:x} by {source_name} -> {target_name}",
                            confidence=Confidence.medium,
                        )
                    else:
                        # Check if protection is unknown (0)
                        if region.protection == 0:
                            # Unknown protection - create low-confidence finding
                            region_key = (region.source_seqid, target_seqid, region.base_address)
                            if region_key in self.reported_regions:
                                logger.debug(f"Skipping duplicate alloc+write for region 0x{region.base_address:x}")
                                continue

                            self.reported_regions.add(region_key)

                            # Build caused_by (MemoryEvents have their own caused_by)
                            caused_by: List = []
                            if region.alloc_event:
                                caused_by.append(region.alloc_event)
                            caused_by.append(event)

                            source_proc = region.alloc_event.source_process if region.alloc_event else None
                            target_proc = region.alloc_event.target_process if region.alloc_event else None
                            source_name = source_proc.procname if source_proc else "unknown"
                            target_name = target_proc.procname if target_proc else "unknown"

                            return create_finding(
                                "Generic process injection",
                                *caused_by,
                                description="Process injection using memory allocation and write",
                                instance_description=f"Memory allocated at 0x{region.base_address:x} (protection=unknown), then written at 0x{event.base_address:x} by {source_name} -> {target_name}",
                                confidence=Confidence.low,
                            )
                        else:
                            logger.debug(f"Write to non-executable region: 0x{region.base_address:x} (protection=0x{region.protection:x})")

        return None

    @on(MemoryEvent, f.action == MemoryAction.PROTECT)
    def track_protection_change(self, event: MemoryEvent) -> Optional[FindingInstance]:
        """Track protection changes and detect alloc+write+protect, alloc+protect, write+protect patterns."""
        target_pid = event.target_pid
        target_seqid = event.target_seqid

        # Only interested if protection changed to executable
        if not self.is_executable_protection(event.protection):
            return None

        # Check if this protection change affects any regions
        if target_seqid not in self.memory_regions:
            self.memory_regions[target_seqid] = IntervalTree()

        tree = self.memory_regions[target_seqid]
        overlapping = tree.overlap(
            event.base_address,
            event.base_address + event.region_size
        )

        if overlapping:
            # Region exists - update it
            for interval in overlapping:
                region = interval.data

                # Update region protection
                old_protection = region.protection
                region.protection = event.protection
                region.protect_events.append(event)

                # Detect alloc+write+protect (highest confidence)
                if region.allocated and region.written:
                    region_key = (region.source_seqid, target_seqid, region.base_address)
                    protect_key = ("protect", region_key, event.base_address)

                    if protect_key in self.reported_regions:
                        continue

                    self.reported_regions.add(protect_key)

                    # Build caused_by (MemoryEvents have their own caused_by)
                    caused_by: List = []
                    if region.alloc_event:
                        caused_by.append(region.alloc_event)
                    caused_by.extend(region.write_events)
                    caused_by.append(event)

                    source_proc = region.alloc_event.source_process if region.alloc_event else None
                    target_proc = region.alloc_event.target_process if region.alloc_event else None
                    source_name = source_proc.procname if source_proc else "unknown"
                    target_name = target_proc.procname if target_proc else "unknown"

                    return create_finding(
                        "Generic process injection",
                        *caused_by,
                        description="Process injection using memory allocation, write and protection change to executable",
                        instance_description=f"Memory allocated at 0x{region.base_address:x} (protection=0x{old_protection:x}), written, then protection changed to executable (0x{event.protection:x}) by {source_name} -> {target_name}",
                        confidence=Confidence.high,
                    )

                # Detect alloc+protect (no write) - low confidence
                elif region.allocated and not region.written:
                    region_key = (region.source_seqid, target_seqid, region.base_address)
                    protect_key = ("alloc_protect", region_key, event.base_address)

                    if protect_key in self.reported_regions:
                        continue

                    self.reported_regions.add(protect_key)

                    # Build caused_by (MemoryEvents have their own caused_by)
                    caused_by: List = []
                    if region.alloc_event:
                        caused_by.append(region.alloc_event)
                    caused_by.append(event)

                    source_proc = region.alloc_event.source_process if region.alloc_event else None
                    target_proc = region.alloc_event.target_process if region.alloc_event else None
                    source_name = source_proc.procname if source_proc else "unknown"
                    target_name = target_proc.procname if target_proc else "unknown"

                    return create_finding(
                        "Generic process injection",
                        *caused_by,
                        description="Process injection using memory allocation and protection change",
                        instance_description=f"Memory allocated at 0x{region.base_address:x}, protection changed to executable (0x{event.protection:x}) - no write detected by {source_name} -> {target_name}",
                        confidence=Confidence.low,
                    )

                # Detect write+protect (no alloc) - low confidence
                elif region.written and not region.allocated:
                    region_key = (region.source_seqid, target_seqid, region.base_address)
                    protect_key = ("write_protect", region_key, event.base_address)

                    if protect_key in self.reported_regions:
                        continue

                    self.reported_regions.add(protect_key)

                    # Build caused_by (MemoryEvents have their own caused_by)
                    caused_by: List = region.write_events.copy()
                    caused_by.append(event)

                    # Get process names from write events
                    source_proc = region.write_events[0].source_process if region.write_events else None
                    target_proc = region.write_events[0].target_process if region.write_events else None
                    source_name = source_proc.procname if source_proc else "unknown"
                    target_name = target_proc.procname if target_proc else "unknown"

                    return create_finding(
                        "Generic process injection",
                        *caused_by,
                        description="Process injection using memory write and protection change",
                        instance_description=f"Memory written, then protection changed to executable (0x{event.protection:x}) by {source_name} -> {target_name}",
                        confidence=Confidence.low,
                    )
        else:
            # No region exists yet - create one to track for potential future execute
            # This handles protect+exec and protect+queue_apc patterns
            region = MemoryRegion(
                source_pid=event.pid,  # Use the actual source process PID
                target_pid=target_pid,
                base_address=event.base_address,
                end_address=event.base_address + event.region_size,
                protection=event.protection,
                source_seqid=event.seqid,  # Use the actual source process seqid
                target_seqid=target_seqid,
            )
            region.protect_events.append(event)
            tree.addi(event.base_address, event.base_address + event.region_size, region)

            logger.info(f"Created protection-only region at 0x{event.base_address:x} for future execute detection")

        return None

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
            wow64_ctx.get("eip", 0),
            wow64_ctx.get("eax", 0),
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
    def detect_window_subclassing(self, call: Call) -> Optional[MemoryEvent]:
        """Emit EXECUTE event if new_proc points to tracked memory region."""
        hwnd = call.args.get("hWnd", "")
        new_proc = call.args.get("dwNewLong", 0)

        if not hwnd or not new_proc:
            return None

        # Check if this is a tracked tray window
        if hwnd not in self.tray_windows.keys():
            return None

        finding_key = (hwnd, new_proc)
        if finding_key in self.reported_windows:
            return None

        # Check all target seqids for a region containing new_proc
        for target_seqid in self.memory_regions.keys():
            region = self._find_region_for_address(new_proc, target_seqid)

            if not region:
                continue

            self.reported_windows.add(finding_key)

            # Emit EXECUTE event with seqid from the region
            return MemoryEvent.from_call(
                call,
                action=MemoryAction.EXECUTE,
                base_address=new_proc,
                seqid=region.source_seqid,
                target_seqid=region.target_seqid,
                caused_by=[self.tray_windows[hwnd], call],
            )

        return None

    @on(Call, f.method == "NtUserSetProp")
    def detect_propagate(self, call: Call) -> Optional[MemoryEvent]:
        """Emit EXECUTE event if property data points to tracked memory region."""
        data = call.args.get("Data", 0)
        hwnd = call.args.get("hWnd", "")

        if not data:
            return None

        finding_key = ("propagate", str(hwnd), data)
        if finding_key in self.reported_propagate:
            return None

        # Check all target seqids for a region containing data address
        for target_seqid in self.memory_regions.keys():
            region = self._find_region_for_address(data, target_seqid)

            if not region:
                continue

            self.reported_propagate.add(finding_key)
            logger.info(f"Reporting NtUserSetProp {hex(data)}")
            # Emit EXECUTE event with seqid from the region
            return MemoryEvent.from_call(
                call,
                action=MemoryAction.EXECUTE,
                base_address=data,
                target_seqid=region.target_seqid,
                caused_by=[call],
            )

        return None

    @on(MemoryEvent, f.action == MemoryAction.EXECUTE)
    def detect_execute(self, exec_event: MemoryEvent) -> Optional[FindingInstance]:
        """Check if exec address is in allocated/written memory regions."""
        logger.info(f"execute method {exec_event.caused_by[0].method} at {hex(exec_event.base_address)}")
        target_seqid = exec_event.target_seqid
        region = self._find_region_for_address(exec_event.base_address, target_seqid)
        logger.info(f"region {region}")
        if not region:
            return None

        # Check if this execution was already reported
        finding_key = (region.source_seqid, target_seqid, exec_event.base_address)
        if finding_key in self.reported:
            return None
        self.reported.add(finding_key)

        # Build caused_by - include MemoryEvents and Calls (will be flattened before serialization)
        caused_by: List = list([exec_event])  # Include Calls from exec_event
        if region.alloc_event:
            caused_by.append(region.alloc_event)
        caused_by.extend(region.write_events)
        caused_by.extend(region.protect_events)

        logger.info(f"classifying")

        # Classify based on region state
        if region.allocated and region.written:
            # Alloc+write+exec (highest confidence)
            source_proc = region.alloc_event.source_process
            target_proc = region.alloc_event.target_process
            source_name = source_proc.procname if source_proc else "unknown"
            target_name = target_proc.procname if target_proc else "unknown"

            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory allocation, write and execution",
                instance_description=f"Memory allocated at 0x{region.base_address:x} (protection=0x{region.protection:x}), written, then executed at 0x{exec_event.base_address:x} by {source_name} -> {target_name}",
                confidence=Confidence.high,
            )
        elif region.written and not region.allocated:
            # Write+protect+exec (high confidence - classic injection without explicit allocation)
            source_proc = region.write_events[0].source_process if region.write_events else None
            target_proc = region.write_events[0].target_process if region.write_events else None
            source_name = source_proc.procname if source_proc else "unknown"
            target_name = target_proc.procname if target_proc else "unknown"

            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory write, protection change and execution",
                instance_description=f"Memory written at 0x{region.base_address:x}, protection changed to executable (0x{region.protection:x}), then executed at 0x{exec_event.base_address:x} by {source_name} -> {target_name}",
                confidence=Confidence.high,
            )
        elif region.allocated:
            # Alloc+exec (medium confidence)
            source_proc = region.alloc_event.source_process
            target_proc = region.alloc_event.target_process
            source_name = source_proc.procname if source_proc else "unknown"
            target_name = target_proc.procname if target_proc else "unknown"

            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory allocation and execution",
                instance_description=f"Memory allocated at 0x{region.base_address:x} (protection=0x{region.protection:x}), then executed at 0x{exec_event.base_address:x} by {source_name} -> {target_name}",
                confidence=Confidence.medium,
            )

        # Check for protect+exec (no alloc/write) - low confidence
        if region.protect_events and not region.allocated and not region.written:
            source_proc = region.protect_events[0].source_process if region.protect_events else None
            target_proc = region.protect_events[0].target_process if region.protect_events else None
            source_name = source_proc.procname if source_proc else "unknown"
            target_name = target_proc.procname if target_proc else "unknown"

            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using protection change and execution",
                instance_description=f"Memory protection changed, then executed at 0x{exec_event.base_address:x} by {source_name} -> {target_name}",
                confidence=Confidence.low,
            )

        return None

"""
TODO: svchost injecting into explorer during vhdx mounting, calling ntdll!RtlDispatchAPC
{"Plugin": "syscall", "TimeStamp": "1777565961.939447", "PID": 2264, "PPID": 632, "TID": 5724, "UserId": 0, "ProcessName": "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", "Method": "NtWriteVirtualMemory", "EventUID": "0x965f5", "Module": "nt", "vCPU": 1, "CR3": "0x2f91c002", "Syscall": 58, "NArgs": 5, "PreviousMode": "User", "FromModule": "\\Windows\\System32\\KernelBase.dll", "FromParentModule": null, "ReturnValue": "0x0", "Arguments": {"ProcessHandle": "0x328", "BaseAddress": "0x7df400500000", "Buffer": "0x206f64587d0", "BufferSize": "0xde6", "NumberOfBytesWritten": "0x4369b7f748"}, "Extra": {"ProcessHandle_PID": 4596, "*NumberOfBytesWritten": "0xde6"}}
{"Plugin": "syscall", "TimeStamp": "1777565961.950070", "PID": 2264, "PPID": 632, "TID": 5724, "UserId": 0, "ProcessName": "\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe", "Method": "NtQueueApcThreadEx2", "EventUID": "0x96702", "Module": "nt", "vCPU": 1, "CR3": "0x2f91c002", "Syscall": 359, "NArgs": 7, "PreviousMode": "User", "FromModule": "\\Windows\\System32\\KernelBase.dll", "FromParentModule": null, "ReturnValue": "0x0", "Arguments": {"ThreadHandle": "0x324", "ReserveHandle": "0x0", "ApcFlags": "0x0", "ApcRoutine": "0x7fffa974fb10", "ApcArgument1": "0x7fffa85489c0", "ApcArgument2": "0x7df400500000", "ApcArgument3": "0x0"}, "Extra": {"ThreadHandle_TID": 4732, "ThreadHandle_PID": 4596}} 
0s\\?\STORAGE#Volume#{9cb80c0b-0b23-11f1-98a0-00163e24faec}#0000000000010000#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}\\?\Volume{e875f864-0000-0000-0000-010000000000}\Documents2026NTFS{8E7BD593-6E6C-4C52-86A6-77175494DD8E}\MSVHDHBA\1&3030E83&0&01
"""
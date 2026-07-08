"""Detect process injection by correlating memory writes with execution."""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any

from intervaltree import IntervalTree

from ..expr import f
from ..models import Call, Confidence, MemoryAction, MemoryEvent, create_finding, FindingInstance
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@dataclass
class ThreadContext:
    addresses: List[int]
    context_call: Call


@dataclass
class MemoryInterval:
    """Base class for memory intervals with event tracking."""
    events: List[MemoryEvent] = field(default_factory=list)
    source_seqid: Optional[int] = None
    target_seqid: Optional[int] = None


@dataclass
class AllocInterval(MemoryInterval):
    """Tracks memory allocations."""


@dataclass
class WriteInterval(MemoryInterval):
    """Tracks memory writes."""


@dataclass
class ProtectInterval(MemoryInterval):
    """Tracks memory protection changes."""
    protection: int = 0


# Global reference to the rule instance
process_injection_rule = None


@rule
class GenericProcessInjection(BaseRule):
    """Detects process injection by correlating memory writes with execution."""

    def __init__(self):
        super().__init__()
        # Separate trees per operation type: {target_seqid: IntervalTree}
        self.alloc_regions: Dict[int, IntervalTree] = {}
        self.write_regions: Dict[int, IntervalTree] = {}
        self.protect_regions: Dict[int, IntervalTree] = {}
        # {target_tid: ThreadContext}
        self.thread_contexts: Dict[int, ThreadContext] = {}
        # Track reported injections: (source_seqid, target_seqid, exec_address)
        self.reported: Set[tuple[int, int, int]] = set()
        # Track reported patterns: use tuple keys for different pattern types
        self.reported_patterns: Set[tuple] = set()
        # Track window handles for tray window injection: {hwnd: Call}
        self.tray_windows: Dict[str, Call] = {}
        # Track reported window subclassing: (hwnd, new_proc)
        self.reported_windows: Set[tuple[str, int]] = set()
        # Track reported propagate: ("propagate", hwnd, data)
        self.reported_propagate: Set[tuple[str, str, int]] = set()
        # Track reported symbol overwrites: {(target_seqid, dll_name, func_name)}
        self.reported_symbols: Set[tuple] = set()

        # Set global reference for access by other rules
        global process_injection_rule
        process_injection_rule = self

    def _get_tree(self, trees: Dict[int, IntervalTree], seqid: int) -> IntervalTree:
        """Get or create an IntervalTree for the given seqid."""
        if seqid not in trees:
            trees[seqid] = IntervalTree()
        return trees[seqid]

    def _add_to_tree(self, trees: Dict[int, IntervalTree], seqid: int,
                     base: int, end: int, interval: MemoryInterval) -> None:
        """Add an interval to a tree, merging only with same-source intervals."""
        tree = self._get_tree(trees, seqid)
        overlapping = [iv for iv in tree.overlap(base, end)
                       if iv.data.source_seqid == interval.source_seqid]

        if overlapping:
            # Merge with same-source intervals only
            merged_start = min(base, min(iv.begin for iv in overlapping))
            merged_end = max(end, max(iv.end for iv in overlapping))
            all_events: List[MemoryEvent] = list(interval.events)

            for iv in overlapping:
                all_events.extend(iv.data.events)
                tree.remove(iv)

            interval.events = all_events
            tree.addi(merged_start, merged_end, interval)
        else:
            tree.addi(base, end, interval)

    def _find_in_tree(self, trees: Dict[int, IntervalTree],
                      seqid: int, address: int) -> Optional[MemoryInterval]:
        """Find an interval containing the given address."""
        if seqid not in trees:
            return None

        tree = trees[seqid]
        overlapping = tree.at(address)

        if not overlapping:
            return None

        return overlapping.pop().data

    def _find_any_in_range(self, trees: Dict[int, IntervalTree],
                          seqid: int, start: int, end: int) -> Optional[MemoryInterval]:
        """Find any interval overlapping the given range."""
        if seqid not in trees:
            return None

        tree = trees[seqid]
        overlapping = tree.overlap(start, end)

        if not overlapping:
            return None

        # Return first matching interval
        return overlapping.pop().data

    def _get_memory_state(self, target_seqid: int, address: int) -> Dict[str, Any]:
        """Query all trees and return combined memory state at an address."""
        return {
            'alloc': self._find_in_tree(self.alloc_regions, target_seqid, address),
            'write': self._find_in_tree(self.write_regions, target_seqid, address),
            'protect': self._find_in_tree(self.protect_regions, target_seqid, address),
        }

    def _get_memory_state_in_range(self, target_seqid: int, start: int, end: int) -> Dict[str, Any]:
        """Query all trees and return combined memory state across a range."""
        return {
            'alloc': self._find_any_in_range(self.alloc_regions, target_seqid, start, end),
            'write': self._find_any_in_range(self.write_regions, target_seqid, start, end),
            'protect': self._find_any_in_range(self.protect_regions, target_seqid, start, end),
        }

    def _get_protection(self, target_seqid: int, address: int) -> int:
        """Get the protection for an address from protect tree only."""
        protect = self._find_in_tree(self.protect_regions, target_seqid, address)
        if protect and isinstance(protect, ProtectInterval):
            return protect.protection
        return 0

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

    @on(MemoryEvent, f.action == MemoryAction.ALLOCATE)
    def track_memory_allocate(self, event: MemoryEvent) -> None:
        """Track cross-process memory allocations."""
        if event.region_size == 0:
            return

        # Add to alloc tree
        alloc_interval = AllocInterval(
            events=[event],
            source_seqid=event.seqid,
            target_seqid=event.target_seqid,
        )
        self._add_to_tree(
            self.alloc_regions,
            event.target_seqid,
            event.base_address,
            event.base_address + event.region_size,
            alloc_interval
        )

        # Also add to protect tree with the allocation's protection
        protect_interval = ProtectInterval(
            events=[event],
            source_seqid=event.seqid,
            target_seqid=event.target_seqid,
            protection=event.protection,
        )
        self._add_to_tree(
            self.protect_regions,
            event.target_seqid,
            event.base_address,
            event.base_address + event.region_size,
            protect_interval
        )

        logger.debug(
            f"Tracked memory allocation: PID {event.pid} -> PID {event.target_pid} "
            f"at 0x{event.base_address:x}-0x{event.base_address + event.region_size:x} "
            f"({event.region_size} bytes, protection=0x{event.protection:x})"
        )

    @on(MemoryEvent, f.action == MemoryAction.WRITE)
    @on(MemoryEvent, f.action == MemoryAction.MAP)
    def track_memory_write(self, event: MemoryEvent) -> Optional[FindingInstance]:
        """Track cross-process memory writes and detect alloc+write.

        MAP events are added to both write and protect trees but don't trigger findings.
        """
        if event.region_size == 0:
            return None

        is_map = event.action == MemoryAction.MAP

        # Add to write tree
        write_interval = WriteInterval(
            events=[event],
            source_seqid=event.seqid,
            target_seqid=event.target_seqid,
        )
        self._add_to_tree(
            self.write_regions,
            event.target_seqid,
            event.base_address,
            event.base_address + event.region_size,
            write_interval
        )

        # MAP also adds to protect tree
        if is_map:
            protect_interval = ProtectInterval(
                events=[event],
                source_seqid=event.seqid,
                target_seqid=event.target_seqid,
                protection=event.protection,
            )
            self._add_to_tree(
                self.protect_regions,
                event.target_seqid,
                event.base_address,
                event.base_address + event.region_size,
                protect_interval
            )
            logger.debug(f"Tracked MAP to both write and protect trees")
            return None  # MAP doesn't trigger findings

        # Check for symbol overwrites (DLL hooking)
        if event.symbols:
            for symbol in event.symbols:
                symbol_key = (event.target_seqid, symbol["dll_name"], symbol["func_name"])
                if symbol_key not in self.reported_symbols:
                    self.reported_symbols.add(symbol_key)

                    source_proc = event.source_process
                    target_proc = event.target_process
                    source_name = source_proc.procname if source_proc else "unknown"
                    target_name = target_proc.procname if target_proc else "unknown"

                    return create_finding(
                        "DLL symbol overwrite",
                        event,
                        description="Memory write overwrites known DLL function - possible hooking or code injection",
                        instance_description=(
                            f"Write at 0x{event.base_address:x} (size={event.region_size}) overwrites "
                            f"{symbol['dll_name']}!{symbol['func_name']} at 0x{symbol['address']:x} "
                            f"by {source_name} -> {target_name}"
                        ),
                        confidence=Confidence.high,
                    )

        target_seqid = event.target_seqid

        # Check for alloc + write patterns
        state = self._get_memory_state(target_seqid, event.base_address)

        if state['alloc']:
            # Found an allocation covering this write address
            alloc_interval = state['alloc']
            # Use the allocation's base address for deduplication, not the write address
            alloc_base = None
            alloc_end = None
            alloc_event = None
            if alloc_interval.events:
                alloc_event = alloc_interval.events[0]
                alloc_base = getattr(alloc_event, 'base_address', None)
                alloc_size = getattr(alloc_event, 'region_size', 0)
                alloc_end = alloc_base + alloc_size if alloc_base and alloc_size else None

            if alloc_base is None or alloc_end is None:
                return None

            # Use allocation base for deduplication - groups all writes to same allocation
            pattern_key = ("alloc_write", event.seqid, target_seqid, alloc_base)
            if pattern_key in self.reported_patterns:
                return None

            protection = self._get_protection(target_seqid, event.base_address)

            # Only report if executable protection or unknown protection
            if not (self.is_executable_protection(protection) or protection == 0):
                return None

            self.reported_patterns.add(pattern_key)

            caused_by: List = []
            if alloc_event:
                caused_by.append(alloc_event)

            # Get ALL write intervals that overlap with the allocation range
            write_tree = self._get_tree(self.write_regions, target_seqid)
            all_write_intervals = write_tree.overlap(alloc_base, alloc_end)

            # Collect all write events from all overlapping write intervals with same source
            all_write_events = []
            for iv in all_write_intervals:
                if iv.data.source_seqid == event.seqid:
                    all_write_events.extend(iv.data.events)

            caused_by.extend(all_write_events)

            source_proc = event.source_process
            target_proc = event.target_process
            source_name = source_proc.procname if source_proc else "unknown"
            target_name = target_proc.procname if target_proc else "unknown"

            # Calculate total written size and count from all write events
            write_sizes = [getattr(e, 'region_size', 0) for e in all_write_events if hasattr(e, 'region_size')]
            total_written = sum(write_sizes)
            write_count = len(all_write_events)

            if self.is_executable_protection(protection):
                # Executable protection - high confidence
                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using memory allocation and write",
                    instance_description=f"Memory at 0x{alloc_base:x} allocated, then written {write_count} time(s) (total={total_written} bytes, protection=0x{protection:x}) by {source_name} -> {target_name}",
                    confidence=Confidence.medium,
                )
            elif protection == 0:
                # Unknown protection - low confidence
                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using memory allocation and write",
                    instance_description=f"Memory at 0x{alloc_base:x} allocated, then written {write_count} time(s) (total={total_written} bytes, protection=unknown) by {source_name} -> {target_name}",
                    confidence=Confidence.low,
                )

        return None

    @on(MemoryEvent, f.action == MemoryAction.PROTECT)
    def track_protection_change(self, event: MemoryEvent) -> Optional[FindingInstance]:
        """Track protection changes and detect alloc+write+protect, alloc+protect, write+protect patterns."""
        target_seqid = event.target_seqid

        # Add to protect tree
        protect_interval = ProtectInterval(
            events=[event],
            source_seqid=event.seqid,
            target_seqid=target_seqid,
            protection=event.protection,
        )
        self._add_to_tree(
            self.protect_regions,
            target_seqid,
            event.base_address,
            event.base_address + event.region_size,
            protect_interval
        )

        # Only interested if protection changed to executable
        if not self.is_executable_protection(event.protection):
            return None

        # Get state at event address to find allocation
        state = self._get_memory_state(target_seqid, event.base_address)

        # If we have an allocation, check for writes anywhere in the allocation range
        alloc_base = event.base_address
        alloc_end = event.base_address + event.region_size
        if state['alloc'] and state['alloc'].events:
            alloc_event = state['alloc'].events[0]
            alloc_base = getattr(alloc_event, 'base_address', event.base_address)
            alloc_size = getattr(alloc_event, 'region_size', event.region_size)
            alloc_end = alloc_base + alloc_size
            # Re-query state across entire allocation range to find writes anywhere
            state = self._get_memory_state_in_range(target_seqid, alloc_base, alloc_end)

        source_proc = event.source_process
        target_proc = event.target_process
        source_name = source_proc.procname if source_proc else "unknown"
        target_name = target_proc.procname if target_proc else "unknown"

        # Detect alloc + write + protect (highest confidence)
        if state['alloc'] and state['write']:
            pattern_key = ("alloc_write_protect", event.seqid, target_seqid, alloc_base)
            if pattern_key not in self.reported_patterns:
                self.reported_patterns.add(pattern_key)

                caused_by: List = []
                if state['alloc'].events:
                    caused_by.append(state['alloc'].events[0])
                caused_by.extend(state['write'].events)
                caused_by.append(event)

                # Calculate region size from events
                region_size = event.region_size
                for e in state['write'].events:
                    if hasattr(e, 'region_size'):
                        region_size = max(region_size, e.region_size)

                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using memory allocation, write and protection change to executable",
                    instance_description=f"Memory at 0x{alloc_base:x} (size={region_size}) allocated, written, then protection changed to executable (0x{event.protection:x}) by {source_name} -> {target_name}",
                    confidence=Confidence.high,
                )

        # Detect alloc + protect (no write) - low confidence
        elif state['alloc'] and not state['write']:
            pattern_key = ("alloc_protect", event.seqid, target_seqid, alloc_base)
            if pattern_key not in self.reported_patterns:
                self.reported_patterns.add(pattern_key)

                caused_by: List = []
                if state['alloc'].events:
                    caused_by.append(state['alloc'].events[0])
                caused_by.append(event)

                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using memory allocation and protection change",
                    instance_description=f"Memory at 0x{alloc_base:x} (size={event.region_size}) allocated, protection changed to executable (0x{event.protection:x}) - no write detected by {source_name} -> {target_name}",
                    confidence=Confidence.low,
                )

        # Detect write + protect (no alloc) - low confidence
        elif state['write'] and not state['alloc']:
            pattern_key = ("write_protect", event.seqid, target_seqid, alloc_base)
            if pattern_key not in self.reported_patterns:
                self.reported_patterns.add(pattern_key)

                caused_by: List = list(state['write'].events)
                caused_by.append(event)

                # Calculate region size from events
                region_size = event.region_size
                for e in state['write'].events:
                    if hasattr(e, 'region_size'):
                        region_size = max(region_size, e.region_size)

                return create_finding(
                    "Generic process injection",
                    *caused_by,
                    description="Process injection using memory write and protection change",
                    instance_description=f"Memory at 0x{event.base_address:x} (size={region_size}) written, protection changed to executable (0x{event.protection:x}) by {source_name} -> {target_name}",
                    confidence=Confidence.low,
                )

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
        for target_seqid in self.write_regions.keys():
            state = self._get_memory_state(target_seqid, new_proc)

            if not state['alloc'] and not state['write']:
                continue

            self.reported_windows.add(finding_key)

            # Get source seqid from whichever has events
            source_seqid = None
            if state['alloc'] and state['alloc'].source_seqid:
                source_seqid = state['alloc'].source_seqid
            elif state['write'] and state['write'].source_seqid:
                source_seqid = state['write'].source_seqid

            # Emit EXECUTE event with seqid from the region
            return MemoryEvent.from_call(
                call,
                action=MemoryAction.EXECUTE,
                base_address=new_proc,
                seqid=source_seqid,
                target_seqid=target_seqid,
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
        for target_seqid in self.write_regions.keys():
            state = self._get_memory_state(target_seqid, data)

            if not state['alloc'] and not state['write']:
                continue

            self.reported_propagate.add(finding_key)
            logger.info(f"Reporting NtUserSetProp {hex(data)}")
            # Emit EXECUTE event with seqid from the region
            return MemoryEvent.from_call(
                call,
                action=MemoryAction.EXECUTE,
                base_address=data,
                target_seqid=target_seqid,
                caused_by=[call],
            )

        return None

    @on(MemoryEvent, f.action == MemoryAction.EXECUTE)
    def detect_execute(self, exec_event: MemoryEvent) -> Optional[FindingInstance]:
        """Check if exec address is in allocated/written memory regions."""
        logger.info(f"execute method {exec_event.caused_by[0].method} at {hex(exec_event.base_address)}")
        target_seqid = exec_event.target_seqid
        state = self._get_memory_state(target_seqid, exec_event.base_address)

        logger.info(f"state alloc={bool(state['alloc'])} write={bool(state['write'])} protect={bool(state['protect'])}")

        if not state['alloc'] and not state['write']:
            return None

        # Get source info
        if state['alloc'] and state['alloc'].source_seqid:
            source_seqid = state['alloc'].source_seqid
        elif state['write'] and state['write'].source_seqid:
            source_seqid = state['write'].source_seqid
        else:
            source_seqid = None

        # Check if this execution was already reported
        finding_key = (source_seqid, target_seqid, exec_event.base_address) if source_seqid else None
        if finding_key and finding_key in self.reported:
            return None
        if finding_key:
            self.reported.add(finding_key)

        # Build caused_by
        caused_by: List = [exec_event]
        if state['alloc'] and state['alloc'].events:
            caused_by.extend(state['alloc'].events)
        if state['write'] and state['write'].events:
            caused_by.extend(state['write'].events)
        if state['protect'] and state['protect'].events:
            caused_by.extend(state['protect'].events)

        protection = self._get_protection(target_seqid, exec_event.base_address)

        logger.info(f"classifying: protection={protection}")

        # Get process names
        source_proc = None
        target_proc = None

        if state['alloc'] and state['alloc'].events:
            source_proc = state['alloc'].events[0].source_process
            target_proc = state['alloc'].events[0].target_process
        elif state['write'] and state['write'].events:
            source_proc = state['write'].events[0].source_process
            target_proc = state['write'].events[0].target_process

        source_name = source_proc.procname if source_proc else "unknown"
        target_name = target_proc.procname if target_proc else "unknown"

        # Get region size from events
        region_size = 0
        for e in caused_by:
            if hasattr(e, 'region_size') and e.region_size:
                region_size = max(region_size, e.region_size)

        # Classify based on memory state (if we're executing, it's executable!)
        if state['alloc'] and state['write']:
            # Alloc + write + exec (highest confidence)
            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory allocation, write and execution",
                instance_description=f"Memory at 0x{exec_event.base_address:x} (size={region_size}, protection=0x{protection:x}) allocated, written, then executed by {source_name} -> {target_name}",
                confidence=Confidence.high,
            )
        elif state['write'] and not state['alloc']:
            # Write/MAP + exec (no alloc) - this includes MAP+EXECUTE
            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory write/map and execution",
                instance_description=f"Memory at 0x{exec_event.base_address:x} (size={region_size}, protection=0x{protection:x}) written/mapped, then executed by {source_name} -> {target_name}",
                confidence=Confidence.high,
            )
        elif state['alloc']:
            # Alloc + exec (medium confidence)
            return create_finding(
                "Generic process injection",
                *caused_by,
                description="Process injection using memory allocation and execution",
                instance_description=f"Memory at 0x{exec_event.base_address:x} (size={region_size}, protection=0x{protection:x}) allocated, then executed by {source_name} -> {target_name}",
                confidence=Confidence.medium,
            )

        return None

"""Track DLL loaded events and provide symbol resolution for execution addresses."""

import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from ..models import DllLoadedEvent, Confidence, create_finding
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)

# Global reference to the symbol tracker instance
symbol_tracker: Optional["SymbolTracker"] = None


@dataclass
class DllInfo:
    """Information about a loaded DLL."""
    pid: int
    seqid: int
    dll_name: str
    dll_base: int
    rva: Dict[str, int]  # function_name -> RVA
    dll_end: int = 0  # Cached end address (dll_base + max_rva + padding)

    def __post_init__(self):
        """Calculate DLL end address from RVAs."""
        if self.rva and not self.dll_end:
            max_rva = max(self.rva.values())
            self.dll_end = self.dll_base + max_rva + 0x10000  # 64KB padding for full DLL
        elif not self.dll_end:
            self.dll_end = self.dll_base + 0x1000  # Minimum size

    def resolve_symbol(self, address: int) -> Optional[str]:
        """Resolve an address to a symbol name."""
        if not self.dll_base:
            return None

        offset = address - self.dll_base
        if offset < 0:
            return None

        for func_name, rva in self.rva.items():
            if offset == rva:
                return func_name

        return None

    def is_valid_address(self, address: int) -> bool:
        """Check if an address is within this DLL's range."""
        if not self.dll_base:
            return False
        return self.dll_base <= address < self.dll_end

    def overlaps_range(self, base_address: int, region_size: int) -> bool:
        """Check if this DLL overlaps with the given address range."""
        range_start = base_address
        range_end = base_address + region_size
        return not (range_end <= self.dll_base or range_start >= self.dll_end)


#@rule
class SymbolTracker(BaseRule):
    """Track DLL loaded events and provide symbol resolution for execution addresses."""

    def __init__(self):
        super().__init__()
        # {seqid: [DllInfo]} - primary storage by seqid
        self.dlls_by_seqid: Dict[int, List[DllInfo]] = {}
        # Track reported overwrites: (seqid, dll_name, func_name)
        self.reported_overwrites: Set[Tuple[int, str, str]] = set()

        # Set global reference for access by other rules
        global symbol_tracker
        symbol_tracker = self

    def resolve_symbols_in_range(self, seqid: int, base_address: int, region_size: int) -> List[dict]:
        """Find all symbols within an address range by seqid."""
        if seqid not in self.dlls_by_seqid:
            return []

        results = []
        range_start = base_address
        range_end = base_address + region_size

        for dll_info in reversed(self.dlls_by_seqid[seqid]):
            # No overlap
            if range_end <= dll_info.dll_base or range_start >= dll_info.dll_end:
                continue

            # Check each symbol in this DLL
            for func_name, rva in dll_info.rva.items():
                func_addr = dll_info.dll_base + rva
                if range_start <= func_addr < range_end:
                    results.append({
                        "dll_name": dll_info.dll_name,
                        "func_name": func_name,
                        "address": func_addr
                    })

        return results

    def _update_memory_event_symbols(self, seqid: int, dll_info: DllInfo) -> None:
        """Update symbols in existing memory events that overlap with this DLL."""
        from .. import context
        from ..models import Call, FindingInstance, MemoryEvent

        updated_count = 0

        # Address argument names to check in Call events
        address_args = {
            "ApcRoutine", "StartRoutine", "StartAddress",
            "ApcArgument1", "ApcArgument2", "ApcArgument3",
        }

        # Update events in process_injection memory_regions
        try:
            from .process_injection import process_injection_rule
            if process_injection_rule and seqid in process_injection_rule.memory_regions:
                tree = process_injection_rule.memory_regions[seqid]
                for interval in tree:
                    region = interval.data
                    # Update alloc_event
                    if region.alloc_event and dll_info.overlaps_range(region.alloc_event.base_address, region.alloc_event.region_size if region.alloc_event.region_size > 0 else 1):
                        if self._add_symbols_to_event(region.alloc_event, dll_info):
                            updated_count += 1
                        # Check caused_by Call events for address arguments
                        updated_count += self._update_call_argument_symbols(region.alloc_event, dll_info, address_args)
                    # Update write_events
                    for event in region.write_events:
                        if dll_info.overlaps_range(event.base_address, event.region_size if event.region_size > 0 else 1):
                            if self._add_symbols_to_event(event, dll_info):
                                updated_count += 1
                            updated_count += self._update_call_argument_symbols(event, dll_info, address_args)
                    # Update protect_events
                    for event in region.protect_events:
                        if dll_info.overlaps_range(event.base_address, event.region_size if event.region_size > 0 else 1):
                            if self._add_symbols_to_event(event, dll_info):
                                updated_count += 1
                            updated_count += self._update_call_argument_symbols(event, dll_info, address_args)
        except Exception as e:
            logger.debug(f"Error updating memory_regions: {e}")

        # Update events in findings' caused_by lists
        for definition in context.finding_definitions.values():
            for instance in definition.instances:
                if not isinstance(instance, FindingInstance) or not hasattr(instance, 'caused_by'):
                    continue

                for event in instance.caused_by:
                    if isinstance(event, MemoryEvent) and event.target_seqid == seqid:
                        if dll_info.overlaps_range(event.base_address, event.region_size if event.region_size > 0 else 1):
                            if self._add_symbols_to_event(event, dll_info):
                                updated_count += 1
                        # Always check caused_by Call events for address arguments
                        # (even if base_address doesn't overlap - e.g., APC with ApcRoutine in DLL)
                        updated_count += self._update_call_argument_symbols(event, dll_info, address_args)

        if updated_count > 0:
            logger.info(f"Updated {updated_count} symbols from {dll_info.dll_name} for seqid {seqid}")

    def _add_symbols_to_event(self, event, dll_info: DllInfo) -> bool:
        """Add symbols to event if it overlaps with DLL. Returns True if symbols were added."""
        range_start = event.base_address
        range_end = event.base_address + (event.region_size if event.region_size > 0 else 1)

        added = False
        for func_name, rva in dll_info.rva.items():
            func_addr = dll_info.dll_base + rva
            if range_start <= func_addr < range_end:
                # Check if symbol already exists
                if not any(s['func_name'] == func_name and s['dll_name'] == dll_info.dll_name for s in event.symbols):
                    event.symbols.append({
                        "dll_name": dll_info.dll_name,
                        "func_name": func_name,
                        "address": func_addr
                    })
                    added = True
        return added

    def _update_call_argument_symbols(self, event, dll_info: DllInfo, address_args: set) -> int:
        """Check Call events in caused_by for address arguments that resolve to symbols."""
        from ..models import Call

        added_count = 0
        if not hasattr(event, 'caused_by'):
            return 0

        for caused_by_event in event.caused_by:
            if not isinstance(caused_by_event, Call):
                continue

            # Check if this Call is for the target seqid
            if caused_by_event.target_seqid != dll_info.seqid:
                continue

            # Check address arguments in the Call
            for arg_name in address_args:
                address = caused_by_event.args.get(arg_name, 0)
                if not address or not dll_info.is_valid_address(address):
                    continue

                # Resolve symbol for this address
                func_name = dll_info.resolve_symbol(address)
                if not func_name:
                    continue

                # Check if this symbol already exists
                if not any(
                    s.get('arg_name') == arg_name and
                    s['dll_name'] == dll_info.dll_name and
                    s['func_name'] == func_name
                    for s in event.symbols
                ):
                    event.symbols.append({
                        "arg_name": arg_name,
                        "dll_name": dll_info.dll_name,
                        "func_name": func_name,
                        "address": address
                    })
                    added_count += 1
                    logger.debug(
                        f"Added symbol for {arg_name}: {dll_info.dll_name}!{func_name} "
                        f"at 0x{address:x} to event at 0x{event.base_address:x}"
                    )

        return added_count

    def _check_memory_regions_for_overwrites(self, seqid: int, dll_info: DllInfo) -> list:
        """Check memory regions from process_injection for symbol overwrites."""
        try:
            from .process_injection import process_injection_rule
            if not process_injection_rule:
                return []

            memory_regions = process_injection_rule.memory_regions
            if seqid not in memory_regions:
                return []

            findings = []
            tree = memory_regions[seqid]

            # Find all memory regions that overlap with this DLL
            overlapping_regions = tree.overlap(dll_info.dll_base, dll_info.dll_end)

            for interval in overlapping_regions:
                region = interval.data

                # Check each write event in this region
                for write_event in region.write_events:
                    # Check if this write overlaps with any symbol in the DLL
                    write_start = write_event.base_address
                    write_end = write_event.base_address + write_event.region_size

                    for func_name, rva in dll_info.rva.items():
                        func_addr = dll_info.dll_base + rva
                        if write_start <= func_addr < write_end:
                            key = (seqid, dll_info.dll_name, func_name)
                            if key not in self.reported_overwrites:
                                self.reported_overwrites.add(key)

                                source_proc = write_event.source_process
                                target_proc = write_event.target_process
                                source_name = source_proc.procname if source_proc else "unknown"
                                target_name = target_proc.procname if target_proc else "unknown"

                                findings.append(create_finding(
                                    "DLL symbol overwrite",
                                    write_event,
                                    description="Memory write overwrites known DLL function - possible hooking or code injection",
                                    instance_description=(
                                        f"Write at 0x{write_event.base_address:x} overwrites "
                                        f"{dll_info.dll_name}!{func_name} at 0x{func_addr:x} "
                                        f"by {source_name} -> {target_name}"
                                    ),
                                    confidence=Confidence.high,
                                ))

            return findings

        except Exception as e:
            logger.debug(f"Error checking memory regions for overwrites: {e}")
            return []

    @on(DllLoadedEvent)
    def track_dll_loaded(self, event: DllLoadedEvent) -> None:
        """Track DLL loaded events, update existing events with symbols, and check for overwrites."""
        seqid = event.seqid
        if not seqid:
            logger.debug(f"{event.evtid} Skipping DLL load for PID {event.pid} - no seqid yet")
            return

        dll_info = DllInfo(
            pid=event.pid,
            seqid=seqid,
            dll_name=event.dll_name,
            dll_base=event.dll_base,
            rva=event.rva or {},
        )

        if seqid not in self.dlls_by_seqid:
            self.dlls_by_seqid[seqid] = []
        self.dlls_by_seqid[seqid].append(dll_info)

        logger.info(
            f"Tracked DLL: PID {event.pid} seqid {seqid} "
            f"{event.dll_name} at 0x{event.dll_base:x} with {len(event.rva or {})} symbols"
        )

        # Update existing memory events with symbols from this DLL
        self._update_memory_event_symbols(seqid, dll_info)

        # Check existing memory regions for symbol overwrites
        findings = self._check_memory_regions_for_overwrites(seqid, dll_info)
        if findings:
            logger.info(f"Created {len(findings)} retroactive findings for {event.dll_name}")

        # Notify thread context manipulation rule for retroactive checking
        try:
            from .thread_context_manipulation import thread_context_manipulation_rule
            if thread_context_manipulation_rule:
                thread_context_manipulation_rule.update_previous_context_modification(dll_info)
        except ImportError:
            pass

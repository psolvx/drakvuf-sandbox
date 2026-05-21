"""Detect thread context manipulation targeting module addresses."""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set
from collections import defaultdict

from ..models import Call, Confidence, create_finding
from ..rule_registry import rule
from .base import BaseRule, on
from ..expr import f

logger = logging.getLogger(__name__)

# Global reference to the rule instance
thread_context_manipulation_rule = None


@dataclass
class ContextSet:
    """Track a single context set operation."""
    evtid: int
    timestamp: float
    tid: int
    seqid: int
    source_proc_name: str
    target_proc_name: str
    method: str  # NtSetContextThread or NtSetInformationThread
    addresses: List[int]  # Register values that could be code addresses
    call: Call
    # Matched DLLs (filled retroactively when DLLs load)
    matched_dlls: List[dict] = field(default_factory=list)


@rule
class ThreadContextManipulation(BaseRule):
    """Detect when thread context is set to addresses within loaded modules."""

    # Threshold: 3+ context sets per thread with at least 1 address in a known module
    MODULE_THRESHOLD = 3
    MIN_ADDRESSES_IN_MODULE = 1

    def __init__(self):
        super().__init__()
        # Track context sets: seqid -> [ContextSet]
        self.context_sets_by_seqid: dict[int, list[ContextSet]] = defaultdict(list)
        # Track which seqids have already triggered findings
        self.reported_seqids: Set[int] = set()

        # Set global reference for access by symbol_tracker
        global thread_context_manipulation_rule
        thread_context_manipulation_rule = self

    def _extract_context_addresses(self, call: Call) -> List[int]:
        """Extract potential code addresses from Context/Wow64Context."""
        addresses = []

        context = call.dereferenced.get("Context", {})
        if context:
            for reg in ["rip", "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]:
                addr = context.get(reg, 0)
                if addr > 0x10000:  # Filter out small values
                    addresses.append(addr)

        # NtSetInformationThread: Wow64Context in Dereferenced
        wow64 = call.dereferenced.get("Wow64Context", {})
        if wow64:
            # 32-bit: eip, eax, ebx, ecx, edx, esi, edi
            for reg in ["eip", "eax", "ebx", "ecx", "edx", "esi", "edi"]:
                addr = wow64.get(reg, 0)
                if addr > 0x10000:
                    addresses.append(addr)

        return addresses

    def _check_addresses_against_dlls(self, addresses: List[int], seqid: int) -> List[dict]:
        """Check which addresses fall within tracked DLLs."""
        from .symbol_tracker import symbol_tracker

        if not symbol_tracker or seqid not in symbol_tracker.dlls_by_seqid:
            return []

        matched = []
        for addr in addresses:
            for dll_info in symbol_tracker.dlls_by_seqid[seqid]:
                if dll_info.is_valid_address(addr):
                    # Resolve symbol if possible
                    func_name = dll_info.resolve_symbol(addr)
                    matched.append({
                        "address": addr,
                        "dll_name": dll_info.dll_name,
                        "dll_base": dll_info.dll_base,
                        "func_name": func_name,
                    })
                    break  # Found matching DLL for this address

        return matched

    @on(Call, f.method == "NtSetContextThread")
    @on(Call, f.method == "NtSetInformationThread")
    def track_context_set(self, call: Call) -> None:
        """Track context set operations that set registers to module addresses."""
        if not call.target_tid or not call.target_seqid:
            return

        addresses = self._extract_context_addresses(call)
        if not addresses:
            return

        source_proc_name = call.process_name or ""
        target_proc_name = call.target_process.procname if call.target_process else ""

        ctx_set = ContextSet(
            evtid=call.evtid,
            timestamp=float(call.timestamp) if isinstance(call.timestamp, str) else call.timestamp,
            tid=call.target_tid,
            seqid=call.target_seqid,
            source_proc_name=source_proc_name,
            target_proc_name=target_proc_name,
            method=call.method,
            addresses=addresses,
            call=call,
        )

        ctx_set.matched_dlls = self._check_addresses_against_dlls(addresses, call.target_seqid)

        self.context_sets_by_seqid[call.target_seqid].append(ctx_set)

        if ctx_set.matched_dlls:
            logger.info(
                f"Context set seqid {call.target_seqid} TID {call.target_tid} has {len(ctx_set.matched_dlls)} "
                f"addresses in modules: {[m['dll_name'] for m in ctx_set.matched_dlls]}"
            )

        self._check_threshold_and_emit(call.target_seqid)

    def _check_threshold_and_emit(self, seqid: int) -> None:
        """Check if this seqid has reached the threshold and emit finding if so."""
        ctx_sets = self.context_sets_by_seqid.get(seqid, [])
        module_targeting_sets = [c for c in ctx_sets if len(c.matched_dlls) >= self.MIN_ADDRESSES_IN_MODULE]

        if len(module_targeting_sets) < self.MODULE_THRESHOLD:
            return

        if seqid in self.reported_seqids:
            return

        self.reported_seqids.add(seqid)

        caused_by = [c.call for c in module_targeting_sets]

        all_matches = []
        unique_dlls = set()
        for ctx_set in module_targeting_sets:
            for match in ctx_set.matched_dlls:
                dll_name = match['dll_name']
                unique_dlls.add(dll_name)
                func_name = match.get('func_name')
                if func_name:
                    all_matches.append(f"{dll_name}!{func_name}")
                else:
                    all_matches.append(dll_name)

        ctx_set = module_targeting_sets[0]
        dll_list = ', '.join(sorted(unique_dlls))

        create_finding(
            "Possible ROP using context manipulation",
            *caused_by,
            description=f"Thread context repeatedly set to addresses within loaded modules: {dll_list}",
            instance_description=(
                f"{len(module_targeting_sets)} context operations on {ctx_set.target_proc_name} "
                f"targeted module addresses: {', '.join(all_matches[:5])}"
                + (f" ... and {len(all_matches) - 5} more" if len(all_matches) > 5 else "")
            ),
            confidence=Confidence.medium,
            tags=['injection', 'context_manipulation', 'rop'] + sorted(unique_dlls),
        )

    def update_previous_context_modification(self, dll_info) -> None:
        """When a DLL loads, check existing context sets for matches. Emit finding if threshold reached."""
        seqid = dll_info.seqid

        if seqid not in self.context_sets_by_seqid:
            return

        for ctx_set in self.context_sets_by_seqid[seqid]:
            # Check if any addresses match this new DLL
            for addr in ctx_set.addresses:
                if dll_info.is_valid_address(addr):
                    func_name = dll_info.resolve_symbol(addr)
                    match = {
                        "address": addr,
                        "dll_name": dll_info.dll_name,
                        "dll_base": dll_info.dll_base,
                        "func_name": func_name,
                    }
                    if match not in ctx_set.matched_dlls:
                        ctx_set.matched_dlls.append(match)
                        logger.info(
                            f"Retroactively matched address 0x{addr:x} to "
                            f"{dll_info.dll_name} for context set evtid {ctx_set.evtid}"
                        )

        # Check if this seqid now reaches threshold
        self._check_threshold_and_emit(seqid)

    def finalize(self) -> None:
        """Clean up tracked state."""
        self.context_sets_by_seqid.clear()
        self.reported_seqids.clear()

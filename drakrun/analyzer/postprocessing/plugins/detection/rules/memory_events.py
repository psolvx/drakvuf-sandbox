"""Parse injection-related syscalls into MemoryEvent objects."""

import logging
from typing import List, Optional

from ..expr import f
from ..models import Call, MemoryAction, MemoryEvent
from ..registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@rule
class MemoryEvents(BaseRule):
    """Parse memory operation syscalls into MemoryEvent objects."""

    def __init__(self):
        super().__init__()

    @on(Call, f.method == "NtAllocateVirtualMemory")
    @on(Call, f.method == "NtAllocateVirtualMemoryEx")
    def parse_allocate_virtual_memory(self, call: Call) -> Optional[MemoryEvent]:
        """Parse NtAllocateVirtualMemory/NtAllocateVirtualMemoryEx."""
        if not call.target_pid or call.target_pid == call.pid:
            return None

        base_address = call.dereferenced.get("BaseAddress", 0)
        if not base_address:
            # If BaseAddress is NULL, check the return value (allocated address)
            base_address = call.return_value if call.return_value else 0

        if not base_address:
            return None

        region_size = call.dereferenced.get("RegionSize", 0) or call.args.get("RegionSize", 0)
        protection = call.args.get("Protect", 0)

        if region_size > 0:
            return MemoryEvent(
                action=MemoryAction.ALLOCATE,
                pid=call.pid,
                evtid=call.evtid,
                timestamp=call.timestamp,
                process_name=call.process_name,
                target_pid=call.target_pid,
                base_address=base_address,
                region_size=region_size,
                protection=protection if protection else 0,
                caused_by=[call],
            )

    @on(Call, f.method == "NtWriteVirtualMemory")
    def parse_write_virtual_memory(self, call: Call) -> Optional[MemoryEvent]:
        # "BaseAddress": "0x896b27cdf8",
        # "Buffer": "0x92813fedf8",
        # "BufferSize": "0x8",
        # "NumberOfBytesWritten": "0x0",
        # or if NumberOfBytesWritten is a valid address look for dereferenced value: "Extra":{"*NumberOfBytesWritten":"0x200"}
        if not call.target_pid or call.target_pid == call.pid:
            return None

        base_address = call.args.get("BaseAddress", 0)
        if not base_address:
            return None

        # Use BufferSize if NumberOfBytesWritten is 0
        region_size = call.dereferenced.get("NumberOfBytesWritten", 0) or call.args.get(
            "BufferSize", 0
        )

        if region_size > 0:
            return MemoryEvent(
                action=MemoryAction.WRITE,
                pid=call.pid,
                evtid=call.evtid,
                timestamp=call.timestamp,
                process_name=call.process_name,
                target_pid=call.target_pid,
                base_address=base_address,
                region_size=region_size,
                caused_by=[call],
            )

    @on(Call, f.method == "NtMapViewOfSection")
    @on(Call, f.method == "NtMapViewOfSectionEx")
    def parse_map_view_of_section(self, call: Call) -> Optional[MemoryEvent]:
        # "BaseAddress": "0x896b27f318",
        # "ViewSize": "0x896b27f320",
        # "Extra": {"*BaseAddress": "0x24c93480000", "*ViewSize": "0x338000"}}
        if not call.target_pid or call.target_pid == call.pid:
            return None

        base_address = call.dereferenced.get("BaseAddress", 0)
        if not base_address:
            return None

        # Extract protection from arguments (AllocationProtection)
        protection = call.args.get("Win32Protect", 0)

        return MemoryEvent(
            action=MemoryAction.MAP,
            evtid=call.evtid,
            timestamp=call.timestamp,
            process_name=call.process_name,
            pid=call.pid,
            target_pid=call.target_pid,
            base_address=base_address,
            region_size=call.dereferenced.get("ViewSize", 0x1000),
            protection=protection if protection else 0,
            caused_by=[call],
        )

    @on(Call, f.method == "NtCreateThread")
    @on(Call, f.method == "NtCreateThreadEx")
    def parse_create_thread(self, call: Call) -> Optional[MemoryEvent]:
        """Parse NtCreateThread/NtCreateThreadEx."""
        if not (call.target_pid and call.target_pid != call.pid):
            return None

        start_address = call.args.get("StartRoutine", 0)
        if not start_address:
            return None

        return MemoryEvent(
            action=MemoryAction.EXECUTE,
            evtid=call.evtid,
            timestamp=call.timestamp,
            process_name=call.process_name,
            base_address=start_address,
            pid=call.pid,
            target_pid=call.target_pid,
            target_tid=call.target_tid,
            region_size=0,
            caused_by=[call],
        )

    @on(Call, f.method == "NtQueueApcThread")
    @on(Call, f.method == "NtQueueApcThreadEx")
    @on(Call, f.method == "NtQueueApcThreadEx2")
    def parse_queue_apc(self, call: Call) -> List[MemoryEvent]:
        if not (call.target_pid and call.target_pid != call.pid):
            return []

        # each address is potentially a pointer to code
        addresses = [
            call.args.get("ApcRoutine", 0),
            call.args.get("ApcArgument1", 0),
            call.args.get("ApcArgument2", 0),
            call.args.get("ApcArgument3", 0),
        ]

        events = []
        for addr in addresses:
            if addr:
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
                        caused_by=[call],
                    )
                )
        return events if events else None

    @on(Call, f.method == "NtProtectVirtualMemory")
    def parse_protect_virtual_memory(self, call: Call) -> Optional[MemoryEvent]:
        """Parse NtProtectVirtualMemory for memory protection changes."""
        if not call.target_pid or call.target_pid == call.pid:
            return None

        base_address = call.dereferenced.get("BaseAddress", 0)
        if not base_address:
            return None

        region_size = call.dereferenced.get("RegionSize", 0)
        new_protect = call.args.get("NewProtectWin32", 0)
        logger.info(f"Tracked protect {hex(base_address)} {call.source_process.procname} -> {call.target_process.procname} {hex(new_protect)}")
        if region_size > 0:
            return MemoryEvent(
                action=MemoryAction.PROTECT,
                pid=call.pid,
                evtid=call.evtid,
                timestamp=call.timestamp,
                process_name=call.process_name,
                target_pid=call.target_pid,
                base_address=base_address,
                region_size=region_size,
                protection=new_protect if new_protect else 0,
                caused_by=[call],
            )

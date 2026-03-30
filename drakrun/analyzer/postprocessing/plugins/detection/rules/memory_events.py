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
                source_pid=call.pid,
                target_pid=call.target_pid,
                base_address=base_address,
                region_size=region_size,
                caused_by=[call],
            )

    @on(Call, f.method.isin(("NtMapViewOfSection", "NtMapViewOfSectionEx")))
    def parse_map_view_of_section(self, call: Call) -> Optional[MemoryEvent]:
        # "BaseAddress": "0x896b27f318",
        # "ViewSize": "0x896b27f320",
        # "Extra": {"*BaseAddress": "0x24c93480000", "*ViewSize": "0x338000"}}
        if not call.target_pid or call.target_pid == call.pid:
            return None

        base_address = call.dereferenced.get("BaseAddress", 0)
        if not base_address:
            return None

        return MemoryEvent(
            action=MemoryAction.MAP,
            pid=call.target_pid,
            evtid=call.evtid,
            timestamp=call.timestamp,
            process_name=call.process_name,
            source_pid=call.pid,
            target_pid=call.target_pid,
            base_address=base_address,
            region_size=call.dereferenced.get("ViewSize", 0x1000),
            caused_by=[call],
        )

    @on(Call, f.method.isin(("NtCreateThreadEx", "NtCreateThread")))
    def parse_create_thread(self, call: Call) -> Optional[MemoryEvent]:
        # "Method": "NtCreateThreadEx",
        # "StartRoutine": "0x7fffa971d110",
        # "Argument": "0x10c0b50" TODO: can arguments be used in injection techniques?

        if not (call.target_pid and call.target_pid != call.pid):
            return None

        # TODO: NtCreateThread uses a context struct instead
        start_address = call.args.get("StartRoutine", 0)
        if not start_address:
            return None

        return MemoryEvent(
            action=MemoryAction.EXECUTE,
            pid=call.target_pid,
            evtid=call.evtid,
            timestamp=call.timestamp,
            process_name=call.process_name,
            base_address=start_address,
            source_pid=call.pid,
            target_pid=call.target_pid,
            target_tid=call.target_tid,
            region_size=0,
            caused_by=[call],
        )

    @on(
        Call,
        f.method.isin(
            ("NtQueueApcThread", "NtQueueApcThreadEx", "NtQueueApcThreadEx2")
        ),
    )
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
                        pid=call.target_pid,
                        evtid=call.evtid,
                        timestamp=call.timestamp,
                        process_name=call.process_name,
                        base_address=addr,
                        source_pid=call.pid,
                        target_pid=call.target_pid,
                        target_tid=call.target_tid,
                        region_size=0,
                        caused_by=[call],
                    )
                )
        return events if events else None

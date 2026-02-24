"""Detection engine models.

Each field uses msgspec.field(name=...) for JSON key mapping.
"""

from __future__ import annotations

from enum import StrEnum, auto
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Union

import msgspec
from . import context

if TYPE_CHECKING:
    from ...process_tree import Process

import logging

logger = logging.getLogger(__name__)


class MemoryAction(StrEnum):
    ALLOCATE = auto()
    WRITE = auto()
    READ = auto()
    PROTECT = auto()
    MAP = auto()


class ProcessAction(StrEnum):
    CREATE = auto()
    OPEN = auto()
    TERMINATE = auto()
    SUSPEND = auto()
    RESUME = auto()


class ThreadAction(StrEnum):
    CREATE = auto()
    OPEN = auto()
    SET_CONTEXT = auto()
    QUEUE_APC = auto()
    SUSPEND = auto()
    RESUME = auto()


class RegistryAction(StrEnum):
    CREATE = auto()
    OPEN = auto()
    QUERY = auto()
    SET = auto()
    DELETE = auto()


class FileAction(StrEnum):
    CREATE = auto()
    OPEN = auto()
    READ = auto()
    WRITE = auto()
    DELETE = auto()
    QUERY = auto()
    MODIFY = auto()


class NetworkAction(StrEnum):
    CONNECT = auto()
    SEND = auto()
    RECEIVE = auto()
    DNS_QUERY = auto()


class Call(msgspec.Struct, kw_only=True, omit_defaults=True):
    """Normalized apimon and syscall logs."""

    evtid: int = msgspec.field(name="EventUID", default=0)
    plugin: str = msgspec.field(name="Plugin", default="")
    pid: int = msgspec.field(name="PID", default=0)
    ppid: int = msgspec.field(name="PPID", default=0)
    tid: int = msgspec.field(name="TID", default=0)
    method: str = msgspec.field(name="Method", default="")
    timestamp: str = msgspec.field(name="TimeStamp", default="")
    process_name: str = msgspec.field(name="ProcessName", default="")
    args: Dict[str, Any] = msgspec.field(name="Arguments", default_factory=dict)
    dereferenced: Dict[str, Any] = msgspec.field(default_factory=dict)
    return_value: int = msgspec.field(name="ReturnValue", default=0)
    target_pid: Optional[int] = None
    target_tid: Optional[int] = None
    source_seqid: Optional[int] = None
    target_seqid: Optional[int] = None

    @property
    def source_process(self) -> Optional["Process"]:
        """Source process from the process tree."""
        if self.source_seqid is not None:
            return (
                context.process_tree.processes[self.source_seqid]
                if self.source_seqid < len(context.process_tree.processes)
                else None
            )

        return context.process_tree.get_process_for_evtid(self.pid, self.evtid)

    @property
    def target_process(self) -> Optional["Process"]:
        """Target process from the process tree."""
        if self.target_pid is None or self.target_pid == self.pid:
            return self.source_process

        if self.target_seqid is not None:
            return (
                context.process_tree.processes[self.target_seqid]
                if self.target_seqid < len(context.process_tree.processes)
                else None
            )

        return context.process_tree.get_process_for_evtid(self.target_pid, self.evtid)


class Event(msgspec.Struct, kw_only=True, omit_defaults=True):
    """Base class for semantic events."""

    pid: int = msgspec.field(name="PID", default=0)
    evtid: int = msgspec.field(name="EventUID", default=0)
    timestamp: str = msgspec.field(name="TimeStamp", default="")
    process_name: str = msgspec.field(name="ProcessName", default="")
    caused_by: List[Item] = msgspec.field(default_factory=list)
    source_seqid: Optional[int] = None
    target_seqid: Optional[int] = None


class MemoryEvent(Event):
    """Memory operation event."""

    action: MemoryAction = MemoryAction.WRITE
    source_pid: int = 0
    target_pid: int = 0
    base_address: int = 0
    region_size: int = 0
    protection: str = ""


class ThreadEvent(Event):
    """Thread operation event."""

    action: ThreadAction = ThreadAction.CREATE
    source_pid: int = 0
    target_pid: int = 0
    target_tid: int = 0
    start_address: int = 0


class RegistryEvent(Event):
    """Registry operation event."""

    action: RegistryAction = RegistryAction.SET
    key_path: str = ""
    value_name: str = ""
    value_type: str = ""
    value_data: str = ""


class ProcessEvent(Event):
    """Process operation event from procmon."""

    action: ProcessAction = ProcessAction.CREATE
    source_pid: int = 0
    target_pid: int = 0
    command_line: str = ""
    exit_status: Optional[int] = None


class FileEvent(Event):
    """File operation event from filetracer."""

    action: FileAction = FileAction.OPEN
    file_name: str = msgspec.field(name="FileName", default="")
    file_handle: str = msgspec.field(name="FileHandle", default="")
    status: str = msgspec.field(name="Status", default="")
    desired_access: str = msgspec.field(name="DesiredAccess", default="")
    method: str = msgspec.field(name="Method", default="")


class NetworkEvent(Event):
    """Network operation event from socketmon."""

    action: NetworkAction = NetworkAction.CONNECT
    protocol: str = ""
    local_ip: str = msgspec.field(name="LocalIp", default="")
    local_port: int = msgspec.field(name="LocalPort", default=0)
    remote_ip: str = msgspec.field(name="RemoteIp", default="")
    remote_port: int = msgspec.field(name="RemotePort", default=0)
    dns_name: str = msgspec.field(name="DnsName", default="")
    method: str = ""


class DllEvent(Event):
    """DLL load event from apimon."""

    dll_name: str = msgspec.field(name="DllName", default="")
    dll_base: str = msgspec.field(name="DllBase", default="")


class Finding(msgspec.Struct, kw_only=True, omit_defaults=True):
    """Detection finding."""

    title: str = ""
    description: str = ""
    confidence: str = ""

    source_pid: Optional[int] = None
    target_pid: Optional[int] = None
    method: str = ""

    source_seqid: Optional[int] = None
    target_seqid: Optional[int] = None
    evtid: Optional[int] = None

    caused_by: List[Item] = msgspec.field(default_factory=list)


# Type alias for engine
Item = Union[Call, Event]

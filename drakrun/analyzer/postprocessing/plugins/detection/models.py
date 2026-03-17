"""Detection engine models.

Each field uses msgspec.field(name=...) for JSON key mapping.
"""

from __future__ import annotations

from enum import StrEnum, auto
from typing import Any, Dict, List, Optional

import msgspec
from . import context

import logging

logger = logging.getLogger(__name__)

from ...process_tree import Process


class MemoryAction(StrEnum):
    WRITE = auto()
    MAP = auto()
    EXECUTE = auto()
    # unused
    ALLOCATE = auto()
    READ = auto()
    PROTECT = auto()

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

class DllAction(StrEnum):
    DISCOVER = auto()
    LOAD = auto()


class Event(msgspec.Struct, kw_only=True, omit_defaults=True):
    """Base class for semantic events."""

    pid: int = msgspec.field(name="PID", default=0)
    evtid: int = msgspec.field(name="EventUID", default=0)
    timestamp: str = msgspec.field(name="TimeStamp", default="")
    process_name: str = msgspec.field(name="ProcessName", default="")
    caused_by: List[Event] = msgspec.field(default_factory=list)
    source_pid: Optional[int] = None
    target_pid: Optional[int] = None
    target_tid: Optional[int] = None
    _source_process: Optional["Process"] = None
    _target_process: Optional["Process"] = None

    @property
    def source_process(self) -> Optional["Process"]:
        if self._source_process is not None:
            return self._source_process

        if not self.pid:
            logger.error(f"Missing pid for source_process lookup")
            return None
        
        # Try to find process by event ID first
        proc = context.process_tree.get_process_for_evtid(self.pid, self.evtid)
        # Fallback to getting the last process for this PID
        if not proc:
            proc = context.process_tree.get_process(self.pid)

        if proc:
            self._source_process = proc
        return self._source_process

    @property
    def target_process(self) -> Optional["Process"]:
        if self._target_process is not None:
            return self._target_process

        if self.target_pid is None or self.target_pid == self.pid:
            self._target_process = self.source_process
            return self._target_process

        if not self.target_pid:
            logger.warning("Missing target_pid for target_process lookup")
            return None

        # Try to find process by event ID first
        proc = context.process_tree.get_process_for_evtid(self.target_pid, self.evtid)
        # Fallback to getting the last process for this PID
        if not proc:
            proc = context.process_tree.get_process(self.target_pid)

        if proc:
            self._target_process = proc
        return self._target_process

    @property
    def source_seqid(self) -> Optional[int]:
        proc = self.source_process
        return proc.seqid if proc else None

    @property
    def target_seqid(self) -> Optional[int]:
        proc = self.target_process
        return proc.seqid if proc else None


"""
Event sources:
- Call - syscalls/apimon
- Memory - memory event rules based on syscalls // TODO: fallback to apimon if syscalls is not enabled?
- Thread - ? // TODO: delete? Memory Execute event handles this
- Registry - ? // TODO: use regmon or syscalls?
- Process - procmon
- File - filetracer
- Network - socketmon
- Dll - apimon
"""

class Call(Event):
    """Normalized apimon and syscall logs."""

    plugin: str = msgspec.field(name="Plugin", default="")
    ppid: int = msgspec.field(name="PPID", default=0)
    tid: int = msgspec.field(name="TID", default=0)
    method: str = msgspec.field(name="Method", default="")
    args: Dict[str, Any] = msgspec.field(name="Arguments", default_factory=dict)
    dereferenced: Dict[str, Any] = msgspec.field(default_factory=dict)
    return_value: int = msgspec.field(name="ReturnValue", default=0)


class MemoryEvent(Event):
    """Memory operation event."""

    action: MemoryAction = MemoryAction.WRITE
    base_address: int = 0
    region_size: int = 0
    protection: str = ""


class ThreadEvent(Event):
    """Thread operation event."""

    action: ThreadAction = ThreadAction.CREATE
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

    action: DllAction = DllAction.DISCOVER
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

    caused_by: List[Event] = msgspec.field(default_factory=list)

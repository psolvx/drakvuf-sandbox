"""Detection engine models.

Each field uses field(name=...) for JSON key mapping.
"""

from __future__ import annotations

from enum import StrEnum, auto
from typing import Any, Dict, List, Optional

from msgspec import field, Struct, StructMeta
from msgspec.structs import force_setattr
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


class Event(Struct, kw_only=True, omit_defaults=True, dict=True, frozen=True):
    """Base class for events."""

    evtid: int = field(name="EventUID", default=0)
    timestamp: str = field(name="TimeStamp", default="")
    process_name: str = field(name="ProcessName", default="")
    caused_by: List[Event] = field(default_factory=list)
    pid: int = field(name="PID", default=0)
    target_pid: Optional[int] = field(name="TargetPID", default=None)
    target_tid: Optional[int] = field(name="TargetTID", default=None)
    seqid: Optional[int] = field(name="SeqID", default=None)
    target_seqid: Optional[int] = field(name="TargetSeqID", default=None)


    def __post_init__(self):
        """
        Set seqid and Process from process tree.
        This way they are not serialized.
        """
        proc = None
        if self.pid:
            proc = context.process_tree.get_process_for_evtid(self.pid, self.evtid)
            if not proc:
                proc = context.process_tree.get_process(self.pid)
                if proc:
                    force_setattr(self, "seqid", proc.seqid)
        force_setattr(self, "source_process", proc)

        proc = None
        if self.target_pid:
            proc = context.process_tree.get_process_for_evtid(self.target_pid, self.evtid)
            if not proc:
                proc = context.process_tree.get_process(self.target_pid)  
                if proc:
                    force_setattr(self, "target_seqid", proc.seqid)
        force_setattr(self, "target_process", proc)

        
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

    plugin: str = field(name="Plugin", default="")
    ppid: int = field(name="PPID", default=0)
    tid: int = field(name="TID", default=0)
    method: str = field(name="Method", default="")
    args: Dict[str, Any] = field(name="Arguments", default_factory=dict)
    dereferenced: Dict[str, Any] = field(name="Dereferenced", default_factory=dict)
    return_value: int = field(name="ReturnValue", default=0)


class MemoryEvent(Event):
    """Memory operation event."""

    action: MemoryAction = MemoryAction.WRITE
    base_address: int = field(name="BaseAddress", default=0)
    region_size: int = field(name="RegionSize", default=0)
    protection: str = field(name="Protecon", default="")


class RegistryEvent(Event):
    """Registry operation event."""

    action: RegistryAction = RegistryAction.SET
    key_path: str = field(name="KeyPath", default="")
    value_name: str = field(name="ValueName", default="")
    value_type: str = field(name="ValueType", default="")
    value_data: str = field(name="ValueData", default="")


class ProcessEvent(Event):
    """Process operation event from procmon."""

    action: ProcessAction = ProcessAction.CREATE
    command_line: str = field(name="CommandLine", default="")
    exit_status: Optional[int] = field(name="ExitStatus", default="")


class FileEvent(Event):
    """File operation event from filetracer."""

    action: FileAction = FileAction.OPEN
    file_name: str = field(name="FileName", default="")
    file_handle: str = field(name="FileHandle", default="")
    status: str = field(name="Status", default="")
    desired_access: str = field(name="DesiredAccess", default="")
    method: str = field(name="Method", default="")


class NetworkEvent(Event):
    """Network operation event from socketmon."""

    action: NetworkAction = NetworkAction.CONNECT
    protocol: str = field(name="Protocol", default="")
    local_ip: str = field(name="LocalIp", default="")
    local_port: int = field(name="LocalPort", default=0)
    remote_ip: str = field(name="RemoteIp", default="")
    remote_port: int = field(name="RemotePort", default=0)
    dns_name: str = field(name="DnsName", default="")
    method: str = field(name="Method", default="")


class DllEvent(Event):
    """DLL load event from apimon."""

    action: DllAction = DllAction.DISCOVER
    dll_name: str = field(name="DllName", default="")
    dll_base: str = field(name="DllBase", default="")


class Confidence(StrEnum):
    """Confidence level of a detection finding"""

    low = auto()
    medium = auto()
    high = auto()


class Finding(Event):
    """Detection finding - an Event with detection metadata."""

    title: str = ""
    description: str | None = None
    confidence: Confidence = Confidence.medium
    caused_by: List[Event] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    author: str | None = None
    rule_id: str | None = None

    @classmethod
    def from_events(
        cls,
        title: str,
        *events: Event,
        description: str | None = None,
        confidence: Confidence = Confidence.medium,
        tags: list = [],
        author: str | None = None,
        rule_id: str | None = None,
        pid: Optional[int] = None,
        target_pid: Optional[int] = None,
        seqid: Optional[int] = None,
        target_seqid: Optional[int] = None,
        evtid: Optional[int] = None,
    ) -> Finding:
        """
        Create a Finding from one or more Events, automatically extracting metadata.

        Args:
            title: Finding title
            *events: One or more events that caused this finding
            description: Optional description
            confidence: Confidence level, default medium
            tags: Rule tags
            author: Rule author
            rule_id: Rule ID
            pid: Override source process ID (auto-extracted from first event if None)
            target_pid: Override target process ID (auto-extracted from first event if None)
            seqid: Override source process seqid (auto-extracted from first event if None)
            target_seqid: Override target process seqid (auto-extracted from first event if None)
            evtid: Override event ID (auto-extracted from first event if None)

        Example:
            Finding.from_events(
                "Process Injection Detected",
                call_event,
                confidence=Confidence.high,
                description="Injected code into remote process"
            )
        """
        caused_by = list(events)

        # Auto-extract metadata from first event if not provided
        if events:
            first = events[0]
            if pid is None:
                pid = first.pid
            if target_pid is None:
                target_pid = first.target_pid
            if seqid is None:
                seqid = first.seqid
            if target_seqid is None:
                target_seqid = first.target_seqid
            if evtid is None:
                evtid = first.evtid

        return cls(
            title=title,
            description=description,
            confidence=confidence,
            tags=tags,
            author=author,
            rule_id=rule_id,
            pid=pid,
            target_pid=target_pid,
            seqid=seqid,
            target_seqid=target_seqid,
            evtid=evtid,
            caused_by=caused_by,
        )

def make_serializable(obj: Any) -> Any:
    logger.warning(f"type: {type(obj)}")
    if isinstance(obj, Process):
        res = obj.as_dict()
    elif isinstance(obj, Struct):
        # {f: getattr(self, f) for f in self.__struct_fields__}
        res = {f: make_serializable(getattr(obj, f)) for f in obj.__struct_fields__}
    elif isinstance(obj, list):
        res = [make_serializable(x) for x in obj]
    else:
        res = obj
    logger.warning(type(res))
    return res
 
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

    @classmethod
    def from_call(
        cls,
        call: Call,
        **kwargs,
    ) -> Event:
        """
        Create a new event from a Call event, copying common fields.

        Used by detection rules to transform Call events into category-specific events.

        Args:
            call: Source Call event to copy fields from
            **kwargs: Additional fields to override or add

        Example:
            CreateRemoteThreadEvent.from_call(
                call_event,
                start_address=call_event.args.get("StartRoutine", 0),
            )
        """
        return cls(
            evtid=call.evtid,
            timestamp=call.timestamp,
            pid=call.pid,
            target_pid=call.target_pid,
            target_tid=call.target_tid,
            process_name=call.process_name,
            **kwargs
        )

    def __post_init__(self):
        """
        Set seqid and Process from process tree.
        This way they are not serialized.
        """
        proc = None
        if self.pid and context.process_tree:
            proc = context.process_tree.get_process_for_evtid(self.pid, self.evtid)
            if not proc:
                proc = context.process_tree.get_process(self.pid)
            if proc:
                force_setattr(self, "seqid", proc.seqid)
        force_setattr(self, "source_process", proc)

        proc = None
        if self.target_pid and context.process_tree:
            proc = context.process_tree.get_process_for_evtid(self.target_pid, self.evtid)
            if not proc:
                proc = context.process_tree.get_process(self.target_pid)
            if proc:
                force_setattr(self, "target_seqid", proc.seqid)
        force_setattr(self, "target_process", proc)

        # Handle ImageLoadEvent - ProcessName might not be in the event but can be populated from process tree
        if not self.process_name and self.source_process and self.source_process.procname:
            force_setattr(self, "process_name", self.source_process.procname)
        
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
    # additional information obtained by drakvuf from call arguments
    dereferenced: Dict[str, Any] = field(name="Dereferenced", default_factory=dict)
    return_value: int = field(name="ReturnValue", default=0)


class MemoryEvent(Event):
    """Memory operation event."""

    action: MemoryAction = MemoryAction.WRITE
    base_address: int = field(name="BaseAddress", default=0)
    region_size: int = field(name="RegionSize", default=0)
    protection: int = field(name="Protection", default=0)
    # Optional metadata for resolved symbols (not serialized from JSON)
    symbols: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self):
        """Resolve symbols for this memory event."""
        # Call parent's __post_init__ first to set seqid and source_process
        super().__post_init__()

        # Resolve symbols if symbol_tracker is available
        try:
            from .plugins.detection.rules.symbol_tracker import symbol_tracker
            if symbol_tracker and self.target_seqid:
                resolved = symbol_tracker.resolve_symbols_in_range(
                    self.target_seqid,
                    self.base_address,
                    self.region_size if self.region_size > 0 else 1
                )
                self.symbols.extend(resolved)
        except Exception:
            # Symbol resolution might not be available during initialization
            pass


class Confidence(StrEnum):
    """Confidence level of a detection finding"""

    low = auto()
    medium = auto()
    high = auto()


class Determination(StrEnum):
    """Determination level of a detection finding"""

    legitimate = auto()
    interesting = auto()
    suspicious = auto()
    malicious = auto()


class FindingInstance(Struct, kw_only=True, omit_defaults=True, dict=True):
    """Single occurrence of a rule match."""

    evtid: int = field(name="EventUID", default=0)
    timestamp: str = field(name="TimeStamp", default="")
    process_name: str = field(name="ProcessName", default="")
    pid: int = field(name="PID", default=0)
    target_pid: Optional[int] = field(name="TargetPID", default=None)
    target_tid: Optional[int] = field(name="TargetTID", default=None)
    seqid: Optional[int] = field(name="SeqID", default=None)
    target_seqid: Optional[int] = field(name="TargetSeqID", default=None)
    base_address: Optional[int] = field(name="BaseAddress", default=None)
    region_size: Optional[int] = field(name="RegionSize", default=None)
    confidence: Confidence = Confidence.medium
    determination: Determination = Determination.interesting
    description: str = field(default="")
    caused_by: List[Event] = field(default_factory=list)


    def __post_init__(self):
        # Finding lifecycle management (not serialized)
        setattr(self, "superseded_by", None)
        setattr(self, "supersedes", None)

    @classmethod
    def from_events(
        cls,
        *events: Event,
        confidence: Confidence = Confidence.medium,
        determination: Determination = Determination.interesting,
        pid: Optional[int] = None,
        target_pid: Optional[int] = None,
        seqid: Optional[int] = None,
        target_seqid: Optional[int] = None,
        evtid: Optional[int] = None,
        description: str = "",
    ) -> FindingInstance:
        """
        Create a FindingInstance from one or more Events, automatically extracting metadata.

        Args:
            *events: One or more events that caused this finding instance
            confidence: Confidence level, default medium
            determination: Determination level, default interesting
            pid: Override source process ID (auto-extracted from first event if None)
            target_pid: Override target process ID (auto-extracted from first event if None)
            seqid: Override source process seqid (auto-extracted from first event if None)
            target_seqid: Override target process seqid (auto-extracted from first event if None)
            evtid: Override event ID (auto-extracted from first event if None)
            description: Optional description for this specific instance
        """
        caused_by = list(events)

        # Auto-extract metadata from events if not provided
        base_address = None
        region_size = None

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

            # Extract base_address and region_size from events
            for event in events:
                if hasattr(event, 'base_address') and event.base_address:
                    if base_address is None:
                        base_address = event.base_address
                    else:
                        base_address = min(base_address, event.base_address)
                if hasattr(event, 'region_size') and event.region_size:
                    if region_size is None:
                        region_size = event.region_size
                    else:
                        region_size = max(region_size, event.region_size)

        return cls(
            evtid=evtid,
            timestamp=events[0].timestamp if events else "",
            process_name=events[0].process_name if events else "",
            pid=pid,
            target_pid=target_pid,
            target_tid=events[0].target_tid if events else None,
            seqid=seqid,
            target_seqid=target_seqid,
            base_address=base_address,
            region_size=region_size,
            confidence=confidence,
            determination=determination,
            description=description,
            caused_by=caused_by,
        )


class FindingDefinition(Struct, kw_only=True, omit_defaults=True, dict=True):
    """Definition of a detection rule with metadata and instances."""

    title: str = ""
    description: str | None = None
    tags: List[str] = field(default_factory=list)
    author: str | None = None
    rule_id: str | None = None

    # Sigma-specific fields (null for Python rules)
    # Full sigma rule information for verification
    sigma_logsource: Dict[str, str | None] = field(default_factory=dict)  # {category, product, service, definition}
    sigma_detection: Dict[str, Any] = field(default_factory=dict)  # Full detection structure
    sigma_condition: str | None = None  # Original sigma rule condition expression
    drakvuf_event_type: str | None = None  # Converted event type name
    drakvuf_condition: str | None = None  # Converted condition as string

    instances: List[FindingInstance] = field(default_factory=list)

    def add_instance(self, instance: FindingInstance) -> None:
        """Add a finding instance to this definition."""
        if self.instances is None:
            object.__setattr__(self, 'instances', [])
        self.instances.append(instance)


# Backwards compatibility alias
Finding = FindingInstance

# ===== Sigma Category-Specific Events =====
# These events are designed specifically for sigma rules, one event per category
# They do NOT have action fields - each event type represents a single sigma category
# They only include fields that DRAKVUF can actually populate


class ProcessCreationEvent(Event):
    """Process creation event for sigma rules (process_creation category)."""

    # Fields populated by parser from procmon logs
    command_line: str = field(name="CommandLine", default="")
    ppid: int = field(name="PPID", default=0)  # Parent PID for process creation events


class FileCreateEvent(Event):
    """File creation event for sigma rules (file_create category)."""

    target_filename: str = field(name="FileName", default="")
    create_disposition: str = field(name="CreateDisposition", default="")


class FileDeleteEvent(Event):
    """File deletion event for sigma rules (file_delete category)."""

    target_filename: str = field(name="FileName", default="")


class FileChangeEvent(Event):
    """File change event for sigma rules (file_change category)."""

    target_filename: str = field(name="FileName", default="")


class FileAccessEvent(Event):
    """File access event for sigma rules (file_access category)."""

    file_name: str = field(name="FileName", default="")


class FileRenameEvent(Event):
    """File rename event for sigma rules (file_rename category)."""

    target_filename: str = field(name="FileName", default="")


class RegistrySetEvent(Event):
    """Registry set event for sigma rules (registry_set category)."""

    target_object: str = field(name="KeyPath", default="")
    details: str = field(name="ValueData", default="")


class RegistryDeleteEvent(Event):
    """Registry delete event for sigma rules (registry_delete category)."""

    target_object: str = field(name="KeyPath", default="")
    details: str = field(name="ValueData", default="")


class NetworkConnectionEvent(Event):
    """Network connection event for sigma rules (network_connection category)."""

    destination_ip: str = field(name="RemoteIp", default="")
    destination_port: int = field(name="RemotePort", default=0)
    destination_hostname: str = field(name="DnsName", default="")
    source_ip: str = field(name="LocalIp", default="")
    source_port: int = field(name="LocalPort", default=0)
    protocol: str = field(name="Protocol", default="")


class DnsQueryEvent(Event):
    """DNS query event for sigma rules (dns_query category)."""

    query_name: str = field(name="DnsName", default="")


class ImageLoadEvent(Event):
    """DLL/image load event for sigma rules (image_load category)."""

    image_loaded: str = field(name="DllName", default="")
    base_address: int = field(name="DllBase", default="")


class DllLoadedEvent(Event):
    """DLL loaded event from apimon with symbol RVA mappings."""

    dll_name: str = field(name="DllName", default="")
    dll_base: int = field(name="DllBase", default=0)
    rva: Dict[str, int] = field(name="Rva", default_factory=dict)


class RpcEvent(Event):
    """RPC call event from rpcmon for COM/DCOM detection."""

    interface_id: str = field(name="InterfaceId", default="")
    proc_num: int = field(name="ProcNum", default=0)
    method: str = field(name="Method", default="")


class CreateRemoteThreadEvent(Event):
    """Create remote thread event for sigma rules (create_remote_thread category)."""

    source_image: str = field(default="")
    target_image: str = field(default="")
    source_process_id: int = field(default=0)
    target_process_id: int = field(default=0)
    start_address: int = field(default=0)
    new_thread_id: int = field(default=0)
    source_command_line: str = field(default="")
    source_parent_image: str = field(default="")
    source_parent_command_line: str = field(default="")
    target_command_line: str = field(default="")
    target_parent_image: str = field(default="")
    target_parent_command_line: str = field(default="")


class ProcessAccessEvent(Event):
    """Process access event for sigma rules (process_access category)."""

    source_image: str = field(default="")
    target_image: str = field(default="")
    source_process_id: int = field(default=0)
    target_process_id: int = field(default=0)
    granted_access: str = field(default="")
    source_command_line: str = field(default="")


class PowerShellScriptEvent(Event):
    """PowerShell script event for sigma rules (powershell logsource category)."""

    script_content: str = field(default="")
    from_module: str = field(name="FromModule", default="")


class PipeCreateEvent(Event):
    """Named pipe creation event for sigma rules (pipe creation)."""

    pipe_name: str = field(name="PipeName", default="")


class DriverLoadEvent(Event):
    """Driver load event for sigma rules (driver load)."""

    driver_service_name: str = field(name="DriverServiceName", default="")


def make_serializable(obj: Any) -> Any:
    logger.warning(f"type: {type(obj)}")
    if isinstance(obj, Process):
        res = obj.as_dict()
    elif isinstance(obj, Struct):
        # {f: getattr(self, f) for f in self.__struct_fields__}
        res = {f: make_serializable(getattr(obj, f)) for f in self.__struct_fields__}
    elif isinstance(obj, list):
        res = [make_serializable(x) for x in obj]
    else:
        res = obj
    logger.warning(type(res))
    return res


def create_finding(
    title: str,
    *events: Event,
    description: str | None = None,
    instance_description: str | None = None,
    confidence: Confidence = Confidence.medium,
    tags: list = [],
    author: str | None = None,
    rule_id: str | None = None,
    sigma_logsource: dict = None,
    sigma_detection: dict = None,
    sigma_condition: str | None = None,
    drakvuf_event_type: str | None = None,
    drakvuf_condition: str | None = None,
) -> FindingInstance:
    """
    Create a finding definition (if not exists) and instance from events.

    This is the preferred way for Python rules to create findings.
    Automatically handles definition registry and instance creation.

    Args:
        title: Finding title
        *events: One or more events that caused this finding
        description: Optional description for FindingDefinition (general technique info)
        instance_description: Optional description for FindingInstance (specific occurrence)
        confidence: Confidence level, default medium
        tags: Rule tags
        author: Rule author
        rule_id: Rule ID
        sigma_logsource: Sigma logsource info (for sigma rules)
        sigma_detection: Full sigma detection structure (for sigma rules)
        sigma_condition: Original sigma condition expression (for sigma rules)
        drakvuf_event_type: Converted event type name (for sigma rules)
        drakvuf_condition: Converted condition string (for sigma rules)

    Returns:
        FindingInstance that was created and added to the definition
    """
    from . import context

    # Get or create definition
    key = (rule_id, title)
    if key not in context.finding_definitions:
        definition = FindingDefinition(
            title=title,
            description=description,
            tags=tags,
            author=author,
            rule_id=rule_id,
            sigma_logsource=sigma_logsource or {},
            sigma_detection=sigma_detection or {},
            sigma_condition=sigma_condition,
            drakvuf_event_type=drakvuf_event_type,
            drakvuf_condition=drakvuf_condition,
        )
        context.finding_definitions[key] = definition

    # Create instance
    instance = FindingInstance.from_events(
        *events,
        confidence=confidence,
        description=instance_description or "",
    )

    # Register findings on Process objects
    # Extract all involved processes from events
    for event in events:
        if hasattr(event, 'source_process') and event.source_process:
            event.source_process.findings.add((title, str(confidence)))
        if hasattr(event, 'target_process') and event.target_process:
            event.target_process.findings.add((title, str(confidence)))

    # Check for existing findings on same memory region and supersede lower-confidence ones
    # Calculate range for new finding
    new_base = None
    new_end = None
    target_pid = None

    for event in events:
        if hasattr(event, 'base_address') and event.base_address:
            if new_base is None:
                new_base = event.base_address
                new_end = event.base_address
        if hasattr(event, 'region_size') and event.region_size and new_end is not None:
            new_end = max(new_end, event.base_address + event.region_size)
        if hasattr(event, 'target_pid') and event.target_pid:
            target_pid = event.target_pid

    # Default to single address if no region_size
    if new_base is not None and new_end is None:
        new_end = new_base + 1

    if new_base is not None and new_end is not None and target_pid is not None:
        # Check if new finding has EXECUTE action
        new_has_exec = any(
            hasattr(e, 'action') and e.action == MemoryAction.EXECUTE
            for e in events
        )

        confidence_order = {'low': 0, 'medium': 1, 'high': 2}
        new_confidence_level = confidence_order.get(str(confidence), 0)

        # Find and supersede overlapping findings
        for existing_key, existing_definition in context.finding_definitions.items():
            for existing_instance in existing_definition.instances:
                if not hasattr(existing_instance, 'target_pid') or existing_instance.target_pid != target_pid:
                    continue

                # Get existing finding's range
                existing_base = getattr(existing_instance, 'base_address', None)
                existing_size = getattr(existing_instance, 'region_size', None)

                if existing_base is None:
                    continue

                existing_end = existing_base + 1  # Default to single address
                if existing_size:
                    existing_end = existing_base + existing_size
                # Also check caused_by events for range info
                for e in getattr(existing_instance, 'caused_by', []):
                    if hasattr(e, 'base_address') and e.base_address:
                        e_end = e.base_address + 1
                        if hasattr(e, 'region_size') and e.region_size:
                            e_end = e.base_address + e.region_size
                        existing_end = max(existing_end, e_end)

                # Check for overlap
                if not (new_base < existing_end and new_end > existing_base):
                    continue

                # Check if existing finding has EXECUTE
                existing_has_exec = any(
                    hasattr(e, 'action') and e.action == MemoryAction.EXECUTE
                    for e in existing_instance.caused_by
                )

                # EXECUTE supersedes non-EXECUTE
                should_supersede = False
                if new_has_exec and not existing_has_exec:
                    should_supersede = True
                    reason = "has EXECUTE"
                elif new_confidence_level > confidence_order.get(str(existing_instance.confidence), 0):
                    should_supersede = True
                    reason = f"higher confidence ({confidence} > {existing_instance.confidence})"

                if should_supersede:
                    setattr(existing_instance, 'superseded_by', instance)
                    if instance.supersedes is None:
                        setattr(instance, 'supersedes', [])
                    instance.supersedes.append(existing_instance)
                    logger.info(
                        f"Superseding finding {existing_instance.evtid} (confidence={existing_instance.confidence}) "
                        f"with {instance.evtid} (confidence={confidence}, {reason}) "
                        f"for overlapping region [0x{new_base:x}, 0x{new_end:x})"
                    )

    # Add instance to definition
    context.finding_definitions[key].add_instance(instance)

    return instance


def get_active_findings() -> List[FindingInstance]:
    """Get only non-superseded findings for reporting."""
    active_findings = []
    for definition in context.finding_definitions.values():
        for instance in definition.instances:
            if instance.superseded_by is None:
                active_findings.append(instance)
    return active_findings
 
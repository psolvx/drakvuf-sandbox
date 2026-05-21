"""Parser for DRAKVUF logs."""

import logging
from pathlib import Path
from typing import Any, Iterator, Optional, Union

import msgspec

from .models import (
    Call,
    Event,
    # Sigma category-specific events
    ProcessCreationEvent,
    FileCreateEvent,
    FileDeleteEvent,
    FileChangeEvent,
    FileAccessEvent,
    FileRenameEvent,
    RegistrySetEvent,
    RegistryDeleteEvent,
    NetworkConnectionEvent,
    DnsQueryEvent,
    ImageLoadEvent,
    DllLoadedEvent,
    RpcEvent,
)
from .path_utils import normalize_paths_recursive

logger = logging.getLogger(__name__)


def _convert_hex(obj: Any) -> Any:
    """Recursively convert hex strings to int."""
    if isinstance(obj, str):
        if obj.startswith(("0x", "-0x")):
            try:
                return int(obj, 16)
            except ValueError:
                return obj
        return obj
    elif isinstance(obj, dict):
        return {k: _convert_hex(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_convert_hex(v) for v in obj]
    return obj


def _preprocess_dict(raw: dict) -> dict:
    """Preprocess a raw dict before msgspec.convert.

    Handles:
    - Hex strings -> int
    - Windows paths -> normalized DOS format (smart detection)
    - Arguments: list -> dict for apimon
    - Syscalls Extra: extracts target_pid, target_tid, dereferenced values
    """
    # Convert hex strings to int for known hex fields
    for key in ("EventUID", "ReturnValue", "DllBase"):
        if key in raw and isinstance(raw[key], str):
            raw[key] = int(raw[key], 16)

    plugin = raw.get("Plugin", "")

    # Normalize Windows paths throughout the entire structure
    # Uses smart pattern detection to find paths anywhere (nested, escaped, etc.)
    # Skip normalization for regmon - registry paths should not be converted to C:\REGISTRY\...
    if plugin != "regmon":
        raw = normalize_paths_recursive(raw)

    # Handle apimon Arguments (list -> dict)
    args = raw.get("Arguments")
    if isinstance(args, list):
        raw["Arguments"] = dict(arg.split("=", 1) for arg in args if "=" in arg)

    # Convert hex strings in Arguments and Extra dicts recursively
    for dict_key in ("Arguments", "Extra"):
        if dict_key in raw and isinstance(raw[dict_key], dict):
            raw[dict_key] = _convert_hex(raw[dict_key])

    # Handle Extra field for syscall
    if plugin == "syscall":
        extra = raw.get("Extra", {})
        dereferenced = {}
        target_pid = None
        target_tid = None

        for key, value in extra.items():
            if key.endswith("_PID"):
                target_pid = value if isinstance(value, int) else _convert_hex(value)
            elif key.endswith("_TID"):
                target_tid = value if isinstance(value, int) else _convert_hex(value)
            elif key.startswith("*"):
                dereferenced[key[1:]] = value
            else:
                dereferenced[key] = value

        if dereferenced:
            raw["Dereferenced"] = dereferenced
        if target_pid is not None:
            raw["TargetPID"] = target_pid
        if target_tid is not None:
            raw["TargetTID"] = target_tid

    return raw


_decoder = msgspec.json.Decoder()

# Track the maximum EventUID seen so far for auto-assignment
_max_seen_eventuid: int = 0


def _assign_eventuid(raw: dict) -> dict:
    """Assign auto-incremented EventUID to events that don't have one.

    Continues from the maximum EventUID seen in the log so far.
    """
    global _max_seen_eventuid
    if "EventUID" not in raw:
        raw = raw.copy()  # Don't mutate original
        raw["EventUID"] = _max_seen_eventuid + 1
        _max_seen_eventuid += 1
    else:
        # Update max to be at least this EventUID
        evtid = raw["EventUID"]
        if isinstance(evtid, int) and evtid > _max_seen_eventuid:
            _max_seen_eventuid = evtid
    return raw


def parse_entry(line: bytes) -> Optional[Event]:
    """Parse a single JSON line into a Call or Event object."""
    try:
        raw = _decoder.decode(line)
        if not isinstance(raw, dict):
            return None

        # Assign EventUID if missing (e.g., for dll_loaded events)
        raw = _assign_eventuid(raw)

        plugin = raw.get("Plugin", "")
        event = raw.get("Event", "")

        raw = _preprocess_dict(raw)

        match (plugin, event):
            # Syscall and apimon (api_called) create Call events
            case ("syscall", _):
                return msgspec.convert(raw, Call)
            case ("apimon", "api_called"):
                return msgspec.convert(raw, Call)

            # apimon dll_discovered creates ImageLoadEvent
            case ("apimon", "dll_discovered"):
                return msgspec.convert(raw, ImageLoadEvent)

            # apimon dll_loaded creates DllLoadedEvent with RVA mappings
            case ("apimon", "dll_loaded"):
                evt = msgspec.convert(raw, DllLoadedEvent)
                logger.info(f"dll loaded {evt}")
                return evt

            # procmon creates ProcessCreationEvent
            case ("procmon", _):
                return _parse_procmon(raw)

            # socketmon creates network events
            case ("socketmon", _):
                return _parse_socketmon(raw)

            # filetracer creates file events
            case ("filetracer", _):
                return _parse_filetracer(raw)

            # regmon creates registry events
            case ("regmon", _):
                return _parse_regmon(raw)

            # rpcmon creates RPC events
            case ("rpcmon", _):
                return _parse_rpcmon(raw)

            case _:
                return None

    except msgspec.DecodeError as e:
        logger.exception(f"Failed to decode entry: {line} {e}", exc_info=True)
        return None
    except Exception as e:
        logger.exception(f"Failed to parse entry: {line} {e}", exc_info=True)
        return None


def _parse_socketmon(raw: dict) -> Optional[Event]:
    """Parse socketmon entry - returns category-specific network events."""
    method = raw.get("Method", "")

    if method == "DnsQueryEx":
        return msgspec.convert(raw, DnsQueryEvent)
    elif "Tcp" in method or "Udp" in method:
        return msgspec.convert(raw, NetworkConnectionEvent)
    else:
        return None


def _parse_filetracer(raw: dict) -> Event:
    """Parse filetracer entry - returns category-specific file events."""
    method = raw.get("Method", "")
    create_disposition = raw.get("CreateDisposition", "")

    # Determine event class based on method and disposition
    if method == "NtCreateFile":
        # Only treat as FileCreateEvent for actual creation operations
        # FILE_OPEN and FILE_OVERWRITE are file access, not creation

        # Handle combined dispositions (bitwise OR): "FILE_OPEN | FILE_OVERWRITE | FILE_OVERWRITE_IF"
        dispositions = [d.strip() for d in create_disposition.split("|")]

        # Check if any disposition indicates pure file access (not creation)
        pure_access_dispositions = {"FILE_OPEN", "FILE_OVERWRITE"}
        creation_dispositions = {"FILE_SUPERSEDE", "FILE_CREATE", "FILE_OPEN_IF", "FILE_OVERWRITE_IF"}

        # Determine what type of operation this is
        has_creation = any(d in creation_dispositions for d in dispositions)
        has_pure_access = any(d in pure_access_dispositions for d in dispositions)

        if has_pure_access and not has_creation:
            # Only pure access flags (FILE_OPEN, FILE_OVERWRITE) - not creation
            return None
        elif has_creation:
            # Has at least one creation flag - treat as FileCreateEvent
            event_class = FileCreateEvent
        else:
            # Empty or unknown dispositions - treat conservatively as creation
            event_class = FileCreateEvent
    elif method == "NtOpenFile":
        # NtOpenFile is always just opening, never creating
        return None
    elif method == "NtDeleteFile":
        event_class = FileDeleteEvent
    elif method == "NtSetInformationFile":
        event_class = FileChangeEvent
    elif method in ("NtQueryAttributesFile", "NtQueryFullAttributesFile"):
        event_class = FileAccessEvent
    else:
        return None

    if event_class is None:
        return None

    return msgspec.convert(raw, event_class)


def _parse_regmon(raw: dict) -> Optional[Event]:
    """Parse regmon entry - returns registry events for set/delete operations."""
    method = raw.get("Method", "")

    # Filter out read operations to reduce noise
    if method in ("NtOpenKey", "NtOpenKeyEx", "NtQueryKey", "NtQueryValueKey", "NtEnumerateKey"):
        return None

    # Map write operations to event types
    if method in ("NtCreateKey", "NtSetValueKey"):
        event_class = RegistrySetEvent
    elif method in ("NtDeleteValueKey", "NtDeleteKey"):
        event_class = RegistryDeleteEvent
    else:
        return None

    # Build full registry path (Key + ValueName)
    # IMPORTANT: Don't use the normalized Key from preprocess_dict - use original
    # Registry paths should NOT be converted to C:\REGISTRY\MACHINE\...
    # We need to get the original Key before path normalization
    from .path_utils import normalize_registry_path, normalize_windows_path, looks_like_windows_path

    key = raw.get("Key", "")
    value_name = raw.get("ValueName")
    value_data = raw.get("Value") or ""

    # Normalize registry path to Windows shorthand format (HKLM, HKU, etc.)
    key_normalized = normalize_registry_path(key)

    if value_name:
        key_path = f"{key_normalized}\\{value_name}"
    else:
        key_path = key_normalized

    # Normalize registry value if it looks like a Windows path
    # Registry values can contain file paths that need normalization
    if value_data and looks_like_windows_path(value_data):
        value_data = normalize_windows_path(value_data)

    # Prepare event data
    event_data = raw.copy()
    event_data["KeyPath"] = key_path
    event_data["ValueData"] = value_data

    return msgspec.convert(event_data, event_class)


def _parse_rpcmon(raw: dict) -> Optional[RpcEvent]:
    """Parse rpcmon entry - returns RpcEvent for COM/DCOM detection."""
    # Extract InterfaceId from Extra (list of dicts)
    # Format: [{"InterfaceId": "\"00020400-0000-0000-C000-000000000046\""}]
    extra = raw.get("Extra", [])
    interface_id = ""
    if isinstance(extra, list) and extra:
        first_extra = extra[0]
        if isinstance(first_extra, dict):
            interface_id = first_extra.get("InterfaceId", "")
            # Strip quotes if present
            if interface_id and interface_id.startswith('"'):
                interface_id = interface_id.strip('"')

    # Extract ProcNum from ExtraNum (list of dicts)
    # Format: [{"ProcNum": 6}]
    extra_num = raw.get("ExtraNum", [])
    proc_num = 0
    if isinstance(extra_num, list) and extra_num:
        first_extra_num = extra_num[0]
        if isinstance(first_extra_num, dict):
            proc_num = first_extra_num.get("ProcNum", 0)

    event_data = raw.copy()
    event_data["InterfaceId"] = interface_id
    event_data["ProcNum"] = proc_num

    return msgspec.convert(event_data, RpcEvent)


def _parse_procmon(raw: dict) -> Optional[ProcessCreationEvent]:
    """Parse procmon entry - returns ProcessCreationEvent representing the NEW process being created."""
    method = raw.get("Method", "")

    # Only parse process creation methods
    if method not in ("NtCreateUserProcess", "NtCreateProcessEx"):
        return None

    # Remap fields to represent the NEW process being created (not the parent)
    # procmon log structure:
    # - PID/ProcessName: PARENT process
    # - NewPid: CHILD process being created
    # - CommandLine: CHILD's command line
    # - ImagePathName: CHILD's image path (may be missing for NtCreateProcessEx)
    image_path = raw.get("ImagePathName")
    if not image_path:
        # For NtCreateProcessEx, ImagePathName might be missing
        # Try to extract from CommandLine
        command_line = raw.get("CommandLine", "")
        if command_line:
            # Extract first argument as image path
            parts = command_line.split(maxsplit=1)
            image_path = parts[0] if parts else None
        else:
            # Last resort: use parent process name + " (child)"
            image_path = f"{raw.get('ProcessName', 'unknown')} (child)"

    if not image_path:
        return None  # Can't create event without process name

    event_data = {
        "EventUID": raw.get("EventUID"),
        "TimeStamp": raw.get("TimeStamp"),
        "PID": raw.get("NewPid"),  # NEW process PID
        "ProcessName": image_path,  # NEW process name
        "CommandLine": raw.get("CommandLine", ""),  # NEW process command line
        "PPID": raw.get("PID"),  # Store parent PID for process tree lookup
    }

    return msgspec.convert(event_data, ProcessCreationEvent)


def parse_file(log_file: Union[str, Path]) -> Iterator[Event]:
    """Parse a log file and yield Call/Event objects."""
    log_path = Path(log_file)

    with log_path.open("rb") as f:
        for line_no, line in enumerate(f, start=1):
            try:
                line = line.strip()
                if not line:
                    continue

                item = parse_entry(line)
                if item is not None:
                    yield item

            except Exception:
                logger.exception(f"Unexpected error at line {line_no} in {log_path}")

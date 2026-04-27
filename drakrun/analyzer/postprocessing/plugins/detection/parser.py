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
)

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
    - Arguments: list -> dict for apimon
    - Syscalls Extra: extracts target_pid, target_tid, dereferenced values
    """
    # Convert hex strings to int for known hex fields
    for key in ("EventUID", "ReturnValue"):
        if key in raw and isinstance(raw[key], str):
            raw[key] = int(raw[key], 16)

    plugin = raw.get("Plugin", "")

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


def parse_entry(line: bytes) -> Optional[Event]:
    """Parse a single JSON line into a Call or Event object."""
    try:
        raw = _decoder.decode(line)
        if not isinstance(raw, dict):
            return None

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

            # procmon creates ProcessCreationEvent
            case ("procmon", _):
                return _parse_procmon(raw)

            # socketmon creates network events
            case ("socketmon", _):
                return _parse_socketmon(raw)

            # filetracer creates file events
            case ("filetracer", _):
                return _parse_filetracer(raw)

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

    # Map methods to event types
    if method == "NtCreateFile":
        event_class = FileCreateEvent
    elif method == "NtDeleteFile":
        event_class = FileDeleteEvent
    elif method == "NtSetInformationFile":
        event_class = FileChangeEvent
    elif method in ("NtQueryAttributesFile", "NtQueryFullAttributesFile"):
        event_class = FileAccessEvent
    elif method == "NtOpenFile":
        event_class = FileAccessEvent  # Open is a type of access
    else:
        return None

    return msgspec.convert(raw, event_class)


def _parse_procmon(raw: dict) -> Optional[ProcessCreationEvent]:
    """Parse procmon entry - returns ProcessCreationEvent."""
    method = raw.get("Method", "")

    # Only parse process creation methods
    if method not in ("NtCreateUserProcess", "NtCreateProcessEx"):
        return None

    # Normalize command line - remove \??\ prefix from NT paths
    command_line = raw.get("CommandLine", "")
    if command_line.startswith("\\??\\"):
        raw["CommandLine"] = command_line[4:]

    return msgspec.convert(raw, ProcessCreationEvent)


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

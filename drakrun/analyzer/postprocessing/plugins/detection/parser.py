"""Parser for DRAKVUF logs."""

import logging
from pathlib import Path
from typing import Any, Iterator, Optional, Union

import msgspec

from .models import (
    Call,
    DllEvent,
    FileAction,
    FileEvent,
    NetworkAction,
    NetworkEvent,
    ProcessAction,
    ProcessEvent,
)

# Union type for all items to parse
Item = Union[Call, FileEvent, NetworkEvent, DllEvent, ProcessEvent]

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
            raw["dereferenced"] = dereferenced
        if target_pid is not None:
            raw["target_pid"] = target_pid
        if target_tid is not None:
            raw["target_tid"] = target_tid

    return raw


_decoder = msgspec.json.Decoder()


def parse_entry(line: bytes) -> Optional[Item]:
    """Parse a single JSON line into a Call or Event object."""
    try:
        raw = _decoder.decode(line)
        if not isinstance(raw, dict):
            return None

        plugin = raw.get("Plugin", "")
        event = raw.get("Event", "")

        raw = _preprocess_dict(raw)

        match (plugin, event):
            case ("syscall", _):
                return msgspec.convert(raw, Call)

            case ("apimon", "api_called"):
                return msgspec.convert(raw, Call)

            case ("apimon", "dll_discovered"):
                return msgspec.convert(raw, DllEvent)

            case ("procmon", _):
                return _parse_procmon(raw)

            case ("socketmon", _):
                return _parse_socketmon(raw)

            case ("filetracer", _):
                return _parse_filetracer(raw)

            case _:
                return None

    except msgspec.DecodeError as e:
        logger.exception(f"Failed to decode entry: {e}")
        return None
    except Exception as e:
        logger.exception(f"Failed to parse entry: {e}")
        return None


def _parse_socketmon(raw: dict) -> Optional[NetworkEvent]:
    """Parse socketmon entry."""
    method = raw.get("Method", "")

    if method == "DnsQueryEx":
        action = NetworkAction.DNS_QUERY
    elif "Tcp" in method:
        action = NetworkAction.CONNECT
    elif "Udp" in method:
        action = NetworkAction.SEND
    else:
        return None

    raw = _preprocess_dict(raw)
    raw["action"] = action
    return msgspec.convert(raw, NetworkEvent)


_FILE_ACTION_MAP: dict[str, FileAction] = {
    "NtCreateFile": FileAction.CREATE,
    "NtOpenFile": FileAction.OPEN,
    "NtReadFile": FileAction.READ,
    "NtWriteFile": FileAction.WRITE,
    "NtDeleteFile": FileAction.DELETE,
    "NtQueryAttributesFile": FileAction.QUERY,
    "NtQueryFullAttributesFile": FileAction.QUERY,
    "NtQueryInformationFile": FileAction.QUERY,
    "NtSetInformationFile": FileAction.MODIFY,
}


def _parse_filetracer(raw: dict) -> FileEvent:
    """Parse filetracer entry."""
    method = raw.get("Method", "")
    action = _FILE_ACTION_MAP.get(method, FileAction.OPEN)

    raw = _preprocess_dict(raw)
    raw["action"] = action
    return msgspec.convert(raw, FileEvent)


def _parse_procmon(raw: dict) -> Optional[ProcessEvent]:
    """Parse procmon entry for process creation events."""
    method = raw.get("Method", "")

    # Only parse process creation methods
    if method not in ("NtCreateUserProcess", "NtCreateProcessEx"):
        return None

    raw = _preprocess_dict(raw)
    raw["action"] = ProcessAction.CREATE
    raw["source_pid"] = raw.get("PID", 0)

    # Target PID is available as "NewPid" in procmon output
    target_pid = raw.get("NewPid")
    if target_pid is None:
        target_pid = raw.get("target_pid", 0)
    raw["target_pid"] = target_pid if target_pid is not None else 0

    # Get and normalize command line
    # Remove the \??\ prefix from NT paths
    command_line = raw.get("CommandLine", "")
    if command_line.startswith("\\??\\"):
        command_line = command_line[4:]
    raw["command_line"] = command_line

    return msgspec.convert(raw, ProcessEvent)


def parse_file(log_file: Union[str, Path]) -> Iterator[Item]:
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

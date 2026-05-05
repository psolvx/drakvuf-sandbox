"""Smart Windows path detection using heuristics instead of field names."""

import re
from typing import Any, Optional

# Patterns that suggest a string is a Windows path
PATH_PATTERNS = [
    # Drive letter + path: C:\Windows\...
    r'^[A-Za-z]:\\',
    # Device prefix: \??\C:\...
    r'^\?\?\\[A-Za-z]:',
    # NT device path: \Device\HarddiskVolume
    r'^\\Device\\HarddiskVolume',
    # Relative path with backslashes: \Windows\System32\...
    r'^\\[^\\]',  # Single backslash start (not UNC)
    # UNC path: \\Server\Share\...
    r'^\\\\[^\\]',
    # Contains Windows path components: ...\Windows\System32\...
    r'\\Windows\\(System32|SysWOW64|Program Files)',
]

# File extensions commonly found in Windows paths
WINDOWS_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.drv', '.ocx',
    '.mum', '.inf', '.cat', '.manifest',
    '.exe.config', '.dll.config',
    '.ps1', '.bat', '.cmd', '.vbs',
    '.reg', '.pol', '.ini', '.xml',
}

def looks_like_windows_path(s: str) -> bool:
    """
    Determine if a string looks like a Windows path using heuristics.

    This is more robust than checking field names - it works for any field
    and catches paths in unexpected places (Arguments, nested structures, etc.)

    Args:
        s: String to check

    Returns:
        True if the string appears to be a Windows path
    """
    if not s or not isinstance(s, str):
        return False

    # Check against path patterns
    for pattern in PATH_PATTERNS:
        if re.match(pattern, s):
            return True

    # Check for file extensions (but require some path structure)
    # Avoid matching plain filenames like "notepad.exe"
    if '\\' in s or '/' in s:  # Has path separator
        for ext in WINDOWS_EXTENSIONS:
            if s.lower().endswith(ext):
                return True

    # Check for multiple consecutive backslashes (escaped paths)
    if '\\\\' in s and ('\\Windows\\' in s or '\\System32\\' in s):
        return True

    return False


def normalize_if_path(value: Any, context: str = "") -> Any:
    """
    Normalize a value if it appears to be a Windows path.

    Args:
        value: Value to potentially normalize
        context: Optional context (field name, parent structure) for debugging

    Returns:
        Normalized path if it looks like a path, original value otherwise
    """
    if not isinstance(value, str):
        return value

    if not looks_like_windows_path(value):
        return value

    # It looks like a path, normalize it
    return normalize_windows_path(value)


def normalize_windows_path(path: str) -> str:
    """
    Normalize Windows paths to consistent DOS drive letter format.

    Handles all the complex formats from DRAKVUF logs:
    - \\??\\C:\\Windows\\... -> C:\\Windows\\...
    - \\Device\\HarddiskVolume3\\... -> C:\\...
    - \\Windows\\System32\\... -> C:\\Windows\\System32\\...
    - C:\\\\Windows\\\\system32\\\\... -> C:\\Windows\\system32\\... (escaped)
    - @C:\\Windows\\system32\\file.dll,-400 -> @C:\\Windows\\system32\\file.dll,-400 (resource)

    Args:
        path: Windows path in any format

    Returns:
        Normalized path in DOS format
    """
    if not path or not isinstance(path, str):
        return path

    original = path

    # Handle resource strings: @C:\path\file.dll,-123
    if path.startswith("@") and ":" in path and "\\" in path:
        match = re.match(r"@([A-Za-z]:\\\\[^,]+)(.*)", path)
        if match:
            path_part = match.group(1)
            suffix = match.group(2)
            path_part = _normalize_path_string(path_part)
            return f"@{path_part}{suffix}"

    # Remove \??\ prefix
    if path.startswith("\\??\\"):
        path = path[4:]

    # Handle NT device paths
    if path.startswith("\\Device\\HarddiskVolume"):
        match = re.match(r"\\Device\\HarddiskVolume(\d+)(.*)", path)
        if match:
            volume_num = int(match.group(1))
            drive_letter = _volume_to_drive_letter(volume_num)
            return f"{drive_letter}:{match.group(2)}"

    # Unescape double backslashes: C:\\\\Windows\\\\ -> C:\\Windows\\
    path = _unescape_backslashes(path)

    # Handle relative paths: \Windows\System32\ -> C:\Windows\System32\
    if path.startswith("\\") and not path.startswith("\\\\") and ":" not in path:
        path = f"C:{path}"

    return path


def _normalize_path_string(path: str) -> str:
    """Helper to normalize a path string without special prefixes."""
    # Remove \??\ prefix
    if path.startswith("\\??\\"):
        path = path[4:]

    # Handle NT device paths
    if path.startswith("\\Device\\HarddiskVolume"):
        match = re.match(r"\\Device\\HarddiskVolume(\d+)(.*)", path)
        if match:
            return f"{_volume_to_drive_letter(int(match.group(1)))}:{match.group(2)}"

    # Handle relative paths
    if path.startswith("\\") and not path.startswith("\\\\") and ":" not in path:
        return f"C:{path}"

    # Unescape if needed
    path = _unescape_backslashes(path)

    return path


def _unescape_backslashes(path: str) -> str:
    r"""
    Unescape double backslashes from argument strings.

    Converts: C:\\Windows\\system32\\file.dll -> C:\Windows\system32\file.dll
    This handles JSON-escaped backslashes that appear in DRAKVUF log arguments.

    Also handles mixed escaping like: C:\Users\...\file.dll -> C:\Users\...\file.dll
    """
    if not path:
        return path

    # Use regex to replace all occurrences of 2+ backslashes with single backslash
    # This handles double, triple, or more backslashes
    # But preserves single backslashes that are already correct
    path = re.sub(r'\\{2,}', r'\\', path)

    return path


def _volume_to_drive_letter(volume_num: int) -> str:
    """
    Convert volume number to drive letter.

    Maps NT device volumes to drive letters:
    HarddiskVolume1 -> B (reserved/EFI partition, typically no drive letter)
    HarddiskVolume2 -> C (system drive, most common)
    HarddiskVolume3 -> D
    HarddiskVolume4 -> E, etc.
    """
    # Offset by 1 to skip A: HarddiskVolume1 -> B, HarddiskVolume2 -> C, etc.
    return chr(ord('A') + volume_num)


def normalize_paths_recursive(obj: Any) -> Any:
    """
    Recursively find and normalize Windows paths in any data structure.

    This uses heuristics to detect paths instead of relying on field names,
    making it robust and future-proof.

    Args:
        obj: Object to process (dict, list, str, or other)

    Returns:
        Object with all detected paths normalized
    """
    if isinstance(obj, dict):
        return {k: normalize_paths_recursive(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [normalize_paths_recursive(item) for item in obj]
    elif isinstance(obj, str):
        return normalize_if_path(obj)
    else:
        return obj


# Integration with parser.py
def _preprocess_dict(raw: dict) -> dict:
    """Preprocess a raw dict before msgspec.convert."""
    # Convert hex strings
    result = _convert_hex(raw)

    # Normalize ALL paths using smart detection
    result = normalize_paths_recursive(result)

    # Continue with other preprocessing...
    return result


def normalize_registry_path(path: str) -> str:
    """
    Normalize registry paths from NT format to Windows shorthand format.

    Converts:
    - \\REGISTRY\\MACHINE\\SOFTWARE\\... -> HKLM\\SOFTWARE\\...
    - \\REGISTRY\\USER\\S-1-5-...\\... -> HKU\\S-1-5-...\\...
    - \\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet -> HKLM\\System\\CurrentControlSet

    Args:
        path: Registry path in NT format

    Returns:
        Normalized registry path in Windows shorthand format
    """
    if not path or not isinstance(path, str):
        return path

    # Convert to uppercase for consistent matching
    original = path
    path = path.upper()

    # Handle \\REGISTRY\\MACHINE -> HKLM
    if path.startswith("\\REGISTRY\\MACHINE"):
        return path.replace("\\REGISTRY\\MACHINE", "HKLM")

    # Handle \\REGISTRY\\USER -> HKU
    if path.startswith("\\REGISTRY\\USER"):
        return path.replace("\\REGISTRY\\USER", "HKU")

    # Already normalized or unknown format
    return original


def normalize_process_tree_paths(process_tree) -> None:
    """
    Normalize Windows paths in process tree procnames.

    This ensures that paths like \\Device\\HarddiskVolume2\\Windows\\explorer.exe
    are normalized to C:\\Windows\\explorer.exe so that sigma rule exclusions work correctly.

    Args:
        process_tree: ProcessTree object to normalize in-place
    """
    # Check if process_tree has the expected structure
    if not process_tree or not hasattr(process_tree, 'processes'):
        return

    try:
        processes = process_tree.processes
        # Try to get the first item to verify it's iterable
        iter(processes)
    except (AttributeError, TypeError, StopIteration):
        return

    for process in processes:
        if hasattr(process, 'procname') and process.procname:
            normalized = normalize_windows_path(process.procname)
            if normalized != process.procname:
                # Update procname in-place
                object.__setattr__(process, 'procname', normalized)

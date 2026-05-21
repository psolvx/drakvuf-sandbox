"""Process analysis utilities for false positive filtering."""

import re
from typing import Optional

from ...process_tree import Process


def is_system_process(proc: Process) -> bool:
    """Check if process is a Windows system process using full path."""
    if not proc or not proc.procname:
        return False

    proc_path_lower = proc.procname.lower()

    # Only use full path checks - no name-only checks
    return any(path in proc_path_lower for path in [
        '\\windows\\system32\\',
        '\\windows\\syswow64\\',
    ])


def is_legitimate_file_execution(file_path: str, source_proc: Process) -> bool:
    """Check if this is a known legitimate file execution pattern."""
    if not source_proc or not file_path:
        return False

    file_lower = file_path.lower()
    source_lower = source_proc.procname.lower()

    # Google Updater: temp files spawned by GoogleUpdater
    # C:\Windows\SystemTemp\GoogleUpdater_chrome_Unpacker_BeginUnzipping1524_2010314374\UpdaterSetup.exe
    # C:\Windows\SystemTemp\Google4956_282003969\bin\updater.exe
    if re.search(r'\\windows\\systemtemp\\google.*\\(updatersetup\.exe|updater\.exe)$', file_lower):
        if '\\google\\google updater\\' in source_lower:
            return True

    # Google Updater: temp updater spawning installed updater, or vice versa
    # Any updater.exe from GoogleUpdater paths executing another GoogleUpdater path
    if 'updater.exe' in file_lower and 'updater.exe' in source_lower:
        if '\\google\\' in file_lower and '\\google\\' in source_lower:
            return True

    # Windows Defender: definition updates
    # C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{GUID}\mpengine.dll
    if '\\windows defender\\definition updates\\' in file_lower:
        if '\\windows defender\\platform\\' in source_lower and 'msmpeng.exe' in source_lower:
            return True

    # Windows Defender: patch updates
    # C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.449.457.0.exe
    if re.search(r'\\windows\\softwaredistribution\\download\\install\\am_delta_patch_.*\.exe$', file_lower):
        if '\\system32\\mpsigstub.exe' in source_lower:
            return True

    return False


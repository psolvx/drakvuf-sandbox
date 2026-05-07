"""Transform Call events into category-specific events for sigma rules."""

from typing import Optional

from ..expr import f
from ..models import (
    Call,
    CreateRemoteThreadEvent,
    ProcessAccessEvent,
    PowerShellScriptEvent,
    PipeCreateEvent,
    DriverLoadEvent,
)
from ..registry import rule
from .base import BaseRule, on

import logging

logger = logging.getLogger(__name__)


@rule
class CallTransformers(BaseRule):
    """Transform Call events into sigma-compatible events."""

    @on(Call, f.method.isin(("NtCreateThreadEx", "NtCreateThread")))
    def transform_create_remote_thread(self, call: Call) -> Optional[CreateRemoteThreadEvent]:
        """Transform NtCreateThreadEx syscall into CreateRemoteThreadEvent."""

        if not (call.target_pid and call.target_pid != call.pid):
            return None

        return CreateRemoteThreadEvent.from_call(
            call,
            source_process_id=call.pid,
            target_process_id=call.target_pid,
            start_address=call.args.get("StartRoutine", 0),
            new_thread_id=call.args.get("ThreadId", 0),
        )

    @on(Call, f.method == "NtOpenProcess") # include NtAlpcOpenSenderProcess?
    def transform_process_access(self, call: Call) -> Optional[ProcessAccessEvent]:
        """Transform NtOpenProcess syscall into ProcessAccessEvent."""

        if not (call.target_pid and call.target_pid != call.pid):
            return None

        return ProcessAccessEvent.from_call(
            call,
            source_process_id=call.pid,
            target_process_id=call.target_pid,
            granted_access=call.args.get("DesiredAccess", ""),
        )

    @on(Call, (f.method.isin(("AmsiScanBuffer", "AmsiScanString", "ScanContent"))) & (f.plugin == "apimon"))
    def transform_powershell_script(self, call: Call) -> Optional[PowerShellScriptEvent]:
        """Transform PowerShell-related apimon calls into PowerShellScriptEvent.

        Handles:
        - AmsiScanBuffer: PowerShell scanning buffer/script content
        - AmsiScanString: Script scanning a string
        - ScanContent: PowerShell scanning content
        """
        logger.info(call)

        # Only process calls from PowerShell-related modules
        from_module = call.args.get("FromModule", "")
        #if not from_module:
        #    return None

        from_module_lower = from_module.lower()
        #if "powershell" not in from_module_lower and "system.management.automation" not in from_module_lower:
        #    return None

        # Extract script content from arguments
        # Format: '0x166c10e1780:"content"' or '0x166c10d47b0:"C:\\\\path"'
        script_content = ""
        for i in range(len(call.args)):
            arg_key = f"Arg{i}"
            if arg_key in call.args:
                arg_value = call.args[arg_key]
                if isinstance(arg_value, str) and ":" in arg_value:
                    parts = arg_value.split(":", 1)
                    if len(parts) == 2 and parts[1]:
                        content = parts[1]
                        # Strip surrounding quotes: "..."
                        if len(content) >= 2 and content[0] == '"' and content[-1] == '"':
                            content = content[1:-1]
                        if content and len(content) > len(script_content):
                            script_content = content

        if not script_content:
            return None

        # Filter out known benign PowerShell module manifests that appear in every session
        # These are module metadata files (.psd1), not actual scripts
        known_manifests = [
            "Microsoft.PowerShell.Management",  # Shown in example
            "Microsoft.PowerShell.Security",
            "Microsoft.PowerShell.Utility",
            "Microsoft.PowerShell.Core",
            # Add more as needed
        ]

        # Check if content is a module manifest (starts with @{) and contains known module name
        if script_content.lstrip().startswith("@{"):
            for known_module in known_manifests:
                if known_module in script_content:
                    logger.debug(f"Filtering out known benign PowerShell manifest: {known_module}")
                    return None

        logger.info(f"extracted script content {script_content}")
        return PowerShellScriptEvent.from_call(
            call,
            script_content=script_content,
            from_module=from_module,
        )

    @on(Call, f.method == "NtCreateNamedPipeFile")
    def transform_pipe_create(self, call: Call) -> Optional[PipeCreateEvent]:
        """Transform NtCreateNamedPipeFile syscall into PipeCreateEvent.

        Extracts FileHandle argument and translates to PipeName.
        """
        # Extract FileHandle from arguments
        # The FileHandle argument contains the pipe path
        file_handle = call.args.get("FileHandle", "")
        if not file_handle:
            return None

        # Try to get pipe name from dereferenced args or extract from FileHandle
        pipe_name = call.dereferenced.get("FileHandle", file_handle)

        return PipeCreateEvent.from_call(
            call,
            pipe_name=pipe_name,
        )

    @on(Call, f.method == "NtLoadDriver")
    def transform_driver_load(self, call: Call) -> Optional[DriverLoadEvent]:
        """Transform NtLoadDriver syscall into DriverLoadEvent.

        Extracts DriverServiceName argument containing the registry path.
        """
        # Extract DriverServiceName from arguments
        driver_service_name = call.args.get("DriverServiceName", "")
        if not driver_service_name:
            return None

        return DriverLoadEvent.from_call(
            call,
            driver_service_name=driver_service_name,
        )

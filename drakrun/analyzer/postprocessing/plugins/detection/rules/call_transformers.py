"""Transform Call events into category-specific events for sigma rules."""

from typing import Optional

from ..expr import f
from ..models import (
    Call,
    CreateRemoteThreadEvent,
    ProcessAccessEvent,
    PowerShellScriptEvent,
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

    @on(Call, f.method == "NtOpenProcess")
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

        # Extract script content from arguments (usually Arg1)
        # Arguments come as "Arg0=0x...", "Arg1=0x...:content", etc.
        script_content = ""
        for i in range(len(call.args)):
            arg_key = f"Arg{i}"
            if arg_key in call.args:
                arg_value = call.args[arg_key]
                # Extract the actual string value from format like "0x...:content"
                if isinstance(arg_value, str) and ":" in arg_value:
                    # Split on first colon to get the string content
                    parts = arg_value.split(":", 1)
                    if len(parts) == 2 and parts[1]:
                        script_content = parts[1]
                        break

        # Only create event if we actually got script content
        if not script_content:
            return None

        return PowerShellScriptEvent.from_call(
            call,
            script_content=script_content,
            from_module=from_module,
        )

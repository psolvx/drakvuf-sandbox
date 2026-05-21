"""Hook injection detection using syscall correlation."""

from typing import Dict
from ..expr import f
from ..models import Call, ImageLoadEvent
from ..rule_registry import rule
from .base import BaseRule, on
from ..models import create_finding, Confidence

import logging

logger = logging.getLogger(__name__)


@rule
class HookInjection(BaseRule):
    """Detect hook injection using NtUserSetWindowsHookEx and NtMapViewOfSection correlation."""

    name = "Hook Injection"

    def __init__(self):
        super().__init__()
        # Track NtUserSetWindowsHookEx calls by DLL base address
        # Structure: {dll_base: {'event': Call, 'hook_proc': str, 'target_tid': str}}
        self.hook_calls: Dict[str, Dict] = {}
        # Track thread ID to process ID mapping from create thread calls
        self.tid_to_pid: Dict[str, str] = {}

    @on(Call, (f.method == "NtUserSetWindowsHookEx"))
    def track_setwindowshookex(self, call: Call) -> None:
        """Track NtUserSetWindowsHookEx syscalls for hook injection."""
        # Extract arguments: Mod is DLL base, HookProc is hook procedure
        args = call.args

        dll_base = args.get("Mod", 0)
        hook_proc = args.get("HookProc", 0)
        target_tid = args.get("ThreadId", 0)
        target_pid = self.tid_to_pid.get(target_tid, "unknown")

        if not target_pid:
            logger.info(f"failed to get pid for tid {target_tid}")

        if not dll_base or not target_pid:
            return

        self.hook_calls[dll_base] = {
            'event': call,
            'hook_proc': hook_proc,
            'dll_base': dll_base,
            'target_pid': target_pid,
        }
        logger.info(f"Tracked NtUserSetWindowsHookEx: dll_base={dll_base}, hook_proc={hook_proc}, target_tid={target_tid} target_pid={target_pid}")

    @on(Call, (f.method == "NtCreateThread") | (f.method == "NtCreateThreadEx"))
    def track_create_thread(self, call: Call) -> None:
        """Track TID→PID mapping from NtCreateThread/NtCreateThreadEx."""
        if call.target_tid and call.target_pid:
            self.tid_to_pid[call.target_tid] = call.target_pid

    @on(ImageLoadEvent)
    def correlate_dll_load(self, event: ImageLoadEvent) -> None:
        """Correlate DLL loads with NtUserSetWindowsHookEx calls."""
        dll_base = event.base_address
        dll_path = event.image_loaded

        if not dll_base:
            return

        # Check if this DLL base matches any tracked hook call
        if dll_base in self.hook_calls.keys():
            hook_info = self.hook_calls[dll_base]
            hook_call = hook_info['event']

            # Skip if source and target PIDs are the same (not cross-process)
            if hook_call.pid == event.pid:
                logger.info(f"Skipping hook injection: source PID={hook_call.pid} == target PID={event.pid}")
                del self.hook_calls[dll_base]
                return

            # Check for false positives: legitimate system DLLs
            dll_path_lower = dll_path.lower()
            is_system_dll = (
                dll_path_lower.startswith("c:\\windows\\system32\\") or
                dll_path_lower.startswith("c:\\windows\\syswow64\\")
            )

            if is_system_dll:
                return

            confidence = Confidence.low if is_system_dll else Confidence.high

            # Create finding with both events
            create_finding(
                "Hook Injection",
                hook_call, event,
                description="Windows hook injection using NtUserSetWindowsHookEx",
                instance_description=f"NtUserSetWindowsHookEx called (dll_base={dll_base}, hook_proc={hook_info['hook_proc']}), DLL loaded in target process PID={event.pid}: {dll_path}",
                confidence=confidence,
                tags=['injection', 'hook', 'setwindowshookex'],
            )

            logger.info(f"Correlated hook injection: dll_base={dll_base} loaded in PID={event.pid}, confidence={confidence}")

            # Remove tracked hook after correlation
            del self.hook_calls[dll_base]


"""
TODO: fp 
[{"title":"Hook Injection","description":"Windows hook injection using NtUserSetWindowsHookEx","tags":["injection","hook","setwindowshookex"],"instances":[{"EventUID":287137,"TimeStamp":"1777908263.669370","ProcessName":"C:\\Windows\\System32\\ApplicationFrameHost.exe","PID":3828,"confidence":"high","description":"NtUserSetWindowsHookEx called (dll_base=140736003112960, hook_proc=140736003239744), DLL loaded in target process PID=1544: C:\\Windows\\System32\\SHCore.dll","caused_by":[{"Plugin":"syscall","PPID":744,"TID":1292,"Method":"NtUserSetWindowsHookEx","Arguments":{"Mod":140736003112960,"UnsafeModuleName":"C:\\Windows\\System32\\SHCORE.dll","ThreadId":1292,"HookId":4,"HookProc":140736003239744,"Ansi":0},"ReturnValue":524433,"EventUID":287137,"TimeStamp":"1777908263.669370","ProcessName":"C:\\Windows\\System32\\ApplicationFrameHost.exe","PID":3828},{"DllName":"C:\\Windows\\System32\\SHCore.dll","DllBase":140736003112960,"ProcessName":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsCalculator_10.1906.55.0_x64__8wekyb3d8bbwe\\Calculator.exe","PID":1544,"SeqID":132}]},{"EventUID":403586,"TimeStamp":"1777908276.307935","ProcessName":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsCalculator_10.1906.55.0_x64__8wekyb3d8bbwe\\Calculator.exe","PID":1544,"confidence":"high","description":"NtUserSetWindowsHookEx called (dll_base=140736003112960, hook_proc=140736003239744), DLL loaded in target process PID=1544: C:\\Windows\\System32\\SHCore.dll","caused_by":[{"Plugin":"syscall","PPID":744,"TID":4684,"Method":"NtUserSetWindowsHookEx","Arguments":{"Mod":140736003112960,"UnsafeModuleName":"C:\\Windows\\System32\\shcore.dll","ThreadId":4684,"HookId":4,"HookProc":140736003239744,"Ansi":0},"ReturnValue":786959,"EventUID":403586,"TimeStamp":"1777908276.307935","ProcessName":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsCalculator_10.1906.55.0_x64__8wekyb3d8bbwe\\Calculator.exe","PID":1544},{"DllName":"C:\\Windows\\System32\\SHCore.dll","DllBase":140736003112960,"ProcessName":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsCalculator_10.1906.55.0_x64__8wekyb3d8bbwe\\Calculator.exe","PID":1544,"SeqID":132}]}]}]
"""
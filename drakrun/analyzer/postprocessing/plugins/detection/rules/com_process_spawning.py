"""COM-based process spawning detection using RPC events."""

import logging
from typing import Dict, List, Optional, Set, Tuple

from ..models import ProcessCreationEvent, RpcEvent, create_finding, Confidence
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@rule
class ComProcessSpawning(BaseRule):
    """Detect COM-based process spawning via RPC calls.

    Tracks RPC calls to known COM interfaces used for process spawning
    and correlates them with process creation events within a time window.
    """

    name = "COM Process Spawning"

    COM_SPAWN_INTERFACES: Set[Tuple[str, int]] = {
        # IDispatch::Invoke used by 
        # MMC20.Application.Document.ActiveView.ExecuteShellCommand
        # ShellWindows 
        # [activator]::CreateInstance([type]::GetTypeFromCLSID("9BA05972-F6A8-11CF-A442-00A0C90A8F39"))[0].Document.Application.ShellExecute
        # ShellBrowserWindow 
        # [activator]::CreateInstance([type]::GetTypeFromCLSID("c08afd90-f2a1-11d1-8455-00a0c91f3880")).Document.Application.ShellExecute
        ("00020400-0000-0000-C000-000000000046", 6), 
         # IWbemServices ExecMethod 24 ExecMethodAsync 25
        ("9556DC99-828C-11CF-A37E-00AA003240C7", 24),
    }

    # Time window for correlation (seconds)
    CORRELATION_WINDOW = 5.0

    def __init__(self):
        super().__init__()
        # Track all RPC calls by interface key: {(interface_id, proc_num): [(timestamp, pid, RpcEvent)]}
        self.pending_rpc: Dict[Tuple[str, int], List[Tuple[float, int, RpcEvent]]] = {}

    def _cleanup_old_calls(self, interface_key: Tuple[str, int], current_timestamp: float) -> None:
        """Remove RPC calls outside the correlation window."""
        if interface_key not in self.pending_rpc:
            return

        cutoff = current_timestamp - self.CORRELATION_WINDOW
        self.pending_rpc[interface_key] = [
            (ts, pid, evt) for ts, pid, evt in self.pending_rpc[interface_key]
            if ts > cutoff
        ]

        # Clean up empty lists
        if not self.pending_rpc[interface_key]:
            del self.pending_rpc[interface_key]

    def _find_correlated_rpcs(self, interface_key: Tuple[str, int], timestamp: float,
                              parent_pid: int) -> Tuple[Optional[RpcEvent], Optional[RpcEvent]]:
        """Find RPC calls that correlate with this process creation.

        Returns:
            (parent_rpc, client_rpc) tuple where parent_rpc is from the parent process
            and client_rpc is from a different process that may have requested it.
        """
        if interface_key not in self.pending_rpc:
            return None, None

        cutoff = timestamp - self.CORRELATION_WINDOW
        parent_rpc = None
        client_rpc = None

        # Find the most recent RPC calls within the window
        for ts, pid, evt in reversed(self.pending_rpc[interface_key]):
            if ts <= cutoff:
                break

            if pid == parent_pid:
                parent_rpc = evt
            elif client_rpc is None:
                client_rpc = evt

        return parent_rpc, client_rpc

    @on(RpcEvent)
    def track_rpc_call(self, event: RpcEvent) -> None:
        """Track all RPC calls to known COM spawning interfaces."""
        interface_id = event.interface_id.upper()
        proc_num = event.proc_num

        # Normalize proc_num: 24 and 25 are equivalent for 9556DC99-828C-11CF-A37E-00AA003240C7
        if interface_id == "9556DC99-828C-11CF-A37E-00AA003240C7" and proc_num in (24, 25):
            proc_num = 24

        interface_key = (interface_id, proc_num)

        if interface_key not in self.COM_SPAWN_INTERFACES:
            return

        # Convert timestamp to float
        try:
            timestamp = float(event.timestamp)
        except (ValueError, TypeError):
            logger.debug(f"Invalid timestamp for RPC event: {event.timestamp}")
            return

        if interface_key not in self.pending_rpc:
            self.pending_rpc[interface_key] = []

        self.pending_rpc[interface_key].append((timestamp, event.pid, event))
        logger.info(
            f"Tracked COM RPC call: PID {event.pid} {event.interface_id} "
            f"ProcNum {event.proc_num} via {event.method}"
        )

    @on(ProcessCreationEvent)
    def correlate_process_creation(self, event: ProcessCreationEvent) -> None:
        """Correlate process creation with pending COM RPC calls."""
        # Get parent PID from PPID field
        ppid = event.ppid if hasattr(event, 'ppid') else None
        if not ppid:
            return

        # Convert timestamp to float
        try:
            timestamp = float(event.timestamp)
        except (ValueError, TypeError):
            timestamp = 0

        # Check all known COM interfaces for correlation
        for interface_key in self.COM_SPAWN_INTERFACES:
            # Clean up old calls for this interface
            self._cleanup_old_calls(interface_key, timestamp)

            # Find correlated parent and client RPC calls
            parent_rpc, client_rpc = self._find_correlated_rpcs(interface_key, timestamp, ppid)

            if parent_rpc:
                # Build caused_by list
                caused_by = [event, parent_rpc]
                if client_rpc:
                    caused_by.append(client_rpc)

                # Build instance description
                new_process_name = event.process_name or "unknown process"
                interface_info = f"{parent_rpc.interface_id} ProcNum {parent_rpc.proc_num}"

                if client_rpc:
                    requesting_process = client_rpc.process_name
                    instance_desc = (
                        f"Process {new_process_name} likely created via COM object, requested by {requesting_process} "
                    )
                else:
                    instance_desc = (
                        f"Process {new_process_name} likely created via COM object {interface_info}"
                    )

                create_finding(
                    "COM Process Spawning",
                    *caused_by,
                    description="Likely process creation via COM/DCOM interface",
                    instance_description=instance_desc,
                    confidence=Confidence.medium,
                    tags=['com', 'dcom', 'process_spawning', 'injection'],
                )

                logger.info(
                    f"COM process spawning detected: {new_process_name} "
                    + (f" (requested by {client_rpc.process_name})" if client_rpc else "")
                )

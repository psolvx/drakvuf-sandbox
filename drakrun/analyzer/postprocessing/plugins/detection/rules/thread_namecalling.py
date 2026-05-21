"""Detect thread namecalling injection technique.

Thread namecalling uses NtSetInformationThread to set a thread name with
shellcode disguised as Unicode characters. Each Unicode character's code point
represents a machine instruction byte.
"""

import logging
from typing import Optional

from ..expr import f
from ..models import Call, Confidence, create_finding
from ..rule_registry import rule
from .base import BaseRule, on

logger = logging.getLogger(__name__)


@rule
class ThreadNamecallingInjection(BaseRule):
    """Detects thread namecalling injection by checking for shellcode in thread names."""

    def __init__(self):
        super().__init__()

    def has_shellcode_in_thread_name(self, thread_name: str) -> bool:
        """Check if thread name contains shellcode disguised as Unicode characters.

        Thread namecalling shellcode uses Unicode characters where each character's
        code point represents shellcode bytes. For example: "䡖荈荈⃬ר"
        These high Unicode values (above 0x100) are actually machine code bytes.
        """
        if not thread_name:
            return False

        # Count non-ASCII characters (code points above 0xFF)
        non_ascii_count = sum(1 for char in thread_name if ord(char) > 0xFF)

        # If most characters are non-ASCII, it's likely shellcode
        # Normal thread names use ASCII characters
        if non_ascii_count > 0 and len(thread_name) > 0:
            non_ascii_ratio = non_ascii_count / len(thread_name)
            # If more than 50% non-ASCII, it's suspicious
            return non_ascii_ratio > 0.5

        return False

    @on(Call, f.method == "NtSetInformationThread")
    def detect_thread_namecalling(self, call: Call):
        """Detect NtSetInformationThread setting shellcode as thread name."""
        # Check if this is a cross-process operation
        if not call.target_pid or call.target_pid == call.pid:
            return None

        thread_info_class = call.args.get("ThreadInformationClass", 0)

        # ThreadNameInformation = 0x26 (38 decimal)
        if thread_info_class != 0x26:
            return None

        # Extract thread name from dereferenced data
        thread_name_ptr = call.args.get("ThreadInformation", 0)
        if not thread_name_ptr:
            return None

        thread_name = call.dereferenced.get("ThreadName", "")
        if not thread_name:
            return None

        logger.info(f"Checking thread name {thread_name}")
        # Check if thread name contains shellcode
        if not self.has_shellcode_in_thread_name(thread_name):
            return None
        
        logger.info(f"Thread name has shellcode")

        # Get process names for description
        source_proc = call.source_process if hasattr(call, 'source_process') else None
        target_proc = call.target_process if hasattr(call, 'target_process') else None
        source_name = source_proc.procname if source_proc else "unknown"
        target_name = target_proc.procname if target_proc else "unknown"

        # Show the shellcode characters
        char_codes = [f"U+{ord(c):04X}" for c in thread_name]
        shellcode_repr = ", ".join(char_codes)

        return create_finding(
            "Thread namecalling injection",
            call,
            description="Potential process injection using thread namecalling technique with shellcode as thread name",
            instance_description=f"NtSetInformationThread used to set a suspicious thread name [{shellcode_repr}] by {source_name} -> {target_name} (TID {call.target_tid})",
            confidence=Confidence.medium,
        )

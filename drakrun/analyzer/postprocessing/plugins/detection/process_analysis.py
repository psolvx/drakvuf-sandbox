"""Process analysis utilities for false positive filtering."""

from typing import Optional, Set

# Track processes involved in findings (global context)
class ProcessFindingContext:
    """Track which processes have findings and their importance.

    Uses seqid instead of pid because pid can repeat when processes exit
    and new processes start with the same pid.
    """

    def __init__(self):
        # seqid -> set of finding titles
        self.process_findings: dict[int, Set[str]] = {}
        # seqid -> set of finding confidences
        self.process_confidences: dict[int, Set[str]] = {}

    def add_finding(self, seqid: int, finding_title: str, confidence: str):
        """Record that a process was involved in a finding."""
        if seqid not in self.process_findings:
            self.process_findings[seqid] = set()
            self.process_confidences[seqid] = set()

        self.process_findings[seqid].add(finding_title)
        self.process_confidences[seqid].add(confidence)

    def has_important_findings(self, seqid: int) -> bool:
        """Check if process has findings beyond low confidence."""
        if seqid not in self.process_confidences:
            return False

        # Return True if process has medium or high confidence findings
        return any(conf in ['medium', 'high'] for conf in self.process_confidences[seqid])

    def is_involved_in_findings(self, seqid: int) -> bool:
        """Check if process was involved in any findings."""
        return seqid in self.process_findings

    def get_finding_count(self, seqid: int) -> int:
        """Get number of findings for a process."""
        return len(self.process_findings.get(seqid, set()))

    def get_confidence_highest(self, seqid: int) -> str:
        """Get highest confidence level for findings on this process."""
        confidences = self.process_confidences.get(seqid, set())
        if 'high' in confidences:
            return 'high'
        elif 'medium' in confidences:
            return 'medium'
        elif 'low' in confidences:
            return 'low'
        return None


# Global context instance (will be set in context.py)
process_finding_context = ProcessFindingContext()


def is_system_process(proc) -> bool:
    """Check if process is a Windows system process using full path."""
    if not proc or not proc.procname:
        return False

    proc_path_lower = proc.procname.lower()

    # Only use full path checks - no name-only checks
    return any(path in proc_path_lower for path in [
        '\\windows\\system32\\',
        '\\windows\\syswow64\\',
    ])


def is_legitimate_process_pair(source_proc, target_proc) -> bool:
    """Check if source->target is a known legitimate process interaction using full paths."""
    if not source_proc or not target_proc:
        return False

    source_path_lower = source_proc.procname.lower()
    target_path_lower = target_proc.procname.lower()

    # Only use full-path-based patterns
    legitimate_pairs = [
        # Service host interactions (must be in system32)
        ('\\system32\\svchost.exe', '\\system32\\dllhost.exe'),
        ('\\syswow64\\svchost.exe', '\\syswow64\\dllhost.exe'),
        ('\\system32\\svchost.exe', '\\system32\\svchost.exe'),
        ('\\syswow64\\svchost.exe', '\\syswow64\\svchost.exe'),
        ('\\system32\\searchindexer.exe', '\\system32\\searchprotocolhost.exe'),
        ('\\syswow64\\searchindexer.exe', '\\syswow64\\searchprotocolhost.exe'),
        # System process self-interaction (e.g., lsass self-injection)
        ('\\system32\\lsass.exe', '\\system32\\lsass.exe'),
        ('\\syswow64\\lsass.exe', '\\syswow64\\lsass.exe'),
    ]

    for source_pattern, target_pattern in legitimate_pairs:
        if source_pattern in source_path_lower and target_pattern in target_path_lower:
            return True

    return False


def should_skip_process_interaction(source_proc, target_proc, finding_context: ProcessFindingContext) -> bool:
    """
    Determine if we should skip creating a finding for this process interaction.

    Returns True if:
    - Known legitimate process pair
    - Both processes already have findings (reduce noise)
    """
    if not source_proc or not target_proc:
        return False

    # Skip known legitimate pairs
    if is_legitimate_process_pair(source_proc, target_proc):
        return True

    # Skip if both processes already have findings (reduce noise)
    # Use seqid to handle PID reuse correctly
    source_seqid = source_proc.seqid if hasattr(source_proc, 'seqid') else None
    target_seqid = target_proc.seqid if hasattr(target_proc, 'seqid') else None

    if source_seqid and target_seqid:
        source_has_findings = finding_context.is_involved_in_findings(source_seqid)
        target_has_findings = finding_context.is_involved_in_findings(target_seqid)

        if source_has_findings and target_has_findings:
            return True

    return False

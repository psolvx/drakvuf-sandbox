"""Atom bombing detection using NtAddAtomEx and NtQueueApcThread correlation."""

from typing import Dict, Set
from ..expr import f
from ..models import Call
from ..rule_registry import rule
from .base import BaseRule, on
from ..models import create_finding, Confidence

import logging

logger = logging.getLogger(__name__)


@rule
class AtomBombing(BaseRule):
    """Detect atom bombing using NtAddAtomEx and NtQueueApcThread correlation."""

    name = "Atom Bombing"

    def __init__(self):
        super().__init__()
        # Track NtAddAtomEx calls by atom value
        # Structure: {atom_value: {'event': Call, 'atom_name': str}}
        self.atoms: Dict[str, Dict] = {}
        # Track which atoms have been used to avoid duplicate findings
        self.reported_atoms: Set[str] = set()

    def _extract_ushort_atom(self, value: int) -> str:
        """Extract low 16 bits (USHORT) atom value."""
        return value & 0xffff
    
    @on(Call, (f.method == "NtAddAtom") | (f.method == "NtAddAtomEx"))
    def track_add_atom(self, call: Call) -> None:
        """Track NtAddAtom/NtAddAtomEx calls for atom bombing."""
        args = call.args

        # Atom is a pointer to USHORT, Extra.*Atom contains the actual value
        atom_value = call.dereferenced.get("Atom", 0) 
        atom_name = args.get("AtomName", "")

        if not atom_value:
            return

        # Extract only the USHORT (low 16 bits) value
        atom_ushort = self._extract_ushort_atom(atom_value)

        self.atoms[atom_ushort] = {
            'event': call,
            'atom_name': atom_name,
            'atom_value': atom_ushort,
        }
        logger.info(f"Tracked {call.method}: atom={atom_value} (ushort={atom_ushort}), atom_name={atom_name}")

    @on(Call, (f.method == "NtQueueApcThread") | (f.method == "NtQueueApcThreadEx") | (f.method == "NtQueueApcThreadEx2"))
    def correlate_apc_queue(self, call: Call) -> None:
        """Correlate NtQueueApcThread calls with NtAddAtomEx calls."""
        # Extract APC arguments
        args = call.args

        # Get all APC arguments and extract ushort values
        apc_args = [
            self._extract_ushort_atom(args.get("ApcArgument1", 0)),
        ]

        # Check if any APC argument matches a tracked atom
        for atom_value, atom_info in self.atoms.items():
            # Check if atom value matches any APC argument
            if atom_value in apc_args:
                # Avoid duplicate findings for same atom
                if atom_value in self.reported_atoms:
                    continue

                self.reported_atoms.add(atom_value)

                # Create finding with both events
                create_finding(
                    "Atom Bombing",
                    atom_info['event'], call,
                    description="Atom bombing technique using NtAddAtomEx and NtQueueApcThread",
                    instance_description=f"Atom {atom_value} added via NtAddAtomEx, then used in NtQueueApcThread (ApcArgument1={apc_args[0]}) targeting TID={call.target_tid}, PID={call.target_pid}",
                    confidence=Confidence.high,
                    tags=['injection', 'atom_bombing', 'apc'],
                )

                logger.info(f"Correlated atom bombing: atom={atom_value} used in APC queueing to PID: {call.target_pid} TID: {call.target_tid}")


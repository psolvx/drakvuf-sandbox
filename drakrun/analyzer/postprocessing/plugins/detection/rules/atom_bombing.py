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

    @on(Call, (f.method == "NtAddAtom") | (f.method == "NtAddAtomEx"))
    def track_add_atom(self, call: Call) -> None:
        """Track NtAddAtom/NtAddAtomEx calls for atom bombing."""
        # Extract arguments: Atom is the returned atom value
        args = call.args

        atom_value = args.get("Atom", "")
        atom_name = args.get("AtomName", "")

        if not atom_value:
            return

        self.atoms[atom_value] = {
            'event': call,
            'atom_name': atom_name,
            'atom_value': atom_value,
        }
        logger.info(f"Tracked {call.method}: atom={atom_value}, atom_name={atom_name}")

    @on(Call, (f.method == "NtQueueApcThread") | (f.method == "NtQueueApcThreadEx") | (f.method == "NtQueueApcThreadEx2"))
    def correlate_apc_queue(self, call: Call) -> None:
        """Correlate NtQueueApcThread calls with NtAddAtomEx calls."""
        # Extract APC arguments
        args = call.args

        # Get all APC arguments
        apc_arg1 = args.get("ApcArgument1", "")
        apc_arg2 = args.get("ApcArgument2", "")
        apc_arg3 = args.get("ApcArgument3", "")
        apc_arg4 = args.get("ApcArgument4", "")

        # Check if any APC argument matches a tracked atom
        for atom_value, atom_info in self.atoms.items():
            # Check if atom value matches any APC argument
            if atom_value in [apc_arg1, apc_arg2, apc_arg3, apc_arg4]:
                # Avoid duplicate findings for same atom
                if atom_value in self.reported_atoms:
                    continue

                self.reported_atoms.add(atom_value)


                # Create finding with both events
                create_finding(
                    "Atom Bombing",
                    atom_info['event'], call,
                    description="Atom bombing technique using NtAddAtomEx and NtQueueApcThread",
                    instance_description=f"Atom {atom_value} added via NtAddAtomEx, then used in NtQueueApcThread (ApcArgument1={apc_arg1}) targeting TID={call.target_tid}, PID={call.target_pid}",
                    confidence=Confidence.high,
                    tags=['injection', 'atom_bombing', 'apc'],
                )

                logger.info(f"Correlated atom bombing: atom={atom_value} used in APC queueing to PID: {call.target_pid} TID: {call.target_tid}")

                # Remove tracked atom after correlation
                del self.atoms[atom_value]

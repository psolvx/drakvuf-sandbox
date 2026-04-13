"""GLobal analysis context for detection plugin. Initialized by engine."""

from typing import Any, Set, Tuple, Dict

from ...process_tree import ProcessTree, Process

process_tree: ProcessTree = None
findings = []

# Track (rule_name, process_seqid) pairs to avoid duplicate findings
reported_rule_matches: Set[Tuple[str, int]] = set()

# Per-process rule instances: {rule_name: {seqid: rule_instance}}
per_process_rule_instances: Dict[str, Dict[int, Any]] = {}


def make_serializable(obj: Any) -> Any:
    if isinstance(obj, Process):
        return obj.as_dict()

    elif isinstance(obj, list):
        return [make_serializable(x) for x in obj]

    elif isinstance(obj, dict):
        return {k: make_serializable(v) for k, v in obj.items()}

    elif hasattr(obj, "__dict__"):
        return {
            k: make_serializable(v)
            for k, v in obj.__dict__.items()
        }

    return obj

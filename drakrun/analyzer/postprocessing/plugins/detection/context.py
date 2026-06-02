"""GLobal analysis context for detection plugin. Initialized by engine."""

from typing import Any, Set, Tuple, Dict, Optional

from ...process_tree import ProcessTree, Process

process_tree: ProcessTree = None
analysis_dir = None

# Global registry to store finding definitions keyed by (rule_id, title)
finding_definitions: Dict[Tuple[Optional[str], str], Any] = {}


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

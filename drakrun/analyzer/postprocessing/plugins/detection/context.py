"""GLobal analysis context for detection plugin. Initialized by engine."""

from typing import Optional
from ...process_tree import ProcessTree

process_tree: ProcessTree = None
findings = []

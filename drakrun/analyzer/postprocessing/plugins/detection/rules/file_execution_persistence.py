"""File execution/loading persistence detection with correlation."""

from typing import Dict
from ..expr import f
from ..models import FileCreateEvent, ProcessCreationEvent, ImageLoadEvent
from ..registry import rule
from .base import BaseRule, on
from ..models import create_finding, Confidence

import logging

logger = logging.getLogger(__name__)


@rule
class FileExecutionPersistence(BaseRule):
    """Detect file execution/loading persistence: track file writes and correlate with execution."""

    name = "File Execution Persistence"

    def __init__(self):
        super().__init__()
        # Track file writes and their correlated events
        # Structure: {filename: {'event': FileCreateEvent, 'correlated': [events]}}
        self.file_writes: Dict[str, Dict] = {}

    @on(FileCreateEvent)
    def track_file_write(self, event: FileCreateEvent) -> None:
        """Track file creation events."""
        filename = event.target_filename

        # Skip empty filenames
        if not filename:
            return

        # Skip directories (no file extension or looks like a directory path)
        # Check if it has a file extension 
        if '.' not in filename:
            return

        # Skip if it ends with a backslash or slash (directory)
        if filename.endswith('\\') or filename.endswith('/'):
            return

        # Skip prefetch files
        if filename.lower().endswith('.pf'):
            return

        # Skip common system locations and noise
        lower_path = filename.lower()
        if any(pattern in lower_path for pattern in [
            '\\windows\\prefetch\\',
            '\\programdata\\microsoft\\windows\\wer\\',
            '\\users\\\\appdata\\local\\microsoft\\windows\\inetcache\\',
            '\\users\\\\appdata\\local\\google\\chrome\\user data\\',
            '\\users\\\\appdata\\roaming\\microsoft\\windows\\cookies\\',
            '\\users\\\\appdata\\roaming\\microsoft\\windows\\history\\',
            '\\windows\\systemtemp\\google'
        ]):
            return

        # Only track files with executable/common extensions
        executable_extensions = {
            '.exe', '.dll', '.sys', '.bat', '.cmd', '.ps1', '.psm1', '.psd1',
            '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.msi', '.msp',
            '.com', '.scr', '.pif', '.reg', '.inf', '.cat', '.manifest',
        }

        if not any(lower_path.endswith(ext) for ext in executable_extensions):
            return

        self.file_writes[filename] = {
            'event': event,
            'correlated': []
        }
        logger.info(f"Tracked file write: {filename}")

    @on(ProcessCreationEvent)
    def correlate_process_creation(self, event: ProcessCreationEvent) -> None:
        """Correlate process creation with file writes."""
        process_name = event.process_name
        command_line = event.command_line

        for filename, change in self.file_writes.items():
            # Check if process name matches written file
            if filename.lower() in process_name.lower():
                if event not in change['correlated']:
                    change['correlated'].append(event)
                    logger.info(f"Correlated file execution: {filename} executed as {process_name}")
                continue

            # Check if filename appears in command line arguments (script execution)
            if command_line and filename.lower() in command_line.lower():
                if event not in change['correlated']:
                    change['correlated'].append(event)
                    logger.info(f"Correlated script execution: {filename} in command line {command_line}")

    @on(ImageLoadEvent)
    def correlate_dll_load(self, event: ImageLoadEvent) -> None:
        """Correlate DLL loads with file writes."""
        dll_path = event.image_loaded

        for filename, change in self.file_writes.items():
            if filename.lower() in dll_path.lower():
                if event not in change['correlated']:
                    change['correlated'].append(event)
                    logger.info(f"Correlated DLL load: {filename} loaded as {dll_path}")

    def finalize(self) -> None:
        """Create findings for file writes with their correlated events."""
        for filename, change in self.file_writes.items():
            if not change['correlated']:
                continue  # Skip if no correlated events

            file_event = change['event']
            correlated_events = change['correlated']

            # Build caused_by list with file write and all correlated events
            caused_by = [file_event] + correlated_events

            # Create description based on correlation types
            process_creations = sum(1 for e in correlated_events if isinstance(e, ProcessCreationEvent))
            dll_loads = sum(1 for e in correlated_events if isinstance(e, ImageLoadEvent))

            # Specific instance description
            if process_creations > 0 and dll_loads > 0:
                instance_desc = f"File {filename} written to disk, then executed {process_creations} time(s) and loaded {dll_loads} time(s)"
            elif process_creations > 0:
                instance_desc = f"File {filename} written to disk, then executed {process_creations} time(s)"
            else:
                instance_desc = f"File {filename} written to disk, then loaded as DLL {dll_loads} time(s)"

            create_finding(
                "File Execution Persistence",
                *caused_by,
                description="File written to disk then executed or loaded",
                instance_description=instance_desc,
                confidence=Confidence.high,
                tags=['persistence', 'file_execution'],
            )

        # Clear tracked files after finalizing
        self.file_writes.clear()

"""Registry persistence detection with DLL/process correlation."""

from typing import Dict
from ..expr import f
from ..models import RegistrySetEvent, ImageLoadEvent, ProcessCreationEvent
from ..rule_registry import rule
from .base import BaseRule, on
from ..models import create_finding, Confidence

import logging

logger = logging.getLogger(__name__)


@rule
class RegistryPersistence(BaseRule):
    """Detect registry-based persistence: AppCert, AppInit, COM, IFEO, Shims, Winlogon, Services."""

    name = "Registry Persistence"

    def __init__(self):
        super().__init__()
        # Track registry changes and their correlated events
        # Structure: {full_key: {'event': RegistrySetEvent, 'technique': str, 'correlated': [events]}}
        self.registry_changes: Dict[str, Dict] = {}

    @on(RegistrySetEvent, f.target_object.icontains("APPCERTDLLS"))
    def track_appcert(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'AppCert',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked AppCert: {event.target_object} = {event.details}")

    @on(RegistrySetEvent, f.target_object.icontains("AppInit_DLLs"))
    def track_appinit(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'AppInit',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked AppInit: {event.target_object} = {event.details}")

    @on(RegistrySetEvent,
        f.target_object.icontains("CLSID") & f.target_object.icontains("INPROCSERVER32"))
    def track_com(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'COM',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked COM: {event.target_object} = {event.details}")

    @on(RegistrySetEvent,
        f.target_object.icontains("IMAGE FILE EXECUTION OPTIONS") & f.target_object.icontains("Debugger"))
    def track_ifeo(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'IFEO',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked IFEO: {event.target_object}")

    @on(RegistrySetEvent,
        f.target_object.icontains("APPCOMPATFLAGS") & (f.target_object.icontains("CUSTOM") | f.target_object.icontains("INSTALLEDSDB")))
    def track_shim(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'Shim',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked Shim: {event.target_object}")

    @on(RegistrySetEvent,
        f.target_object.icontains("WINLOGON") & (
            f.target_object.icontains("Userinit") |
            f.target_object.icontains("Shell") |
            f.target_object.icontains("Notify")
        ))
    def track_winlogon(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'Winlogon',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked Winlogon: {event.target_object}")

    @on(RegistrySetEvent,
        f.target_object.icontains("SERVICES") & f.target_object.icontains("ImagePath"))
    def track_service_imagepath(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'Service ImagePath',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked Service ImagePath: {event.target_object}")

    @on(RegistrySetEvent,
        f.target_object.icontains("SERVICES") & f.target_object.icontains("ServiceDll"))
    def track_service_servicedll(self, event: RegistrySetEvent) -> None:
        self.registry_changes[event.target_object] = {
            'event': event,
            'technique': 'Service ServiceDll',
            'value': event.details,
            'correlated': []
        }
        logger.info(f"Tracked Service ServiceDll: {event.target_object}")

    @on(ImageLoadEvent)
    def correlate_dll_load(self, event: ImageLoadEvent) -> None:
        """Correlate DLL loads with registry changes, accumulate under same instance."""
        dll_path = event.image_loaded

        for change in self.registry_changes.values():
            technique = change['technique']

            # Skip non-DLL techniques
            if technique in ["IFEO", "Shim", "Winlogon", "Service ImagePath"]:
                continue

            reg_val = change['value']
            if not reg_val or (reg_val not in dll_path and dll_path not in reg_val):
                continue

            # For Service ServiceDll, only correlate if loaded by svchost.exe
            if technique == "Service ServiceDll":
                if "svchost.exe" not in event.process_name.lower():
                    continue

            # Add to correlated events if not already present
            if event not in change['correlated']:
                change['correlated'].append(event)
                logger.info(f"Correlated {technique}: {dll_path} matches {reg_val}")

    @on(ProcessCreationEvent)
    def correlate_process_creation(self, event: ProcessCreationEvent) -> None:
        """Correlate process creation with registry changes, accumulate under same instance."""
        process_name = event.process_name

        for reg_key, change in self.registry_changes.items():
            technique = change['technique']

            # IFEO: check if process name matches target executable
            if technique == "IFEO":
                parts = reg_key.split('\\')
                if 'IMAGE FILE EXECUTION OPTIONS' in parts:
                    idx = parts.index('IMAGE FILE EXECUTION OPTIONS')
                    if idx + 1 < len(parts):
                        target = parts[idx + 1]
                        if target.lower() in process_name.lower():
                            if event not in change['correlated']:
                                change['correlated'].append(event)
                                logger.info(f"Correlated IFEO: {process_name} matches {target}")

            # Shims: correlate any process creation
            elif technique == "Shim":
                if event not in change['correlated']:
                    change['correlated'].append(event)
                    logger.info(f"Correlated Shim: {process_name}")

            # Service ImagePath: check if process name matches the service executable
            elif technique == "Service ImagePath":
                reg_val = change['value']
                if reg_val and reg_val.lower() in process_name.lower():
                    if event not in change['correlated']:
                        change['correlated'].append(event)
                        logger.info(f"Correlated Service ImagePath: {process_name} matches {reg_val}")

    def finalize(self) -> None:
        """Create findings for all registry changes with their correlated events."""
        for key, change in self.registry_changes.items():
            technique = change['technique']
            registry_event = change['event']
            correlated_events = change['correlated']

            # Winlogon: Report even with no correlated events
            if technique == "Winlogon" and not correlated_events:
                create_finding(
                    f"Registry Persistence: {technique}",
                    registry_event,
                    description=f"Winlogon persistence mechanism",
                    instance_description=f"Winlogon key modified: {key} = {change['value']}",
                    confidence=Confidence.high,
                    tags=['persistence', 'registry', 'winlogon'],
                )
                continue

            # Skip other techniques if no correlated events
            if not correlated_events:
                continue

            # Build caused_by list with registry event and all correlated events
            caused_by = [registry_event] + correlated_events

            # General technique description
            technique_info = {
                "AppCert": "AppCert DLLs persistence",
                "AppInit": "AppInit DLLs persistence",
                "COM": "COM hijacking persistence",
                "IFEO": "IFEO debugger persistence",
                "Shim": "Application shimming persistence",
                "Service ImagePath": "Service ImagePath persistence",
                "Service ServiceDll": "Service ServiceDll persistence",
            }

            general_desc = technique_info.get(technique, f"{technique} persistence")

            # Specific instance description
            if technique == "IFEO":
                parts = key.split('\\')
                target = parts[parts.index('IMAGE FILE EXECUTION OPTIONS') + 1] if 'IMAGE FILE EXECUTION OPTIONS' in parts else "unknown"
                instance_desc = f"IFEO debugger set for {target}, affected {len(correlated_events)} process creations"
            elif technique == "Shim":
                instance_desc = f"Application shim database modified, affected {len(correlated_events)} process creations"
            elif technique == "Service ImagePath":
                instance_desc = f"Service ImagePath modified to {change['value']}, affected {len(correlated_events)} process creations"
            elif technique == "Service ServiceDll":
                instance_desc = f"Service ServiceDll modified to {change['value']}, loaded by svchost in {len(correlated_events)} locations"
            else:
                instance_desc = f"Registry set to {change['value']}, loaded in {len(correlated_events)} locations"

            create_finding(
                f"Registry Persistence: {technique}",
                *caused_by,
                description=general_desc,
                instance_description=instance_desc,
                confidence=Confidence.high,
                tags=['persistence', 'registry', technique.lower().replace(' ', '_')],
            )

        # Clear tracked changes after finalizing
        self.registry_changes.clear()

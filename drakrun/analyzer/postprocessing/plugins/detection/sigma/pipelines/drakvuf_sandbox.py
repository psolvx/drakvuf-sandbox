from __future__ import annotations

import msgspec
from dataclasses import dataclass
from typing import (
    NamedTuple,
    Optional,
    Type,
    get_type_hints,
    get_args,
    get_origin,
    Union,
)
from types import UnionType
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    RuleFailureTransformation,
    SetCustomAttributeTransformation,
)
from sigma.processing.conditions import (
    LogsourceCondition,
    RuleProcessingCondition,
)

from sigma.processing.conditions import (
    DetectionItemProcessingCondition,
)
from sigma.processing.pipeline import ProcessingItem
from sigma.exceptions import SigmaTransformationError

import sys
from typing import ForwardRef

from sigma.rule import SigmaDetectionItem, SigmaRule


from ...models import (
    # Process events
    ProcessCreationEvent,
    # File events
    FileCreateEvent,
    FileDeleteEvent,
    FileChangeEvent,
    FileAccessEvent,
    FileRenameEvent,
    # Registry events
    RegistrySetEvent,
    RegistryDeleteEvent,
    # Network events
    NetworkConnectionEvent,
    DnsQueryEvent,
    # Other events
    ImageLoadEvent,
    CreateRemoteThreadEvent,
    ProcessAccessEvent,
    PowerShellScriptEvent,
    Event,
)
import dataclasses

# Category mappings #


class CategoryMapping(NamedTuple):
    event_type: Type[Event]
    fields: dict[
        str, Optional[str]
    ]  # sigma field -> drakvuf event class attribute (None = drop rule)


# TODO: https://github.com/jonny-jhnson/Windows-API-To-Sysmon-Events

CATEGORY_MAPPINGS: dict[str, CategoryMapping] = {
    "process_creation": CategoryMapping(
        event_type=ProcessCreationEvent,
        fields={
            "Image": "source_process.procname", # TODO: full path
            "CommandLine": "command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
            "ProcessId": "pid",
            "ParentProcessId": "source_process.parent.pid",
            "OriginalFileName": "source_process.procname",
        },
    ),
    "file_create": CategoryMapping(
        event_type=FileCreateEvent,
        fields={
            "Image": "source_process.procname",
            "TargetFilename": "target_filename",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
        },
    ),
    "file_delete": CategoryMapping(
        event_type=FileDeleteEvent,
        fields={
            "Image": "source_process.procname",
            "TargetFilename": "target_filename",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
        },
    ),
    "file_change": CategoryMapping(
        event_type=FileChangeEvent,
        fields={
            "Image": "source_process.procname",
            "TargetFilename": "target_filename",
            "ProcessId": "pid",
        },
    ),
    "file_access": CategoryMapping(
        event_type=FileAccessEvent,
        fields={
            "Image": "source_process.procname",
            "FileName": "file_name",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
        },
    ),
    "file_rename": CategoryMapping(
        event_type=FileRenameEvent,
        fields={
            "Image": "source_process.procname",
            "TargetFilename": "target_filename",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
        },
    ),
    "file_event": CategoryMapping(
        event_type=FileCreateEvent,
        fields={
            "Image": "source_process.procname",
            "TargetFilename": "target_filename",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "ParentImage": "source_process.parent.procname",
            "ParentCommandLine": "source_process.parent.command_line",
        },
    ),
    "registry_set": CategoryMapping(
        event_type=RegistrySetEvent,
        fields={
            "Image": "source_process.procname",
            "TargetObject": "target_object",
            "Details": "details",
            "ProcessId": "pid",
        },
    ),
    "registry_delete": CategoryMapping(
        event_type=RegistryDeleteEvent,
        fields={
            "Image": "source_process.procname",
            "TargetObject": "target_object",
            "Details": "details",
            "ProcessId": "pid",
        },
    ),
    "registry_add": CategoryMapping(
        event_type=RegistrySetEvent,
        fields={
            "Image": "source_process.procname",
            "TargetObject": "target_object",
            "ProcessId": "pid",
        },
    ),
    "registry_rename": CategoryMapping(
        event_type=RegistrySetEvent,
        fields={
            "Image": "source_process.procname",
            "TargetObject": "target_object",
            "ProcessId": "pid",
        },
    ),
    "registry_event": CategoryMapping(
        event_type=RegistrySetEvent,
        fields={
            "Image": "source_process.procname",
            "TargetObject": "target_object",
            "Details": "details",
            "ProcessId": "pid",
        },
    ),
    "network_connection": CategoryMapping(
        event_type=NetworkConnectionEvent,
        fields={
            "Image": "source_process.procname",
            "DestinationIp": "destination_ip",
            "DestinationPort": "destination_port",
            "DestinationHostname": "destination_hostname",
            "SourceIp": "source_ip",
            "SourcePort": "source_port",
            "Protocol": "protocol",
            "ProcessId": "pid",
            "ParentImage": "source_process.parent.procname",
        },
    ),
    "dns_query": CategoryMapping(
        event_type=DnsQueryEvent,
        fields={
            "Image": "source_process.procname",
            "QueryName": "query_name",
            "ProcessId": "pid",
        },
    ),
    "image_load": CategoryMapping(
        event_type=ImageLoadEvent,
        fields={
            "Image": "source_process.procname",
            "ImageLoaded": "image_loaded",
            "ProcessId": "pid",
            "CommandLine": "source_process.command_line",
            "OriginalFileName": "source_process.procname",
        },
    ),
    "create_remote_thread": CategoryMapping(
        event_type=CreateRemoteThreadEvent,
        fields={
            "SourceImage": "source_process.procname",
            "TargetImage": "target_process.procname",
            "SourceProcessId": "source_process_id",
            "TargetProcessId": "target_process_id",
            "StartAddress": "start_address",
            "NewThreadId": "new_thread_id",
            "SourceCommandLine": "source_process.command_line",
            "SourceParentImage": "source_process.parent.procname",
            "SourceParentCommandLine": "source_process.parent.command_line",
            "TargetCommandLine": "target_process.command_line",
            "TargetParentImage": "target_process.parent.procname",
            "TargetParentCommandLine": "target_process.parent.command_line",
        },
    ),
    "process_access": CategoryMapping(
        event_type=ProcessAccessEvent,
        fields={
            "SourceImage": "source_process.procname",
            "TargetImage": "target_process.procname",
            "SourceProcessId": "source_process_id",
            "TargetProcessId": "target_process_id",
            "GrantedAccess": "granted_access",
            "SourceCommandLine": "source_process.command_line",
        },
    ),
    "ps_script": CategoryMapping(
        event_type=PowerShellScriptEvent,
        fields={
            "Image": "source_process.procname",
            "ScriptBlockText": "script_content",
            "ProcessId": "pid",
        },
    ),
}

"""
    "create_remote_thread": CategoryMapping(
        event_type=MemoryEvent,
        fields={
            "SourceImage": "source_process.procname",
            "TargetImage": "target_process.procname",
            "SourceProcessId": "pid",
            "TargetProcessId": "target_pid",
            "StartAddress": "base_address",
            "NewThreadId": None,
            "SourceUser": None,
            "TargetUser": None,
            "StartFunction": None,
            "StartModule": None,
            "SourceProcessGuid": None,
            "TargetProcessGuid": None,
            "SourceCommandLine": None,
            "SourceParentProcessId": None,
            "SourceParentImage": None,
            "SourceParentCommandLine": None,
            "TargetCommandLine": None,
            "TargetParentProcessId": None,
            "TargetParentImage": None,
            "TargetParentCommandLine": None,
            "IsInitialThread": None,
            "RemoteCreation": None,
        },
    ),
    "process_access": CategoryMapping(
        event_type=MemoryEvent,
        fields={
            "SourceImage": "source_process.procname",
            "TargetImage": "target_process.procname",
            "SourceProcessId": "pid",
            "TargetProcessId": "target_pid",
            "GrantedAccess": "protection",
            "CallTrace": None,
            "CallTraceExtended": None,
            "SourceUser": None,
            "TargetUser": None,
            "SourceProcessGUID": None,
            "TargetProcessGUID": None,
            "SourceThreadId": None,
            "SourceCommandLine": None,
        },
    ),
"""


# Validation magic #


def _unwrap_optional(tp: type) -> type:
    origin = get_origin(tp)
    if origin is Union or origin is UnionType:
        args = [a for a in get_args(tp) if a is not type(None)]
        return args[0] if args else tp
    return tp


def _resolve_forward_ref(ref: ForwardRef, cls: type) -> type:
    """Resolve a ForwardRef using the module where cls is defined."""
    module = sys.modules.get(cls.__module__, None)
    globalns = getattr(module, "__dict__", {})
    return ref._evaluate(globalns, None, frozenset())


def _get_type_hints_for(cls: type) -> dict[str, type]:
    """Get field types for either msgspec.Struct or dataclass."""
    if isinstance(cls, type) and issubclass(cls, msgspec.Struct):
        hints = get_type_hints(cls)
        return {
            f.name: _unwrap_optional(hints[f.name])
            for f in msgspec.structs.fields(cls)
            if f.name in hints
        }
    elif dataclasses.is_dataclass(cls):
        hints = get_type_hints(cls)
        return {
            f.name: _unwrap_optional(hints[f.name]) for f in dataclasses.fields(cls)
        }
    return {}


def _resolve_path(cls: type, path: str, _origin_cls: type = None) -> type:
    current = cls
    _origin_cls = _origin_cls or cls
    parts = path.split(".")

    for i, part in enumerate(parts):
        traversed = ".".join(parts[:i]) or cls.__name__

        if isinstance(current, ForwardRef):
            current = _resolve_forward_ref(current, _origin_cls)

        if not isinstance(current, type):
            raise AttributeError(
                f"'{traversed}' is {current!r}, not a type — "
                f"cannot traverse into '.{part}'"
            )

        # Special handling: Event.source_process and Event.target_process are Process objects
        # (set dynamically in __post_init__, not in type hints)
        from ...models import Event as EventType, Process
        if part in ("source_process", "target_process"):
            current = Process
            continue

        # struct fields or dataclass fields
        hints = _get_type_hints_for(current)
        if part in hints:
            current = hints[part]
            if isinstance(current, ForwardRef):
                current = _resolve_forward_ref(current, _origin_cls)
            continue

        # properties
        for klass in current.__mro__:
            if part in klass.__dict__:
                attr = klass.__dict__[part]
                if isinstance(attr, property):
                    fget_hints = get_type_hints(attr.fget)
                    if "return" not in fget_hints:
                        raise AttributeError(
                            f"{current.__name__}.{part} is a property "
                            f"with no return type annotation"
                        )
                    current = _unwrap_optional(fget_hints["return"])
                    if isinstance(current, ForwardRef):
                        current = _resolve_forward_ref(current, _origin_cls)
                    break
        else:
            available = sorted(
                set(hints)
                | {k for k in vars(current) if isinstance(vars(current)[k], property)}
            )
            raise AttributeError(
                f"{current.__name__} has no field or property '{part}' "
                f"(traversing '{path}'). Available: {available}"
            )

    return current


def _validate_mappings(mappings: dict[str, CategoryMapping]) -> None:
    errors = []
    for category, (event_type, fields) in mappings.items():
        for sigma_field, drakvuf_path in fields.items():
            if drakvuf_path is None:
                continue
            try:
                _resolve_path(event_type, drakvuf_path)
            except AttributeError as e:
                errors.append(f"  [{category}] {sigma_field} -> {drakvuf_path!r}: {e}")
    if errors:
        raise TypeError("Invalid field mappings:\n" + "\n".join(errors))


_validate_mappings(CATEGORY_MAPPINGS)


# Transformation pipeline #


@dataclass
class MappedFieldCondition(DetectionItemProcessingCondition):
    def match(self, item: SigmaDetectionItem) -> bool:
        if not item.field:
            return False
        if not item.field.startswith("drakvuf."):
            raise SigmaTransformationError(
                f"No drakvuf sandbox mapping for sigma field {item.field} from rule {item.source}"
            )
        return True


def build_drakvuf_pipeline() -> ProcessingPipeline:
    items: list[ProcessingItem] = []

    for category, (event_type, fields) in CATEGORY_MAPPINGS.items():
        # add custom attribute indicating event type
        items.append(
            ProcessingItem(
                identifier=f"attribute_{category}",
                transformation=SetCustomAttributeTransformation(
                    "drakvuf_event_type", event_type
                ),
                rule_conditions=[
                    LogsourceCondition(category=category, product="windows"),
                ],
            )
        )

        # transform sigma field names to event attribute path
        # and add 'drakvuf.' prefix to mark transformed fields
        renames = {
            sigma: f"drakvuf.{path}"
            for sigma, path in fields.items()
            if path is not None
        }
        if renames:
            items.append(
                ProcessingItem(
                    identifier=f"fields_{category}",
                    transformation=FieldMappingTransformation(renames),
                    rule_conditions=[
                        LogsourceCondition(category=category, product="windows"),
                    ],
                )
            )

        # remove '.drakvuf' prefix.
        # MappedFieldCondition will raise a SigmaTransformationError
        # if there are fields in the rule not mapped to drakvuf events (without the prefix)
        renames = {
            f"drakvuf.{path}": path for path in fields.values() if path is not None
        }
        items.append(
            ProcessingItem(
                identifier=f"strip_drakvuf_prefix{category}",
                transformation=FieldMappingTransformation(renames),
                detection_item_conditions=[MappedFieldCondition()],
                rule_conditions=[
                    LogsourceCondition(category=category, product="windows"),
                ],
            )
        )

    @dataclass
    class HasEventTypeCondition(RuleProcessingCondition):
        def match(self, rule: SigmaRule) -> bool:
            event_type = rule.custom_attributes.get("drakvuf_event_type")
            if event_type is None:
                raise SigmaTransformationError(
                    f"No drakvuf sandbox mapping for source {rule.logsource}"
                )
            return False

    # HasEventTypeCondition will raise a SigmaTransformationError
    # if rule has no 'drakvuf_event_type' attribute
    items.append(
        ProcessingItem(
            identifier="fail_no_event_type_attribute",
            transformation=RuleFailureTransformation(
                "No DRAKVUF event type mapping for this logsource — rule is not supported"
            ),
            rule_condition_linking=any,
            rule_conditions=[
                HasEventTypeCondition(),
            ],
        )
    )

    return ProcessingPipeline(
        name="drakvuf",
        priority=50,
        items=items,
    )

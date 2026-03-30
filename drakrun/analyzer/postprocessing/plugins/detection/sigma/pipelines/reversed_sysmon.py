"""
Pipeline that transfroms sysmon event id's to sigma categories.
This is a bit backwards,  A usual processing chain is:
    Generic log sources are translated into specific log sources
but generic log sources have more descriptive names

logsource.json from sigma tests contains possible field names (most of them hopefully)
"""

from sigma.processing.transformations import (
    ChangeLogsourceTransformation,
    DropDetectionItemTransformation,
)
from sigma.processing.conditions import (
    IncludeFieldCondition,
    LogsourceCondition,
    RuleContainsDetectionItemCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline

"""
Sysmon	1 	Process creation
Sysmon	2 	A process changed a file creation time
Sysmon	3 	Network connection detected
Sysmon	4 	Sysmon service state changed
Sysmon	5 	Process terminated
Sysmon	6 	Driver loaded
Sysmon	7 	Image loaded
Sysmon	8 	CreateRemoteThread
Sysmon	9 	RawAccessRead
Sysmon	10 	ProcessAccess
Sysmon	11 	FileCreate
Sysmon	12 	RegistryEvent (Object create and delete)
Sysmon	13 	RegistryEvent (Value Set)
Sysmon	14 	RegistryEvent (Key and Value Rename)
Sysmon	15 	FileCreateStreamHash
Sysmon	16 	Sysmon config state changed
Sysmon	17 	Pipe created
Sysmon	18 	Pipe connected
Sysmon	19 	WmiEventFilter activity detected
Sysmon	20 	WmiEventConsumer activity detected
Sysmon	21 	WmiEventConsumerToFilter activity detected
Sysmon	22 	DNSEvent
Sysmon	23 	FileDelete
Sysmon	24 	ClipboardChange
Sysmon	25 	Process Tampering
Sysmon	26 	File Delete Logged
Sysmon	27 	File Block Executable
Sysmon	28 	File Block Shredding
Sysmon	29 	File Executable Detected
Sysmon	225 	Error
"""

EVENTID_TO_CATEGORY = {
    1: "process_creation",
    2: "file_change",
    3: "network_connection",
    4: "sysmon_status",
    5: "process_termination",
    6: "driver_load",
    7: "image_load",
    8: "create_remote_thread",
    9: "raw_access_thread",
    10: "process_access",
    11: "file_event",
    12: "registry_add",
    13: "registry_set",
    14: "registry_rename",
    15: "create_stream_hash",
    16: "sysmon_status",
    17: "pipe_created",
    18: "pipe_created",
    19: "wmi_event",
    20: "wmi_event",
    21: "wmi_event",
    22: "dns_query",
    23: "file_delete",
    24: "clipboard_capture",
    25: "process_tampering",
    26: "file_delete_detected",
    27: "file_block_executable",
    28: "file_block_shredding",
    29: "file_executable_detected",
}


def reversed_sysmon_pipeline() -> ProcessingPipeline:
    items = []
    for event_id, category in EVENTID_TO_CATEGORY.items():
        items.append(
            ProcessingItem(
                identifier=f"sysmon_reverse_{event_id}_logsource",
                transformation=ChangeLogsourceTransformation(
                    category=category,
                    product="windows",
                    service="sysmon",  # strip sysmon service
                ),
                rule_conditions=[
                    LogsourceCondition(product="windows", service="sysmon"),
                    RuleContainsDetectionItemCondition(field="EventID", value=event_id),
                ],
            )
        )
        # drop the EventID detection item
        items.append(
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields=["EventID"])],
            )
        )

    return ProcessingPipeline(
        name="Sysmon EventID to category",
        priority=10,
        items=items,
    )

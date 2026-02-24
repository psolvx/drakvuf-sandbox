import logging
from pathlib import Path

import msgspec

from ..plugin_base import PostprocessContext
from . import context
from .engine import DetectionEngine
from .models import Item
from .parser import parse_file
from . import registry

logger = logging.getLogger(__name__)


def run_detections(postprocess_context: PostprocessContext) -> None:
    analysis_dir = postprocess_context.analysis_dir
    logger.info("Starting detection engine...")

    drakmon_log_path = analysis_dir / "drakmon.log"

    if drakmon_log_path.exists():
        with DetectionEngine(postprocess_context) as engine:
            logger.info(f"Registering {len(registry.rules)} rules")
            for rule_cls in registry.rules:
                engine.register_rule(rule_cls())

            logger.info("Processing log file...")
            stream = parse_file(drakmon_log_path)

            for log_obj in stream:
                enrich_seqid(log_obj)
                engine.process(log_obj)

    out_path = analysis_dir / "detections.json"

    encoder = msgspec.json.Encoder()
    json_bytes = encoder.encode(context.findings)

    with open(out_path, "wb") as f:
        f.write(json_bytes)

    logger.info(f"Detection complete. Findings: {len(context.findings)}")


def enrich_seqid(log: Item):
    """Enrich log with source_seqid from process tree."""
    pid = log.raw.get("PID")
    if not pid:
        return

    evtid = log.raw.get("EventUID")
    proc = None

    # Try to find process by event ID first
    if evtid is not None:
        evtid_int = (
            int(evtid, 16)
            if isinstance(evtid, str) and evtid.startswith("0x")
            else int(evtid)
        )
        proc = context.process_tree.get_process_for_evtid(pid, evtid_int)

    # Fallback to getting the last process for this PID
    if not proc:
        proc = context.process_tree.get_process(pid)

    if proc:
        log.source_seqid = proc.seqid
    else:
        logger.debug(f"PID {pid} not found in process tree")

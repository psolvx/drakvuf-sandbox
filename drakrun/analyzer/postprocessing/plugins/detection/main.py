import logging

import msgspec

from ..plugin_base import PostprocessContext
from . import context
from .engine import DetectionEngine
from .logging_config import setup_logging
from .parser import parse_file
from . import registry
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline
from .sigma.backend import DrakvufSandboxBackend

logger = logging.getLogger(__name__)
setup_logging()

def run_detections(postprocess_context: PostprocessContext) -> None:
    """Run detection engine on analysis results.

    Args:
        postprocess_context: Analysis context with directory path.
    """

    analysis_dir = postprocess_context.analysis_dir
    logger.info("Starting detection engine...")

    drakmon_log_path = analysis_dir / "drakmon.log"

    if drakmon_log_path.exists():
        with DetectionEngine(postprocess_context) as engine:
            logger.info(f"Registering {len(registry.rules)} rules")
            for rule_cls in registry.rules:
                engine.register_rule(rule_cls())

            pipeline = ProcessingPipeline.from_yaml("./sigma/pipelines/pipeline.yaml")
            
            backend = DrakvufSandboxBackend(
                processing_pipeline=pipeline,
                collect_errors=True,
            )

            rules_path = "./sigma/rules"
            collection = SigmaCollection.load_ruleset(rules_path)

            result = backend.convert(collection)

            logger.info("Converted sigma rules")
            logger.info(result)
            return
            
            logger.info("Processing log file...")
            stream = parse_file(drakmon_log_path)

            for log_obj in stream:
                engine.process(log_obj)

    out_path = analysis_dir / "detections.json"

    encoder = msgspec.json.Encoder()
    json_bytes = encoder.encode(context.findings)

    with open(out_path, "wb") as f:
        f.write(json_bytes)

    logger.info(f"Detection complete. Findings: {len(context.findings)}")

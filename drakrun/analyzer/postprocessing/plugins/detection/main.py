import logging
from pathlib import Path

import msgspec

from drakrun.analyzer.postprocessing.plugins.detection.models import make_serializable

from ..plugin_base import PostprocessContext
from . import context
from .engine import CallbackInfo, DetectionEngine
from .logging_config import setup_logging, log_tree
from .parser import parse_file
from . import registry
from sigma.collection import SigmaCollection
from .sigma.backend import DrakvufSandboxBackend
from .sigma.pipelines import get_pipelines
from .sigma import sigma_callback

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

            backend = DrakvufSandboxBackend(
                processing_pipeline=get_pipelines(),
                collect_errors=True,
            )

            rules_paths = [Path("/opt/sigma/rules/windows")]
            collection = SigmaCollection.load_ruleset(rules_paths)

            results = backend.convert(collection)

            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")

            # Rules that were skipped and why
            for rule, error in backend.errors:
                print(f"SKIP {rule.title}: {error}")

            logger.info(type(results[0]))
            log_tree(logger, results[0])
            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")

            for name, event_type, condition in results:
                engine.register_callback(
                    CallbackInfo(
                        event_type=event_type,
                        condition=condition,
                        callback=sigma_callback,
                        rule_name=name,
                        pass_to_callback=True,
                    )
                )

            logger.info("Processing log file...")
            stream = parse_file(drakmon_log_path)

            for log_obj in stream:
                engine.process(log_obj)

    out_path = analysis_dir / "detections.json"

    encoder = msgspec.json.Encoder()
    json_bytes = encoder.encode(make_serializable(context.findings))

    with open(out_path, "wb") as f:
        f.write(json_bytes)

    logger.info(f"Detection complete. Findings: {len(context.findings)}")

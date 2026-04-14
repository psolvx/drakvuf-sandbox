import logging
from pathlib import Path
import re

import msgspec

from drakrun.analyzer.postprocessing.plugins.detection.models import make_serializable

from ..plugin_base import PostprocessContext
from . import context
from .engine import CallbackInfo, DetectionEngine
from .logging_config import setup_logging, log_tree
from .parser import parse_file
from . import registry
from sigma.collection import SigmaCollection
from .sigma.backend import ConvertedRule, DrakvufSandboxBackend
from .sigma.pipelines import get_pipelines
from .sigma import sigma_callback, SigmaRuleAdapter
from sympy.logic.boolalg import to_nnf
import sys 

sys.setrecursionlimit(3000)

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

            # TODO: config
            rules_paths = [Path("/opt/sigma/rules/windows/")]
            collection = SigmaCollection.load_ruleset(rules_paths)

            results: list[ConvertedRule] = backend.convert(collection)

            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")

            # Collect unique unmapped fields from skipped rules
            unmapped_fields = set()
            for rule, error in backend.errors:
                # Extract field name from error message like "No DRAKVUF event type mapping for source X"
                error_str = str(error)
                if "No drakvuf sandbox mapping for source" in error_str:
                    # Parse logsource from error
                    if "windows" in error_str:
                        match = re.search(r'windows/([a-z_]+)', error_str)
                        if match:
                            unmapped_fields.add(f"logsource:{match.group(1)}")
                elif "drakvuf sandbox mapping for sigma field" in error_str:
                    # Field mapping error - extract field name
                    match = re.search(r'No drakvuf sandbox mapping for sigma field (\w+)', error_str)
                    if match:
                        unmapped_fields.add(match.group(1))

            if unmapped_fields:
                logger.info(f"Unmapped fields ({len(unmapped_fields)}): {', '.join(sorted(unmapped_fields))}")

            # Rules that were skipped and why
            #for rule, error in backend.errors:
            #    logger.debug(f"SKIP {rule.title}: {error}")

            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")

            for converted_rule in results:
                # Wrap Sigma rule to conform to RuleProtocol
                adapted_rule = SigmaRuleAdapter(
                    rule=converted_rule.rule,
                    report_once=True,  # Sigma rules report once per process
                    per_process_instance=False,
                )
                
                engine.register_callback(
                    CallbackInfo(
                        event_type=converted_rule.event_type,
                        condition=converted_rule.query,
                        callback=sigma_callback,
                        rule=adapted_rule,  # Pass adapted rule
                        pass_to_callback=True,
                    )
                )

            logger.info("Processing log file...")
            stream = parse_file(drakmon_log_path)

            for evt in stream:
                engine.process(evt)

    out_path = analysis_dir / "detections.json"

    encoder = msgspec.json.Encoder()
    json_bytes = encoder.encode(context.findings)

    with open(out_path, "wb") as f:
        f.write(json_bytes)

    logger.info(f"Detection complete. Findings: {len(context.findings)}")

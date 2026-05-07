import logging
from pathlib import Path
import re

import msgspec

from drakrun.analyzer.postprocessing.plugins.detection.models import make_serializable, Event, Call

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
import sys
import cProfile

sys.setrecursionlimit(3000)

logger = logging.getLogger(__name__)
setup_logging()


def flatten_caused_by(event: Event) -> list[Call]:
    """Recursively flatten caused_by to extract only Call objects."""
    calls = []
    for e in getattr(event, 'caused_by', []):
        if isinstance(e, Call):
            calls.append(e)
        elif isinstance(e, Event):
            calls.extend(flatten_caused_by(e))
    return calls


def prepare_definitions_for_serialization(definitions: list) -> list:
    """Flatten caused_by lists in all FindingInstances to only Call objects."""
    for definition in definitions:
        for instance in definition.instances:
            if hasattr(instance, 'caused_by'):
                # Flatten caused_by to only Calls
                flattened = []
                for e in instance.caused_by:
                    if isinstance(e, Call):
                        flattened.append(e)
                    elif isinstance(e, Event):
                        flattened.extend(flatten_caused_by(e))
                setattr(instance, 'caused_by', flattened)
    return definitions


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
            rules_paths = [Path("/opt/sigma/rules/windows/"),
                           Path("/opt/sigma/rules-emerging-threats/"),
                           Path("/opt/sigma/rules-threat-hunting/windows/"),
                            Path("/opt/sigma-rules/rules/")
                        ]
            rules_paths = [Path("/opt/sigma/rules/windows/test/")]
            collection = SigmaCollection.load_ruleset(rules_paths)

            results: list[ConvertedRule] = backend.convert(collection)

            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")
            logger.info(f"{results[0]}")
            logger.info(f"{results[0].query.to_nnf()}")

            # Collect detailed statistics about unsupported rules
            unsupported_by_category = {}  # logsource -> count
            unsupported_by_field = {}  # field -> count
            unsupported_by_other = 0  # other errors

            for rule, error in backend.errors:
                error_str = str(error)

                # Categorize by logsource (missing event type)
                if "No drakvuf sandbox mapping for source" in error_str:
                    # Extract service or category from the SigmaLogSource
                    service_match = re.search(r"service='([a-z_-]+)'", error_str)
                    category_match = re.search(r"category='([a-z_-]+)'", error_str)
                    if service_match:
                        category = f"logsource:{service_match.group(1)}"
                        unsupported_by_category[category] = unsupported_by_category.get(category, 0) + 1
                    elif category_match:
                        category = f"logsource:{category_match.group(1)}"
                        unsupported_by_category[category] = unsupported_by_category.get(category, 0) + 1

                # Categorize by missing field
                elif "No drakvuf sandbox mapping for sigma field" in error_str:
                    match = re.search(r'No drakvuf sandbox mapping for sigma field (\w+)', error_str)
                    if match:
                        field = match.group(1)
                        unsupported_by_field[field] = unsupported_by_field.get(field, 0) + 1

                # Other errors
                else:
                    unsupported_by_other += 1

            # Log statistics
            total_rules = len(collection.rules)
            converted_rules = len(results)
            unsupported_rules = len(backend.errors)

            logger.info(f"Sigma rule conversion complete:")
            logger.info(f"  Total rules: {total_rules}")
            logger.info(f"  Converted: {converted_rules} ({100*converted_rules/total_rules:.1f}%)")
            logger.info(f"  Unsupported: {unsupported_rules} ({100*unsupported_rules/total_rules:.1f}%)")

            if unsupported_by_category:
                logger.info(f"Unsupported by category ({len(unsupported_by_category)} categories, {sum(unsupported_by_category.values())} rules):")
                for category, count in sorted(unsupported_by_category.items()):
                    logger.info(f"  {category}: {count} rules")

            if unsupported_by_field:
                logger.info(f"Unsupported by field ({len(unsupported_by_field)} fields, {sum(unsupported_by_field.values())} rules):")
                for field, count in sorted(unsupported_by_field.items(), key=lambda x: -x[1])[:10]:  # Top 10
                    logger.info(f"  {field}: {count} rules")

            if unsupported_by_other:
                logger.info(f"Other errors: {unsupported_by_other} rules")

            logger.info(f"Converted {len(results)}/{len(collection.rules)} sigma rules")

            for converted_rule in results:
                # Handle multiple event types (e.g., registry_event returns list)
                if isinstance(converted_rule, list):
                    converted_rules = converted_rule
                else:
                    converted_rules = [converted_rule]

                for cr in converted_rules:
                    # Wrap Sigma rule to conform to RuleProtocol
                    adapted_rule = SigmaRuleAdapter(
                        rule=cr.rule,
                    )

                    engine.register_callback(
                        CallbackInfo(
                            event_type=cr.event_type,
                            condition=cr.query.to_nnf(),
                            callback=sigma_callback,
                            rule=adapted_rule,  # Pass adapted rule
                            pass_to_callback=True,
                            converted_rule=cr,  # Pass converted rule
                        )
                    )

            engine.log_stats()
            logger.info("Processing log file...")
            stream = parse_file(drakmon_log_path)

            PROFILE = False

            if PROFILE:
                # Profile the main processing loop
                profiler = cProfile.Profile()
                profiler.enable()

            for evt in stream:
                engine.process(evt)

            if PROFILE:
                profiler.disable()
                # Print profiling stats
                import pstats
                from io import StringIO
                stats = pstats.Stats(profiler)
                stats.sort_stats('cumulative')
                stats_stream = StringIO()
                stats.print_stats(30)  # Top 30 functions
                logger.info(f"Profiling results:\n{stats_stream.getvalue()}")

                # Also print stats sorted by total time
                stats_stream = StringIO()
                stats.sort_stats('tottime')
                stats.print_stats(30)
                logger.info(f"Profiling by total time:\n{stats_stream.getvalue()}")

    out_path = analysis_dir / "detections.json"

    # Get all definitions and calculate total instances
    definitions = list(context.finding_definitions.values())
    total_instances = sum(len(defn.instances) for defn in definitions)

    logger.info(f"definitions: {definitions}")
    # Flatten caused_by lists to only Call objects before serialization
    #definitions = prepare_definitions_for_serialization(definitions)

    encoder = msgspec.json.Encoder()
    json_bytes = encoder.encode(definitions)

    with open(out_path, "wb") as f:
        f.write(json_bytes)

    logger.info(f"Detection complete. Rules: {len(definitions)}, Total instances: {total_instances}")

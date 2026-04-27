#!/usr/bin/env python3
"""
Check which VT Sigma rules are supported by the Drakvuf backend.

For each sample in the VT Sigma database, this script:
1. Gets the rules that matched the sample
2. Tries to convert each rule using the Drakvuf backend
3. Displays the condition for supported rules
"""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

# Add detection plugin to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from drakrun.analyzer.postprocessing.plugins.detection.sigma.backend import (
    DrakvufSandboxBackend,
    ConvertedRule,
)
from drakrun.analyzer.postprocessing.plugins.detection.sigma.pipelines import get_pipelines
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule
from drakrun.analyzer.postprocessing.plugins.detection.expr import (
    FieldCondition,
    AndCondition,
    OrCondition,
    NotCondition,
)

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def format_condition(condition) -> str:
    """Format a condition object in a human-readable way.

    Args:
        condition: A Condition object (FieldCondition, AndCondition, etc.)

    Returns:
        Human-readable string representation
    """
    if isinstance(condition, FieldCondition):
        # Format field conditions nicely
        path = ".".join(condition.path)
        op = condition.op
        value = condition.value

        # Map operators to readable symbols
        op_symbols = {
            "exact": "==",
            "ne": "!=",
            "gt": ">",
            "gte": ">=",
            "lt": "<",
            "lte": "<=",
            "contains": "contains",
            "icontains": "contains (case-insensitive)",
            "startswith": "startswith",
            "istartswith": "startswith (case-insensitive)",
            "endswith": "endswith",
            "iendswith": "endswith (case-insensitive)",
            "re": "matches regex",
            "ire": "matches regex (case-insensitive)",
            "in": "in",
        }

        op_str = op_symbols.get(op, op)

        # Format value based on type
        if isinstance(value, str):
            value_str = f'"{value}"'
        elif isinstance(value, (list, set, tuple)):
            items = ', '.join(f'"{v}"' if isinstance(v, str) else str(v) for v in value)
            value_str = f"[{items}]"
        else:
            value_str = str(value)

        return f"{path} {op_str} {value_str}"

    elif isinstance(condition, AndCondition):
        # Format AND conditions
        parts = [format_condition(arg) for arg in condition.args]
        if len(parts) == 2:
            return f"({parts[0]}) AND ({parts[1]})"
        return "(" + " AND ".join(parts) + ")"

    elif isinstance(condition, OrCondition):
        # Format OR conditions
        parts = [format_condition(arg) for arg in condition.args]
        if len(parts) == 2:
            return f"({parts[0]}) OR ({parts[1]})"
        return "(" + " OR ".join(parts) + ")"

    elif isinstance(condition, NotCondition):
        # Format NOT conditions
        inner = format_condition(condition.args[0])
        return f"NOT ({inner})"

    else:
        # Fallback to string representation
        return str(condition)


def load_sigma_rule_by_id_or_title(
    rule_id: str,
    rule_title: str,
    rules_paths: list[Path]
) -> SigmaRule | None:
    """Load a Sigma rule by title from the given paths.

    Note: VT Sigma database uses SHA256 hashes as rule IDs, not Sigma UUIDs.
    We match by title instead.

    Args:
        rule_id: SHA256 hash from VT database (not used for matching)
        rule_title: Title of the rule to find
        rules_paths: List of directories to search

    Returns:
        SigmaRule if found, None otherwise
    """
    for path in rules_paths:
        if path.is_file():
            yaml_files = [path]
        else:
            yaml_files = list(path.rglob("*.yml")) + list(path.rglob("*.yaml"))

        for yaml_file in yaml_files:
            try:
                with open(yaml_file, 'r', encoding='utf-8') as f:
                    content = f.read()

                # Parse YAML to check title before full Sigma parsing
                import yaml
                rule_dict = yaml.safe_load(content)
                if rule_dict and isinstance(rule_dict, dict):
                    file_title = rule_dict.get('title')
                    if file_title == rule_title:
                        # Found it, parse as Sigma rule
                        logger.debug(f"Found rule '{rule_title}' in {yaml_file}")
                        from sigma.rule import SigmaRule
                        return SigmaRule.from_yaml(content)
            except Exception as e:
                logger.debug(f"Failed to load {yaml_file}: {e}")
                continue

    return None


def check_sample_rules(
    conn: sqlite3.Connection,
    sample_sha256: str,
    backend: DrakvufSandboxBackend,
    rules_paths: list[Path],
    show_conditions: bool = True,
) -> dict:
    """Check which rules for a sample are supported.

    Args:
        conn: Database connection
        sample_sha256: SHA256 of the sample
        backend: Drakvuf backend
        rules_paths: Paths to search for Sigma rules
        show_conditions: Whether to display converted conditions

    Returns:
        Dictionary with stats about supported/unsupported rules
    """
    c = conn.cursor()

    # Get rules matching this sample
    c.execute("""
        SELECT DISTINCT r.rule_id, r.rule_title, r.rule_level
        FROM rules r
        JOIN matches m ON r.rule_id = m.rule_id
        WHERE m.sha256 = ?
    """, (sample_sha256,))

    rules = c.fetchall()

    if not rules:
        logger.info(f"Sample {sample_sha256}: No rules found")
        return {"total": 0, "supported": 0, "unsupported": 0}

    logger.info(f"\n{'='*100}")
    logger.info(f"Sample: {sample_sha256}")
    logger.info(f"{'='*100}")

    stats = {"total": len(rules), "supported": 0, "unsupported": 0}

    for rule_id, title, level in rules:
        logger.info(f"\nRule: {title}")
        logger.info(f"  DB ID: {rule_id}")
        logger.info(f"  Level: {level}")

        # Load the rule file by title (VT uses SHA256 as ID, not Sigma UUID)
        sigma_rule = load_sigma_rule_by_id_or_title(rule_id, title, rules_paths)

        if sigma_rule is None:
            logger.warning(f"  ❌ Rule file not found in provided paths")
            stats["unsupported"] += 1
            continue

        # Try to convert using Drakvuf backend
        try:
            collection = SigmaCollection([sigma_rule])
            results: list[ConvertedRule] = backend.convert(collection)

            if results:
                logger.info(f"  ✅ Supported")
                stats["supported"] += 1

                if show_conditions:
                    for converted in results:
                        logger.info(f"  Event type: {converted.event_type.__name__}")
                        logger.info(f"  Condition: {format_condition(converted.query)}")
            else:
                logger.warning(f"  ❌ Converted to empty result")
                stats["unsupported"] += 1

        except Exception as e:
            logger.warning(f"  ❌ Conversion failed: {e}")
            stats["unsupported"] += 1

    return stats


def list_samples(conn: sqlite3.Connection) -> list[tuple]:
    """List all samples in the database.

    Returns:
        List of (sha256, rule_count) tuples
    """
    c = conn.cursor()
    c.execute("""
        SELECT s.sha256, COUNT(DISTINCT m.rule_id) as rule_count
        FROM samples s
        JOIN matches m ON s.sha256 = m.sha256
        GROUP BY s.sha256
        ORDER BY rule_count DESC
    """)

    return c.fetchall()


def main():
    parser = argparse.ArgumentParser(
        description="Check which VT Sigma rules are supported by Drakvuf backend"
    )
    parser.add_argument(
        "--db",
        default="/opt/vt_sigma.db",
        help="Path to VT Sigma database (default: /opt/vt_sigma.db)"
    )
    parser.add_argument(
        "--rules",
        nargs="+",
        type=Path,
        default=[
            Path("/opt/sigma/rules/windows/"),
            Path("/opt/sigma/rules-emerging-threats/"),
            Path("/opt/sigma/rules-threat-hunting/windows/"),
            Path("/opt/sigma-rules/rules/"),
        ],
        help="Paths to Sigma rule files or directories"
    )
    parser.add_argument(
        "--sha256",
        help="Check specific sample by SHA256"
    )
    parser.add_argument(
        "--list-samples",
        action="store_true",
        help="List all samples with rule counts"
    )
    parser.add_argument(
        "--no-conditions",
        action="store_true",
        help="Don't display converted conditions"
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output"
    )

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Connect to database
    if not Path(args.db).exists():
        logger.error(f"Database not found: {args.db}")
        return 1

    conn = sqlite3.connect(args.db)

    # List samples
    if args.list_samples:
        print(f"{'SHA256':64} | {'RULES':5}")
        print("-" * 72)
        for sha256, count in list_samples(conn):
            print(f"{sha256} | {count:^5}")
        conn.close()
        return 0

    # Initialize Drakvuf backend
    backend = DrakvufSandboxBackend(
        processing_pipeline=get_pipelines(),
        collect_errors=True,
    )

    # Check specific sample or all samples
    if args.sha256:
        samples = [(args.sha256, None)]
    else:
        samples = list_samples(conn)

    if not samples:
        logger.warning("No samples found in database")
        conn.close()
        return 1

    show_conditions = not args.no_conditions

    # Check each sample
    total_stats = {"total": 0, "supported": 0, "unsupported": 0}

    for sha256, _ in samples:
        stats = check_sample_rules(
            conn,
            sha256,
            backend,
            args.rules,
            show_conditions=show_conditions,
        )

        for key in total_stats:
            total_stats[key] += stats[key]

    # Summary
    logger.info(f"\n{'='*100}")
    logger.info("SUMMARY")
    logger.info(f"{'='*100}")
    logger.info(f"Total rules checked: {total_stats['total']}")
    logger.info(f"Supported: {total_stats['supported']} ({100*total_stats['supported']/total_stats['total']:.1f}%)" if total_stats['total'] > 0 else "Supported: 0")
    logger.info(f"Unsupported: {total_stats['unsupported']} ({100*total_stats['unsupported']/total_stats['total']:.1f}%)" if total_stats['total'] > 0 else "Unsupported: 0")

    # Show backend errors
    if backend.errors:
        logger.info(f"\nBackend errors ({len(backend.errors)}):")
        for rule, error in backend.errors[:10]:  # Show first 10
            logger.info(f"  - {error}")

    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

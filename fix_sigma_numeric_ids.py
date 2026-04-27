#!/usr/bin/env python3
"""
Fix Sigma rules with numeric IDs.

Some Sigma rules (e.g., from Joe Security) use numeric IDs like:
    id: 200021

This breaks Sigma's UUID parser. This script converts numeric IDs to UUIDs
using a namespace-based approach for consistency.

Usage:
    python fix_sigma_numeric_ids.py /path/to/sigma/rules
"""

import argparse
import logging
import uuid
import yaml
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def fix_numeric_id_in_file(yaml_file: Path, dry_run: bool = False) -> bool:
    """Fix a single Sigma rule file with numeric ID.

    Args:
        yaml_file: Path to Sigma rule YAML file
        dry_run: If True, don't modify files

    Returns:
        True if file was modified (or would be modified in dry run)
    """
    try:
        with open(yaml_file, 'r', encoding='utf-8') as f:
            content = f.read()

        rule_dict = yaml.safe_load(content)
        if not isinstance(rule_dict, dict):
            return False

        rule_id = rule_dict.get('id')
        if not isinstance(rule_id, int):
            return False

        # Convert numeric ID to UUID using a namespace-based approach
        # Use UUID v5 (SHA-1 based) with a DNS namespace for consistency
        namespace = uuid.NAMESPACE_DNS
        rule_id_str = str(rule_id)
        new_uuid = uuid.uuid5(namespace, f"joesecurity-{rule_id_str}")
        rule_dict['id'] = str(new_uuid)

        logger.info(f"{yaml_file}: Converting numeric ID {rule_id} -> {new_uuid}")

        if not dry_run:
            # Write back with proper formatting
            with open(yaml_file, 'w', encoding='utf-8') as f:
                yaml.dump(rule_dict, f, default_flow_style=False, sort_keys=False, allow_unicode=True)

        return True

    except Exception as e:
        logger.error(f"{yaml_file}: Failed to process - {e}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description='Fix Sigma rules with numeric IDs by converting them to UUIDs'
    )
    parser.add_argument(
        'paths',
        nargs='+',
        type=Path,
        help='Paths to Sigma rule files or directories'
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Show what would be changed without modifying files'
    )

    args = parser.parse_args()

    total_files = 0
    modified_files = 0

    for path in args.paths:
        if path.is_file():
            yaml_files = [path]
        elif path.is_dir():
            yaml_files = list(path.rglob("*.yml")) + list(path.rglob("*.yaml"))
        else:
            logger.warning(f"Path does not exist: {path}")
            continue

        for yaml_file in yaml_files:
            total_files += 1
            if fix_numeric_id_in_file(yaml_file, dry_run=args.dry_run):
                modified_files += 1

    action = "would be modified" if args.dry_run else "modified"
    logger.info(f"Complete: {modified_files}/{total_files} files {action}")


if __name__ == '__main__':
    main()

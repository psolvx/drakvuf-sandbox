import logging
from dataclasses import dataclass
from typing import Optional, List

from sigma.rule import SigmaRule

from drakrun.analyzer.postprocessing.plugins.detection.engine import CallbackInfo
from drakrun.analyzer.postprocessing.plugins.detection.models import Event, Finding, Confidence

logger = logging.getLogger(__name__)


@dataclass
class SigmaRuleAdapter:
    """Adapts a Sigma rule to the RuleProtocol interface."""

    rule: SigmaRule
    report_once: bool = True  # Sigma rules default to report once
    per_process_instance: bool = False  # Sigma rules are callbacks, no instance

    @property
    def name(self) -> str:
        return self.rule.name or self.rule.title

    @property
    def title(self) -> Optional[str]:
        return self.rule.title

    @property
    def description(self) -> Optional[str]:
        return self.rule.description

    @property
    def tags(self) -> List[str]:
        return self.rule.tags if hasattr(self.rule, 'tags') else []

    @property
    def author(self) -> Optional[str]:
        return self.rule.author if hasattr(self.rule, 'author') else None

    @property
    def id(self) -> Optional[str]:
        return self.rule.id if hasattr(self.rule, 'id') else None


def sigma_callback(event: Event, info: CallbackInfo):
    rule = info.rule
    logger.info(f"callback :{event}, {rule.name}")

    # Build description from rule metadata (lazy evaluation)
    if rule.title:
        description = rule.title
        if rule.description:
            description += f" | {rule.description}"
        if rule.id:
            description += f" | ID: {rule.id}"
    elif rule.description:
        description = rule.description
    else:
        description = rule.name

    # Create finding with metadata
    return Finding.from_events(
        "Sigma rule match",
        event,
        description=description,
        confidence=Confidence.medium,
        tags=rule.tags if hasattr(rule, 'tags') else [],
        author=rule.author if hasattr(rule, 'author') else None,
        rule_id=rule.id if hasattr(rule, 'id') else None,
    )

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
    from .. import context
    from ..models import FindingInstance, FindingDefinition
    from ..expr import format_condition

    rule = info.rule
    logger.info(f"callback :{event}, {rule.name}")

    # Get or create definition
    key = (rule.id if hasattr(rule, 'id') else None, rule.title or "Sigma rule match")
    if key not in context.finding_definitions:
        # Extract full sigma rule information
        sigma_logsource = {}
        sigma_detection = {}
        sigma_condition_str = None

        if hasattr(rule, 'logsource') and rule.logsource:
            sigma_logsource = {
                'category': rule.logsource.category if hasattr(rule.logsource, 'category') else None,
                'product': rule.logsource.product if hasattr(rule.logsource, 'product') else None,
                'service': rule.logsource.service if hasattr(rule.logsource, 'service') else None,
                'definition': rule.logsource.definition if hasattr(rule.logsource, 'definition') else None,
            }

        if hasattr(rule, 'detection') and rule.detection:
            # Convert detection to dict representation
            sigma_detection = {
                'condition': rule.detection.condition if hasattr(rule.detection, 'condition') else None,
                'detections': {}
            }
            # Add detection items
            if hasattr(rule.detection, 'detections'):
                for det_name, det_obj in rule.detection.detections.items():
                    sigma_detection['detections'][det_name] = str(det_obj)

            sigma_condition_str = str(rule.detection.condition) if hasattr(rule.detection, 'condition') else None

        # Build description from rule metadata (lazy evaluation)
        description = None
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

        # Create new definition
        definition = FindingDefinition(
            title=rule.title or "Sigma rule match",
            description=description,
            tags=rule.tags if hasattr(rule, 'tags') else [],
            author=rule.author if hasattr(rule, 'author') else None,
            rule_id=rule.id if hasattr(rule, 'id') else None,
            sigma_logsource=sigma_logsource,
            sigma_detection=sigma_detection,
            sigma_condition=sigma_condition_str,
        )

        # Add converted drakvuf info if available
        if info.converted_rule:
            cr = info.converted_rule
            definition.drakvuf_event_type = cr.event_type.__name__
            definition.drakvuf_condition = format_condition(cr.query)

        context.finding_definitions[key] = definition

    # Create instance
    instance = FindingInstance.from_events(
        event,
        confidence=Confidence.medium,
    )

    # Add instance to definition
    context.finding_definitions[key].add_instance(instance)
    logger.info(f"Finding instance added: {rule.title}")

    return instance  # Callback now returns FindingInstance

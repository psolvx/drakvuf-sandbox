import logging

from drakrun.analyzer.postprocessing.plugins.detection.engine import CallbackInfo
from drakrun.analyzer.postprocessing.plugins.detection.models import Event, Finding

logger = logging.getLogger(__name__)

def sigma_callback(event: Event, info: CallbackInfo):
    logger.info(
        f"sigma rule {info.rule_name} matched event: {event} on condition {info.condition}"
    )
    return Finding.from_events("Sigma rule match", event, description=info.rule_name)

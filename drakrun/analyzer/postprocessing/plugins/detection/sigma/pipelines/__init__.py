from .reversed_sysmon import reversed_sysmon_pipeline
from .drakvuf_sandbox import build_drakvuf_pipeline


def get_pipelines():
    return reversed_sysmon_pipeline() + build_drakvuf_pipeline()

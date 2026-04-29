from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection

def convert_yaml_rule(backend, yaml_rule):
    """Helper function to convert a YAML rule string."""
    rule = SigmaRule.from_yaml(yaml_rule)
    collection = SigmaCollection([rule])
    results = backend.convert(collection)
    assert len(results) == 1, f"Expected 1 result, got {len(results)}"
    return results[0]
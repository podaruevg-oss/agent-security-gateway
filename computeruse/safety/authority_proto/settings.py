"""Fixed deployed paths; explicit development mode follows this source checkout."""

import json
from pathlib import Path

INSTALLED_MODULE_ROOT = Path(
    "C:/Program Files/CerberusAuthorityP3/active/modules/safety/authority_proto")
INSTALLED_CONFIG = Path("C:/ProgramData/CerberusAuthorityP3/config/config.json")
INSTALLED_STATE = Path("C:/ProgramData/CerberusAuthorityP3/state")

def development_module_root():
    """Identify a source checkout without accepting an environment or CLI path."""
    root = Path(__file__).resolve().parent
    if root.name != "authority_proto" or root.parent.name != "safety":
        raise RuntimeError("unrecognized Authority source layout")
    if not (root / "config.json").is_file():
        raise RuntimeError("unrecognized Authority source checkout")
    return root


def config_path(*, development_harness=False):
    root = Path(__file__).resolve().parent
    if root == INSTALLED_MODULE_ROOT:
        return INSTALLED_CONFIG
    if development_harness and root == development_module_root():
        return root / "config.json"
    raise RuntimeError("unrecognized Authority module root")


def validate_config(data):
    """Exact deny-only prototype schema; bool and float are not integers."""
    if type(data) is not dict or set(data) != {"backend", "request_limit"}:
        raise ValueError("invalid Authority prototype config keys")
    if type(data["backend"]) is not str or data["backend"] != "deny-only":
        raise ValueError("invalid Authority prototype backend")
    if type(data["request_limit"]) is not int or data["request_limit"] != 1:
        raise ValueError("invalid Authority prototype request limit")
    return data


def load_config(*, development_harness=False):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate trusted config key")
            result[key] = value
        return result

    data = json.loads(config_path(development_harness=development_harness)
                      .read_text(encoding="utf-8"), object_pairs_hook=unique)
    return validate_config(data)

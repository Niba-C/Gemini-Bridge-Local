"""The core is permanent. Optional tools are advertised dynamically on each MCP connection."""
import time

from .local_agent_state import BridgeError, locked
from .local_host_policy import read, save

OPTIONAL_MODULES = ("dcc_3d", "remote")


def modules(state):
    doc = read(state / "modules.json", 8192)
    raw = doc.get("modules")
    if doc.get("format") != 1 or not isinstance(raw, dict):
        raise BridgeError("invalid_modules")
    unknown = set(raw) - set(OPTIONAL_MODULES)
    if unknown:
        raise BridgeError("invalid_modules")
    dcc_value = raw.get("dcc_3d")
    remote_value = raw.get("remote", False)
    if type(dcc_value) is not bool or type(remote_value) is not bool:
        raise BridgeError("invalid_modules")
    return {"core": True, "dcc_3d": dcc_value, "remote": remote_value}


def set_module(state, name, enabled):
    if name not in OPTIONAL_MODULES or type(enabled) is not bool:
        raise BridgeError("core_required" if name == "core" else "unknown_module")
    with locked(state, "modules.lock"):
        current = modules(state)
        updated = {key: current[key] for key in OPTIONAL_MODULES}
        updated[name] = enabled
        save(state / "modules.json", dict(format=1, modules=updated, updated_at=time.time()))
        return modules(state)


def require_dcc(state):
    if not modules(state)["dcc_3d"]:
        raise BridgeError("module_disabled", module="dcc_3d")


def require_remote(state):
    if not modules(state)["remote"]:
        raise BridgeError("module_disabled", module="remote")

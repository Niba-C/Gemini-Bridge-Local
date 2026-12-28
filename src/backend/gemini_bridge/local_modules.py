"""The core is permanent. Optional tools are advertised dynamically on each MCP connection."""
import time

from .local_agent_state import BridgeError, locked
from .local_host_policy import read, save


def modules(state):
    doc = read(state / "modules.json", 8192)
    value = doc.get("modules", {}).get("dcc_3d")
    if doc.get("format") != 1 or type(value) is not bool:
        raise BridgeError("invalid_modules")
    return {"core": True, "dcc_3d": value}


def set_module(state, name, enabled):
    if name != "dcc_3d" or type(enabled) is not bool:
        raise BridgeError("core_required" if name == "core" else "unknown_module")
    with locked(state, "modules.lock"):
        save(state / "modules.json", dict(format=1, modules={name: enabled}, updated_at=time.time()))
        return modules(state)


def require_dcc(state):
    if not modules(state)["dcc_3d"]:
        raise BridgeError("module_disabled", module="dcc_3d")

"""Private state shared by the owner CLI and the local daemon. No workspace I/O."""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

from . import local_host_policy as storage

DIRS = ("daemon", "daemon/queue", "daemon/queue/pending", "daemon/queue/responses",
        "dcc-sessions", "logs", "snapshots", "snapshots/blobs", "snapshots/records",
        "snapshots/trash", "cache", "sessions", "remote", "remote/keys")
SNAP_ID = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{12}")
LOCKS = ("workspaces.lock", "modules.lock", "snapshots.lock", "leases.lock",
         "daemon/instance.lock", "cache/pdf.lock", "remote/remote.lock")
PLAIN = (*LOCKS, "logs/daemon.log", "logs/stdio.log", "logs/remote-audit.jsonl")
DOCUMENTS = ("workspaces.json", "modules.json", "pause.json", "leases.json", "snapshots/index.json",
             "remote/hosts.json", "remote/locks.json")


class BridgeError(ValueError):
    """A short safe code and optional machine-readable diagnostics for the client."""
    def __init__(self, code, **details):
        super().__init__(code)
        self.code = code
        self.details = details

    def result(self):
        return {"error": self.code, **self.details}


def require_private(path, kind=stat.S_ISREG, mode=0o600):
    info = storage.private(path, kind)
    if stat.S_IMODE(info.st_mode) != mode:
        raise BridgeError("insecure_host_state", file=path.name)
    return info


workspace_lock = ContextVar('workspace_lock', default=None)
client_session = ContextVar('client_session', default=None)


@contextmanager
def locked(state, name, *, shared=False):
    path = state / name
    require_private(path)
    with os.fdopen(os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+") as file:
        info = os.fstat(file.fileno())
        if (info.st_dev, info.st_ino) != (path.lstat().st_dev, path.lstat().st_ino):
            raise BridgeError("state_replaced")
        fcntl.flock(file, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        token = workspace_lock.set((state, shared)) if name == "workspaces.lock" else None
        try:
            yield
        finally:
            if token:
                workspace_lock.reset(token)


def initialize(state, installation):
    """Called once by the installer. Never repair unsafe existing files implicitly."""
    require_private(state, stat.S_ISDIR, 0o700)
    for name in DIRS:
        storage.ensure_dir(state / name)
        require_private(state / name, stat.S_ISDIR, 0o700)
    for name in PLAIN:
        path = state / name
        if not os.path.lexists(path):
            path.touch(mode=0o600, exist_ok=False)
        require_private(path)
    defaults = {
        "workspaces.json": dict(format=1, installation=installation, default=None, workspaces={}),
        "modules.json": dict(format=1, modules={"dcc_3d": False, "remote": False}, updated_at=time.time()),
        "pause.json": dict(paused=False, updated_at=time.time()),
        "leases.json": dict(format=1, installation=installation, leases=[]),
        "snapshots/index.json": [],
        "remote/hosts.json": dict(
            schema_version="1.3.0",
            security_defaults=dict(
                fail_closed_when_manager_offline=True,
                allow_arbitrary_exec=False,
                require_host_key_pinning=True,
                max_single_file_bytes=536870912,
                transfer_window_10m_bytes=2147483648,
                max_concurrent_tasks_per_host=2,
                auto_trip_violation_threshold=3,
            ),
            hosts={},
        ),
        "remote/locks.json": dict(format=1, locked_hosts={}),
    }
    for name, value in defaults.items():
        path = state / name
        if not os.path.lexists(path):
            storage.save(path, value)
        require_private(path)


def validate(state, *, deep=True):
    for name in DIRS:
        require_private(state / name, stat.S_ISDIR, 0o700)
    for name in (*PLAIN, *DOCUMENTS):
        require_private(state / name)
    for name in ("daemon/daemon.pid", "daemon/daemon.json", "enabled", "network-env.json", "approvals.json",
                 "cache/gb-pdf-helper.sha256", "cache/gb-pdf-helper"):
        try:
            require_private(state / name, mode=0o700 if name.endswith("gb-pdf-helper") else 0o600)
        except FileNotFoundError:
            pass
    if deep:
        from .local_runtime import network_env
        from .local_remote_policy import load_hosts_config, load_locks_doc
        network_env(state)
        load_hosts_config(state)
        load_locks_doc(state)
        trash = state / "snapshots/trash"
        for name in ("snapshots", "sessions", "dcc-sessions", "daemon/queue", "cache", "remote"):
            for path in (state / name).rglob("*"):
                try:
                    info = path.lstat()
                    if path.parent == trash:
                        if not SNAP_ID.fullmatch(path.name):
                            raise BridgeError("invalid_trash_slot")
                        require_private(path, stat.S_ISDIR, 0o700)
                    elif path != trash and path.is_relative_to(trash):
                        # The two enclosing private directories isolate the original
                        # workspace objects. Preserve their modes for compensation.
                        if not (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode)
                                                               and info.st_nlink == 1)):
                            raise BridgeError("invalid_trash_payload")
                    elif stat.S_ISDIR(info.st_mode):
                        require_private(path, stat.S_ISDIR, 0o700)
                    elif path.parent == state / "cache" and path.name == "gb-pdf-helper":
                        require_private(path, mode=0o700)
                    elif path.parent != state / "cache" or not path.name.startswith(".compile-"):
                        require_private(path)
                except FileNotFoundError:
                    # Concurrent queue consumers, atomic replaces and quota GC.
                    continue


def pause_status(state):
    doc = storage.read(state / "pause.json", 2048)
    if type(doc.get("paused")) is not bool:
        raise BridgeError("invalid_pause_state")
    return doc


def set_pause(state, paused):
    with locked(state, "workspaces.lock"):
        doc = dict(paused=paused, updated_at=time.time())
        storage.save(state / "pause.json", doc)
        return doc


def require_active(state):
    if pause_status(state)["paused"]:
        raise BridgeError("bridge_paused")

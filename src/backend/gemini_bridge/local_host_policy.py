"""Owner policy bound to an installation, project registration generation and root identity."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
import uuid

from . import local_runtime as runtime
from .sensitive_files import is_sensitive_relpath

CAPS = dict(host_commands="host-commands", dcc_headless="dcc-headless",
            dcc_live_actions="dcc-live", dcc_live_python="dcc-python")
DEFAULT_ENV = ["TOOLCHAINS", "UE_ROOT", "DEVELOPER_DIR", "CMAKE_BUILD_TYPE",
               "CMAKE_GENERATOR", "BLENDER_USER_SCRIPTS", "PYTHONUNBUFFERED"]


class _AttrList(ctypes.Structure):
    _fields_ = [
        ("bitmapcount", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("commonattr", ctypes.c_uint32),
        ("volattr", ctypes.c_uint32),
        ("dirattr", ctypes.c_uint32),
        ("fileattr", ctypes.c_uint32),
        ("forkattr", ctypes.c_uint32),
    ]


_LIBC = None


def volume_id(path, st=None):
    """Return a reboot-stable volume UUID on macOS when available, else st_dev."""
    global _LIBC
    if sys.platform == "darwin":
        try:
            if _LIBC is None:
                _LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            attrs = _AttrList(5, 0, 0, 0x80040000, 0, 0, 0)
            buf = ctypes.create_string_buffer(64)
            if _LIBC.getattrlist(os.fsencode(path), ctypes.byref(attrs), buf, 64, 1) == 0:
                if struct.unpack_from("I", buf, 0)[0] >= 20:
                    raw = buf.raw[4:20]
                    if any(raw):
                        return str(uuid.UUID(bytes=raw))
        except (OSError, AttributeError, ValueError, struct.error):
            pass
    return (st or Path(path).lstat()).st_dev


def path_identity(path, st=None):
    st = st or Path(path).lstat()
    return [volume_id(path, st), st.st_ino]


def _legacy_dev_matches(old_dev, st, vol):
    if type(old_dev) is not int:
        return False
    if old_dev == st.st_dev:
        return True
    return (sys.platform == "darwin" and isinstance(vol, str) and st.st_ino > 2
            and ((old_dev >> 24) & 0xff) == ((st.st_dev >> 24) & 0xff))


def same_identity(recorded, path, st=None, *, allow_legacy_dev=False):
    if not isinstance(recorded, list) or len(recorded) != 2 or type(recorded[1]) is not int:
        return False
    st = st or Path(path).lstat()
    vol = volume_id(path, st)
    if recorded == [vol, st.st_ino]:
        return True
    return bool(allow_legacy_dev and recorded[1] == st.st_ino
                and _legacy_dev_matches(recorded[0], st, vol))


def same_workspace_identity(recorded, path, st=None, *, allow_list=False, allow_legacy_dev=False):
    st = st or Path(path).lstat()
    vol = volume_id(path, st)
    if isinstance(recorded, list):
        return False if not allow_list else same_identity(
            recorded, path, st, allow_legacy_dev=allow_legacy_dev)
    if not isinstance(recorded, str):
        return False
    if recorded == f"{vol}:{st.st_ino}":
        return True
    if not allow_legacy_dev:
        return False
    dev_str, sep, ino_str = recorded.partition(":")
    if not sep or not dev_str.isdigit() or not ino_str.isdigit():
        return False
    return int(ino_str) == st.st_ino and _legacy_dev_matches(int(dev_str), st, vol)


def atomic(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def save(path, value):
    atomic(path, json.dumps(value, allow_nan=False).encode())


def private(path, kind=stat.S_ISREG):
    st = path.lstat()
    if (not kind(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077
            or (kind is stat.S_ISREG and st.st_nlink != 1)):
        raise PermissionError("insecure_host_state")
    return st


def read(path, limit=8 << 20):
    if private(path).st_size > limit:
        raise ValueError("oversized_state")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        obj = json.loads(f.read(limit + 1))
    if not isinstance(obj, dict):
        raise ValueError("invalid_state")
    return obj


def ensure_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    private(path, stat.S_ISDIR)
    return path


def project_path(root, relative, *, kind="file"):
    if (not isinstance(relative, str) or not relative or "\\" in relative or relative.startswith(("/", "~"))
            or any(ord(c) < 32 for c in relative) or ".." in Path(relative).parts
            or is_sensitive_relpath(relative)[0] or ".gemini-bridge-personal" in relative.casefold().split("/")):
        raise ValueError("unsafe_relative_path")
    path = root / relative
    if path.resolve() != path or not path.is_relative_to(root):
        raise ValueError("unsafe_relative_path")
    if kind == "dir" or (kind == "input" and path.is_dir()):
        if not path.is_dir():
            raise ValueError("invalid_directory")
    elif path.exists():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("invalid_regular_file")
    elif kind != "output":
        raise ValueError("file_not_found")
    return path


def defaults():
    return dict(execution_mode="safe_tasks", capabilities=dict.fromkeys(CAPS, False),
                allowed_env_vars=list(DEFAULT_ENV), max_job_timeout_seconds=1800, max_concurrent_jobs=2)


def _load(state, mode):
    path = state / "host-dev.json"
    if not os.path.lexists(path):
        return {"format": 1, "installation": mode["installation"], "projects": {}}
    doc = read(path)
    if doc.get("format") != 1 or doc.get("installation") != mode["installation"] or not isinstance(doc.get("projects"), dict):
        raise ValueError("invalid_host_policy")
    return doc


def policy(state, mode, name):
    reg = mode.get("personal_projects", {}).get(name)
    if not reg:
        return defaults()
    item = _load(state, mode)["projects"].get(name, {})
    if not isinstance(item, dict):
        raise ValueError("invalid_host_policy")
    if item.get("generation") != reg["generation"] or item.get("execution_mode") != "host_dev":
        return defaults()
    if (not isinstance(item.get("capabilities"), dict) or not isinstance(item.get("allowed_env_vars"), list)
            or type(item.get("max_job_timeout_seconds")) is not int or type(item.get("max_concurrent_jobs")) is not int
            or set(item["capabilities"]) != CAPS.keys() or any(type(v) is not bool for v in item["capabilities"].values())
            or not all(runtime.valid_host_key(k) for k in item["allowed_env_vars"])
            or not 1 <= item["max_job_timeout_seconds"] <= 86400 or not 1 <= item["max_concurrent_jobs"] <= 32):
        raise ValueError("invalid_host_policy")
    if not reg["editable"]:
        return defaults()
    return {k: item[k] for k in defaults()}


def registration(name, capability=None, *, active=True):
    from . import local_rc as rc
    rc.check_install()
    mode = rc.install_mode()
    reg = mode.get("personal_projects", {}).get(name)
    if not reg or (active and not rc.enabled(mode)):
        raise PermissionError("registration_unavailable")
    if rc.trial.root_identity(Path(reg["root"]), allow_group_write=True) != reg["root_identity"]:
        raise PermissionError("project_root_changed")
    conf = policy(rc.STATE, mode, name)
    if capability and (conf["execution_mode"] != "host_dev" or not conf["capabilities"][capability]):
        raise PermissionError("capability_denied:" + capability)
    return reg, conf


def change(state, mode, args):
    name = args.name
    reg, current = registration(name, active=False)
    if args.show:
        return dict(status="ok", project=name, **current)
    with os.fdopen(os.open(state / "host-dev.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        from . import local_rc
        mode = local_rc.install_mode()
        if mode.get("personal_projects", {}).get(name) != reg:
            raise ValueError("registration_changed")
        doc = _load(state, mode)
        conf = policy(state, mode, name) if args.enable and not args.preset else defaults()
        if args.enable:
            if not reg["editable"]:
                raise ValueError("Set project editable before granting host access.")
            conf["execution_mode"] = "host_dev"
            for key in CAPS:
                value = getattr(args, key)
                if value is not None or args.preset:
                    conf["capabilities"][key] = True if value is None else value
            if args.timeout is not None:
                conf["max_job_timeout_seconds"] = args.timeout
            if args.max_concurrent is not None:
                conf["max_concurrent_jobs"] = args.max_concurrent
            if not (1 <= conf["max_job_timeout_seconds"] <= 86400 and 1 <= conf["max_concurrent_jobs"] <= 32):
                raise ValueError("invalid_limits")
            for key in args.allow_env:
                if not runtime.valid_host_key(key):
                    raise ValueError("environment_variable_rejected")
                if key not in conf["allowed_env_vars"]:
                    conf["allowed_env_vars"].append(key)
        doc["projects"][name] = dict(**conf, generation=reg["generation"], updated_at=time.time())
        save(state / "host-dev.json", doc)
    return dict(status="ok", project=name, **conf)

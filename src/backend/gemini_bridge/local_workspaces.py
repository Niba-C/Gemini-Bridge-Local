"""Owner registry and canonical, identity-checked paths for every agent tool."""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import stat
import time
import unicodedata
import uuid

from . import local_host_policy as storage
from .local_agent_state import BridgeError, locked, workspace_lock
from .sensitive_files import is_sensitive_relpath

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ACCESS = ("read_only", "read_write", "workspace")
SANDBOX_PRESETS = ("pkg_js", "pkg_python", "pkg_rust_go", "xcode_swift", "metal_gpu", "chromium", "unreal")


@dataclass(frozen=True)
class ResolvedPath:
    workspace: str
    root: Path
    path: Path
    access: str
    root_identity: str
    generation: str

    @property
    def rel_path(self):
        return self.path.relative_to(self.root).as_posix()


def identity(root):
    try:
        st = root.lstat()
        if not stat.S_ISDIR(st.st_mode) or root.resolve(strict=True) != root:
            raise BridgeError("workspace_root_changed")
        vol, ino = storage.path_identity(root, st)
        return f"{vol}:{ino}"
    except (OSError, RuntimeError):
        raise BridgeError("workspace_root_changed") from None


def registry(state):
    doc = storage.read(state / "workspaces.json")
    if (doc.get("format") != 1 or doc.get("installation") != storage.read(
            state / "workspace-mode.json")["installation"] or not isinstance(doc.get("workspaces"), dict)):
        raise BridgeError("invalid_workspace_registry")
    entries = doc["workspaces"]
    if doc.get("default") is not None and doc["default"] not in entries:
        raise BridgeError("invalid_workspace_registry")
    expired = False
    for name, item in entries.items():
        if (not NAME.fullmatch(name) or item.get("name") != name or item.get("access") not in ACCESS
                or not Path(item["root"]).is_absolute() or not item.get("root_identity")):
            raise BridgeError("invalid_workspace_registry")
        if "allow_ro_exec" in item and type(item["allow_ro_exec"]) is not bool:
            raise BridgeError("invalid_workspace_registry")
        if "allow_localhost" in item and type(item["allow_localhost"]) is not bool:
            raise BridgeError("invalid_workspace_registry")
        if "sandbox_presets" in item:
            presets = item["sandbox_presets"]
            if (not isinstance(presets, list) or any(not isinstance(p, str) or p not in SANDBOX_PRESETS for p in presets)):
                raise BridgeError("invalid_workspace_registry")
        until = item.get("expires_at")
        if until is not None:
            revert = item.get("revert_access") or "read_only"
            if (type(until) not in (int, float) or not math.isfinite(until) or
                    revert not in ACCESS or ACCESS.index(revert) >= ACCESS.index(item["access"])):
                raise BridgeError("invalid_workspace_registry")
            if until <= time.time():
                item.update(access=revert, expires_at=None, revert_access=None)
                expired = True
    if expired:
        # Never upgrade a shared flock in place. Authorize against the downgraded
        # in-memory copy now. Re-read under an exclusive lock before persisting.
        if workspace_lock.get() == (state, False):
            storage.save(state / "workspaces.json",doc)
        elif workspace_lock.get() != (state, True):
            with locked(state, "workspaces.lock"):
                return registry(state)
    return doc


def _label(value):
    if not isinstance(value,str) or len(value)>128 or any(unicodedata.category(c)=="Cc" for c in value):
        raise BridgeError("invalid_label")
    return value


def _fold(path):
    return Path(unicodedata.normalize("NFD", os.fspath(path)).casefold())


def check_sensitive(state, path, *, need_write=False):
    folded = _fold(path)
    if need_write and ".git" in folded.parts:
        raise BridgeError("git_internals_protected")
    if (is_sensitive_relpath(folded)[0] or folded.is_relative_to(_fold(state))
            or (folded.is_relative_to(_fold(state.parent)) and (state.parent / ".local-rc").is_file())
            or any(part.startswith("gemini-bridge-local-v") and ".local" in folded.parts
                   for part in folded.parts)):
        raise BridgeError("sensitive_path_blocked")


def _entry(state, entries, name, path, access, label=""):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise BridgeError("invalid_workspace_name")
    if access not in ACCESS:
        raise BridgeError("invalid_access")
    if name in entries:
        raise BridgeError("workspace_exists", workspace=name)
    root = Path(path).expanduser().resolve(strict=True)
    if not root.is_dir() or any(ord(c) < 32 for c in str(root)):
        raise BridgeError("invalid_workspace_root")
    check_sensitive(state, root)
    if root == Path("/") or state.is_relative_to(root):
        raise BridgeError("protected_workspace_root")
    ident = identity(root)
    if any(item["root_identity"] == ident or item["root"] == str(root) for item in entries.values()):
        raise BridgeError("workspace_root_exists")
    return dict(name=name, root=str(root), root_identity=ident, generation=uuid.uuid4().hex,
                access=access, added_at=time.time(), expires_at=None, revert_access=None,
                allow_ro_exec=False, sandbox_presets=[], allow_localhost=True,
                label=_label(label or "".join(c for c in root.name if unicodedata.category(c)!="Cc")[:128]))


def add_workspace(state, path, *, name=None, access="read_only", default=False, label=""):
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        if name is None:
            name = re.sub("[^a-zA-Z0-9._-]+", "-", Path(path).resolve().name).strip("-_.")[:64] or "workspace"
            base, i = name, 2
            while name in entries:
                name = f"{base[:52]}-{i}"
                i += 1
        entries[name] = _entry(state, entries, name, path, access, label)
        if default or len(entries) == 1:
            doc["default"] = name
        storage.save(state / "workspaces.json", doc)
        return entries[name]


def update_workspace(state, action, name, access=None, *, ttl_minutes=None, revert_access=None,
                     label=None, new_path=None, allow_ro_exec=None, sandbox_presets=None,
                     allow_localhost=None):
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        if name not in entries:
            raise BridgeError("unknown_workspace")
        if action == "remove":
            entries.pop(name)
            if doc["default"] == name:
                doc["default"] = None
        elif action == "set-default":
            doc["default"] = name
        elif action == "set-access" and access in ACCESS:
            _verify(entries[name])
            expires = None
            if ttl_minutes is not None:
                if type(ttl_minutes) is not int or not 1 <= ttl_minutes <= 10080:
                    raise BridgeError("invalid_ttl")
                revert_access = revert_access or "read_only"
                if revert_access not in ACCESS or ACCESS.index(revert_access) >= ACCESS.index(access):
                    raise BridgeError("invalid_revert_access")
                expires = time.time()+60*ttl_minutes
            elif revert_access is not None:
                raise BridgeError("ttl_required")
            entries[name].update(access=access, expires_at=expires, revert_access=revert_access)
        elif action == "set-ro-exec":
            if type(allow_ro_exec) is not bool:
                raise BridgeError("invalid_workspace_action")
            entries[name]["allow_ro_exec"] = allow_ro_exec
        elif action == "set-sandbox":
            if sandbox_presets is not None:
                if (not isinstance(sandbox_presets, list) or
                        any(not isinstance(p, str) or p not in SANDBOX_PRESETS for p in sandbox_presets)):
                    raise BridgeError("invalid_sandbox_preset")
                entries[name]["sandbox_presets"] = list(dict.fromkeys(sandbox_presets))
            if allow_localhost is not None:
                if type(allow_localhost) is not bool:
                    raise BridgeError("invalid_workspace_action")
                entries[name]["allow_localhost"] = allow_localhost
        elif action == "set-label":
            entries[name]["label"] = _label(label)
        elif action == "rebind":
            old = entries.pop(name)
            row = _entry(state, entries, name, new_path or old["root"], old["access"], old.get("label"))
            old.update(root=row["root"], root_identity=row["root_identity"])
            entries[name] = old
        else:
            raise BridgeError("invalid_workspace_action")
        storage.save(state / "workspaces.json", doc)
        if action == "rebind":
            doc["hint"] = "核对旧快照的目录身份。身份不同的记录不能直接回滚。"
        return doc


def _verify(row):
    root = Path(row["root"])
    if identity(root) != row["root_identity"]:
        raise BridgeError("workspace_root_changed", workspace=row["name"])
    return root


def list_workspaces(state, *, detail=False, workspace=None):
    doc = registry(state)
    if workspace is not None and workspace not in doc["workspaces"]:
        raise BridgeError("unknown_workspace", registered=list(doc["workspaces"]))
    rows = []
    for name, item in doc["workspaces"].items():
        if workspace is not None and workspace != name:
            continue
        row = dict(item, is_default=doc["default"] == name)
        if detail:
            from .local_runtime import detect_project_engine
            try:
                row.update(engine=detect_project_engine(_verify(item)), available=True)
            except BridgeError:
                row.update(available=False, engine=None)
        rows.append(row)
    return dict(default=doc["default"], workspaces=rows)


def _matching(entries, path):
    # Protect child registrations even on case-insensitive, Unicode-normalizing volumes.
    folded = _fold(path)
    return max((row for row in entries.values() if folded.is_relative_to(_fold(row["root"]))),
               key=lambda x: len(Path(x["root"]).parts), default=None)


def _canonical(path):
    try:
        return path.resolve()
    except (RuntimeError, OSError):
        raise BridgeError("invalid_path") from None


def resolve_workspace_path(state, path, *, workspace=None, need_write=False, need_exec=False,
                           allow_missing=False, allow_dir=True, kind="any") -> ResolvedPath:
    doc = registry(state)
    entries = doc["workspaces"]
    need_write = need_write or need_exec
    raw = os.fspath(path) if path is not None else "."
    if not raw or any(ord(c) < 32 for c in raw) or ".." in Path(raw).parts:
        raise BridgeError("invalid_path")
    if raw.startswith("~") and raw != "~" and not raw.startswith("~/"):
        raise BridgeError("invalid_path")
    given = Path(raw).expanduser()
    if not given.is_absolute():
        workspace = workspace if workspace is not None else doc["default"]
        if workspace is None:
            raise BridgeError("workspace_required", registered=list(entries))
    chosen = None
    if workspace is not None:
        chosen = entries.get(workspace)
        if not chosen:
            raise BridgeError("unknown_workspace", registered=list(entries))
        root = _verify(chosen)
        given = root / given
    check_sensitive(state, given, need_write=need_write)
    real = _canonical(given)
    check_sensitive(state, real, need_write=need_write)
    matched = _matching(entries, real)
    lexical = _matching(entries, given)
    if not matched:
        raise BridgeError("path_outside_workspaces", registered=list(entries))
    # A path spelled inside one registration may not escape via a link into a sibling.
    for row in (chosen, lexical, matched):
        if row is None:
            continue
        anchor = _verify(row)
        if not real.is_relative_to(anchor):
            raise BridgeError("path_outside_workspaces", registered=list(entries))
        if need_write and row["access"] == "read_only":
            # An explicitly writable child overrides its read-only ancestor only
            # when addressed directly or by absolute path, never via the ancestor.
            raise BridgeError("workspace_read_only", workspace=row["name"])
        if need_exec and row["access"] != "workspace":
            raise BridgeError("workspace_exec_disabled", workspace=row["name"])
        if given.is_relative_to(anchor):
            current = anchor
            for part in given.relative_to(anchor).parts:
                current /= part
                if current.is_symlink():
                    destination = _canonical(current)
                    if not destination.is_relative_to(anchor):
                        raise BridgeError("path_outside_workspaces", registered=list(entries))
                    check_sensitive(state, destination, need_write=need_write)
                    if not current.exists() or (need_write and current == given):
                        raise BridgeError("unsafe_symlink")
    active = chosen or matched
    root = Path(active["root"])
    try:
        info = real.lstat()
    except FileNotFoundError:
        if not allow_missing:
            raise BridgeError("file_not_found") from None
    except NotADirectoryError:
        raise BridgeError("not_a_directory") from None
    else:
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                raise BridgeError("unsafe_hardlink")
            if kind == "dir":
                raise BridgeError("not_a_directory")
        elif stat.S_ISDIR(info.st_mode):
            if not allow_dir or kind == "file":
                raise BridgeError("not_a_file")
        else:
            raise BridgeError("unsupported_file_type")
    return ResolvedPath(active["name"], root, real, active["access"], active["root_identity"],
                        active.get("generation", active["root_identity"]))


def legacy_projects(prefix):
    base = Path(prefix).expanduser().resolve(strict=True) / "state"
    if base.is_symlink() or not base.is_dir():
        raise BridgeError("invalid_legacy_prefix")
    for file in ("workspace-mode.json", "projects.json"):
        path = base / file
        if not os.path.lexists(path):
            continue
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > 8 << 20 or st.st_uid != os.getuid():
            raise BridgeError("invalid_legacy_prefix")
        data = json.loads(path.read_bytes())
        if file == "workspace-mode.json" and data.get("version", "0.9.0") != "0.9.0":
            raise BridgeError("wrong_legacy_version")
        projects = data.get("personal_projects") or data.get("projects")
        if isinstance(projects, dict) and projects:
            return projects, data.get("default_project") or data.get("default")
        if file == "projects.json" or "personal_projects" in data:
            return {}, None
    raise BridgeError("invalid_legacy_prefix")


def import_from_v090(state, v090_prefix_path):
    projects, selected = legacy_projects(v090_prefix_path)
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        for name, item in projects.items():
            access = "workspace" if item.get("editable") is True else "read_only"
            root = Path(item["root"])
            if not root.is_absolute():
                raise BridgeError("invalid_legacy_root")
            row = _entry(state, entries, name, root, access, item.get("label", ""))
            old_identity = item.get("root_identity")
            if old_identity and not storage.same_workspace_identity(
                    old_identity, root, allow_list=True, allow_legacy_dev=True):
                raise BridgeError("workspace_root_changed", workspace=name)
            entries[name] = row
        if selected in projects:
            doc["default"] = selected
        storage.save(state / "workspaces.json", doc)
    return {"imported": list(projects), "default": doc["default"]}


def resolve_exec_workspace(state, path, *, workspace=None) -> tuple[ResolvedPath, str, dict]:
    """Resolve cwd for run_command and determine baseline sandbox tier (L0 or L1)."""
    selected = resolve_workspace_path(state, path, workspace=workspace, need_write=False,
                                      need_exec=False, allow_dir=True, kind="dir")
    doc = registry(state)
    row = dict(doc["workspaces"][selected.workspace])
    if selected.access == "workspace":
        selected = resolve_workspace_path(state, path, workspace=workspace, need_exec=True, kind="dir")
        return selected, "L1", row
    if row.get("allow_ro_exec") is True:
        return selected, "L0", row
    if selected.access == "read_only":
        raise BridgeError("workspace_read_only", workspace=selected.workspace)
    raise BridgeError("workspace_exec_disabled", workspace=selected.workspace)


def _versioned_workspaces(prefix, expected_version):
    base = Path(prefix).expanduser().resolve(strict=True) / "state"
    if base.is_symlink() or not base.is_dir():
        raise BridgeError("invalid_legacy_prefix")
    docs = []
    for file in ("workspace-mode.json", "workspaces.json"):
        path = base / file
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 8 << 20
                or st.st_uid != os.getuid()):
            raise BridgeError("invalid_legacy_prefix")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
            docs.append(json.load(f))
    mode, registry_doc = docs
    if mode.get("version") != expected_version:
        raise BridgeError("wrong_legacy_version")
    if (registry_doc.get("installation") != mode.get("installation") or
            not isinstance(registry_doc.get("workspaces"), dict)):
        raise BridgeError("invalid_legacy_prefix")
    return registry_doc["workspaces"], registry_doc.get("default")


def v100_workspaces(prefix):
    return _versioned_workspaces(prefix, "1.0.0")


def v110_workspaces(prefix):
    return _versioned_workspaces(prefix, "1.1.0")


def v120_workspaces(prefix):
    return _versioned_workspaces(prefix, "1.2.0")


def _plan_versioned(state, entries, prefix, expected_version):
    """Validate a complete copy before installation or registry publication."""
    projects, selected = _versioned_workspaces(prefix, expected_version)
    if selected is not None and selected not in projects:
        raise BridgeError("invalid_legacy_default")
    for name, item in projects.items():
        if not isinstance(item,dict) or item.get("name", name)!=name or not Path(item["root"]).is_absolute():
            raise BridgeError("invalid_legacy_root")
        if item.get("expires_at") is not None:
            revert = item.get("revert_access")
            effective_access = revert if revert in ("read_only", "read_write", "workspace") else "read_only"
        else:
            effective_access = item["access"]
        row = _entry(state, entries, name, item["root"], effective_access, item.get("label",""))
        if not storage.same_workspace_identity(
                item.get("root_identity"), Path(row["root"]), allow_list=False, allow_legacy_dev=True):
            raise BridgeError("workspace_root_changed",workspace=name)
        if expected_version == "1.2.0":
            if type(item.get("allow_ro_exec")) is bool:
                row["allow_ro_exec"] = item["allow_ro_exec"]
            if type(item.get("allow_localhost")) is bool:
                row["allow_localhost"] = item["allow_localhost"]
            presets = item.get("sandbox_presets")
            if isinstance(presets, list) and all(isinstance(p, str) and p in SANDBOX_PRESETS for p in presets):
                row["sandbox_presets"] = list(dict.fromkeys(presets))
        entries[name]=row
    return list(projects),selected


def plan_v100(state, entries, prefix):
    return _plan_versioned(state, entries, prefix, "1.0.0")


def plan_v110(state, entries, prefix):
    return _plan_versioned(state, entries, prefix, "1.1.0")


def plan_v120(state, entries, prefix):
    return _plan_versioned(state, entries, prefix, "1.2.0")


def import_from_v100(state, v100_prefix_path):
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        projects, selected = plan_v100(state, entries, v100_prefix_path)
        if selected or len(entries)==len(projects):
            doc["default"] = selected
        storage.save(state / "workspaces.json", doc)
    return {"imported":list(projects), "default":doc["default"]}


def import_from_v110(state, v110_prefix_path):
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        projects, selected = plan_v110(state, entries, v110_prefix_path)
        if selected or len(entries)==len(projects):
            doc["default"] = selected
        storage.save(state / "workspaces.json", doc)
    return {"imported":list(projects), "default":doc["default"]}


def import_from_v120(state, v120_prefix_path):
    with locked(state, "workspaces.lock"):
        doc = registry(state)
        entries = doc["workspaces"]
        projects, selected = plan_v120(state, entries, v120_prefix_path)
        if selected or len(entries)==len(projects):
            doc["default"] = selected
        storage.save(state / "workspaces.json", doc)
    return {"imported":list(projects), "default":doc["default"]}

"""Personal Edit Mode for Gemini Bridge Local 0.8.1.

Generic, project-scoped multi-file patch/mkdir/create engine with:
- Long-lived owner-registered editable projects (instant local disable/remove)
- Fixed MCP tool schemas and visible diff binding (display_text) for native Gemini approval
- Per-object macOS APFS provenance stability + native clone/swap and exclusive creation
- Multi-plan slot recycling (preserving history & originals; freezing only on unknown)
- Cross-process read-only history inspection (even after plan expiry)
- Disconnected owner CLI for changes list/show/close and read-only restore preview (U0)
"""
from __future__ import annotations

from base64 import b64decode, b64encode
from contextlib import contextmanager
import fcntl
import hmac
from itertools import islice
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import sqlite3
import stat
import sys
from typing import Annotated, Any, Literal
from uuid import uuid4

from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing_extensions import Self

from . import local_edit_trial as trial
from .local_edit_b1_native import Native as PatchNative
from .local_edit_b2 import (
    FAIL,
    Halt,
    compatible_clone,
    same_object,
)
from .local_edit_b2_history import _reverse
from .local_edit_b2_store import DATABASE, HEX, MAX_PAGES, MAX_PLANS, MAX_ROW, MAX_ROWS, MAX_SIZE, MAX_STEPS, Ledger as BaseLedger, initialize as init_ledger
from .local_edit_c1_native import (
    Native as CreateNative,
    materialize,
    observation as create_observation,
    opened as create_opened,
    stage_root as _stage_root,
)
from .local_edit_plan import (
    DraftFailure,
    MAX_FILE,
    ProjectProof,
    build_items,
    digest,
    exact_json,
    fold,
    proof_again,
)
from .local_edit_security import (
    POLICY,
    RECORD_VERSION,
    SecurityRefusal,
    _private_ok_acl,
    _state,
    initialize_trial_key,
    key_commitment,
    require_committed_key,
)
from .local_edit_store import clock_state, new_clock, _valid_record
from .local_inspection import Boundary, Budget, _inspection, strict_local_arguments

MODE_PERSONAL = "personal_edit"
PERSONAL_DIR = "personal-edit"
_PERSONAL_FILE_MODE = 0o644
_PERSONAL_DIR_MODE = 0o755
MAX_DISPLAY_BYTES = 16384
MAX_RESPONSE_BYTES = 128 * 1024
MAX_CONTENT_BYTES = 65536
MAX_FRAGMENT_BYTES = 16384
MAX_PREPARE_BYTES = 96 * 1024
PHASES = ("claimed", "intent", "publishing", "terminal", "witness")
SWAP_RE = re.compile(r"\.gbl-p-[a-f0-9]{32}\.swap")
OBJECT_RE = re.compile(r"object-[a-f0-9]{12}-[0-7]")
_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
_NO = os.O_NOFOLLOW | os.O_NONBLOCK
_DIR = os.O_RDONLY | os.O_DIRECTORY | _NO
_PROJECT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class PersonalSessionBusy(Exception):
    """The personal-edit project session lock is currently held."""


class _Conflict(DraftFailure):
    pass


# --- Strict Pydantic request models (fixed schemas for Gemini Mac client caching) ---

class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


PProject = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$", description="Registered editable project name.")]
PPathArg = Annotated[str, Field(min_length=1, max_length=512, description="Project-relative POSIX path (e.g. 'billing.py' or 'docs/changelog.md').")]
PDigest = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]+$")]
PPlanId = Annotated[str, Field(min_length=1, max_length=96, pattern=r"^[A-Za-z0-9_-]+$")]
PKind = Literal["patch", "mkdir", "create"]
PFragment = Annotated[str, Field(max_length=MAX_FRAGMENT_BYTES)]
PLine = Annotated[int, Field(ge=1, le=16384)]
PCount = Annotated[int, Field(ge=1, le=16)]
PIndex = Annotated[int, Field(ge=0, le=MAX_STEPS - 1)]
PDisplayText = Annotated[str, Field(min_length=1, max_length=MAX_DISPLAY_BYTES)]


def _safe_relpath(path: str) -> None:
    if (path.startswith(("~", "/")) or "\\" in path or len(path.encode("utf-8")) > 512
            or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in path)
            or len(path.split("/")) > 32 or any(p in ("", ".", "..") for p in path.split("/"))):
        raise ValueError("Invalid relative path")


def _text_size(value: str) -> int:
    if "\x00" in value:
        raise ValueError("Invalid NUL byte in text")
    return len(value.encode("utf-8"))


class PEdit(_Strict):
    old_text: Annotated[str, Field(min_length=1, max_length=MAX_FRAGMENT_BYTES, description="Exact existing substring to replace.")]
    new_text: Annotated[str, Field(max_length=MAX_FRAGMENT_BYTES, description="Replacement text.")]
    expected_matches: Annotated[int, Field(ge=1, le=16, description="Expected occurrence count (default 1).")] | None = 1
    start_line: Annotated[int, Field(ge=1, le=16384, description="Optional 1-based start line (must pair with end_line).")] | None = None
    end_line: Annotated[int, Field(ge=1, le=16384, description="Optional 1-based end line (must pair with start_line).")] | None = None

    @model_validator(mode="after")
    def limits(self) -> Self:
        if self.expected_matches is None:
            self.expected_matches = 1
        if any(_text_size(s) > MAX_FRAGMENT_BYTES or s.count("\n") + (not s.endswith("\n")) > 200
               for s in (self.old_text, self.new_text)):
            raise ValueError("Edit fragment exceeds personal-edit budget (max 16 KiB / 200 lines).")
        if (self.start_line is None) != (self.end_line is None):
            raise ValueError("Provide both start_line and end_line, or omit both.")
        if self.start_line is not None and self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line.")
        return self


class PChange(_Strict):
    kind: Annotated[PKind, Field(description="Operation: 'patch' existing file, 'mkdir' new directory, or 'create' new text file.")]
    path: PPathArg
    expected_sha256: Annotated[
        str,
        Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]+$",
              description="Optional 64-hex SHA-256 of existing file for kind='patch' (verified if given; auto-bound if omitted)."),
    ] | None = None
    edits: Annotated[
        list[PEdit],
        Field(min_length=1, max_length=16,
              description="Required for kind='patch': 1-16 {old_text, new_text} replacements."),
    ] | None = None
    content: Annotated[
        str,
        Field(max_length=MAX_CONTENT_BYTES,
              description="Required for kind='create': full UTF-8 text content."),
    ] | None = None

    @model_validator(mode="after")
    def limits(self) -> Self:
        _safe_relpath(self.path)
        if self.kind == "patch":
            if not self.edits:
                raise ValueError("kind='patch' requires non-empty 'edits' list of {old_text, new_text}.")
            if self.content is not None:
                raise ValueError("kind='patch' must not set 'content'; pass 'edits' instead.")
            return self
        if self.kind == "mkdir":
            if self.expected_sha256 is not None or self.edits is not None or self.content is not None:
                raise ValueError("kind='mkdir' only accepts 'kind' and 'path'.")
            return self
        if self.kind == "create":
            if self.content is None:
                raise ValueError("kind='create' requires 'content' string.")
            if self.expected_sha256 is not None or self.edits is not None:
                raise ValueError("kind='create' only accepts 'kind', 'path', and 'content'.")
            if _text_size(self.content) > MAX_CONTENT_BYTES:
                raise ValueError("kind='create' content exceeds 64 KiB budget.")
            return self
        raise ValueError("Invalid change entry.")


PChanges = Annotated[list[PChange], Field(min_length=1, max_length=MAX_STEPS)]


class PPrepare(_Strict):
    project: PProject
    changes: PChanges

    @model_validator(mode="after")
    def limits(self) -> Self:
        fragments = [s for c in self.changes for e in (c.edits or ()) for s in (e.old_text, e.new_text)]
        contents = [c.content for c in self.changes if c.content is not None]
        if len(fragments) > 64 or sum(map(_text_size, fragments + contents)) > MAX_PREPARE_BYTES:
            raise ValueError("Prepare payload exceeds personal-edit budget")
        return self


class PInspect(_Strict):
    project: PProject
    plan_id: PPlanId


class PApply(PInspect):
    index: PIndex
    kind: PKind
    path: PPathArg
    step_sha256: PDigest
    display_text: PDisplayText

    @model_validator(mode="after")
    def limits(self) -> Self:
        _safe_relpath(self.path)
        return self


# --- Per-project private storage & mode helpers ---

def _id(info) -> list[int]:
    return [info.st_dev, info.st_ino]


def _valid_id(value) -> bool:
    return (type(value) is list and len(value) == 2
            and all(type(x) is int and x >= 0 for x in value) and value[1] > 0)


def _private_dir(info) -> bool:
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700 and getattr(info, "st_flags", 0) == 0


def _ensure_private_dir(parent_fd: int, name: str) -> list[int]:
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    fd = os.open(name, _DIR, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not _private_dir(info) or _id(info) != _id(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)):
            raise DraftFailure("state_unavailable")
        _private_ok_acl(fd, directory=True)
        os.fsync(fd)
        os.fsync(parent_fd)
        return _id(info)
    finally:
        os.close(fd)


def _create_lock(dir_fd: int, name: str, path: Path) -> list[int]:
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | _NO, 0o600, dir_fd=dir_fd)
    try:
        ident = trial._mutex_identity(fd, path)
        os.fsync(fd)
        return ident
    finally:
        os.close(fd)


def _project_namespace(reg: dict[str, Any]):
    gen = reg["generation"]
    return (
        f"{PERSONAL_DIR}/{gen}/private",
        "directory_identity",
        "file_identity",
        b"Personal edit timeline v1\0",
    )


def _project_staging(reg: dict[str, Any]) -> str:
    return f"{PERSONAL_DIR}/{reg['generation']}/stage"


def valid_personal_entry(name: str, reg: Any) -> bool:
    if not isinstance(reg, dict) or not _PROJECT_RE.fullmatch(name):
        return False
    editable = reg.get("editable")
    if type(editable) is not bool:
        return False
    base_keys = {"project", "root", "root_identity", "generation", "policy", "editable"}
    edit_keys = {"mutex_identity", "session_identity", "directory_identity", "file_identity", "stage_identity"}
    expected_keys = base_keys | edit_keys if editable else base_keys
    if set(reg) != expected_keys:
        return False
    if (reg["project"] != name or not isinstance(reg["root"], str) or not reg["root"].startswith("/")
            or not _valid_id(reg["root_identity"]) or not isinstance(reg["generation"], str)
            or not re.fullmatch(r"[0-9a-f]{32}", reg["generation"]) or reg["policy"] != POLICY):
        return False
    if editable:
        return all(_valid_id(reg[k]) for k in edit_keys)
    return True


def valid_personal_mode(mode: dict[str, Any]) -> bool:
    if mode.get("mode") != MODE_PERSONAL:
        return False
    if mode.get("registration") is not None:
        return False
    projs = mode.get("personal_projects")
    default_proj = mode.get("default_project")
    key_commit = mode.get("proof_key_v2")
    if (type(projs) is not dict or not isinstance(key_commit, str) or len(key_commit) != 64):
        return False
    if default_proj is not None and default_proj not in projs:
        return False
    if projs and default_proj is None:
        return False
    return all(valid_personal_entry(k, v) for k, v in projs.items())


def register_project(state: Path, mode: dict[str, Any], project: str, root: Path, *,
                     editable: bool, make_default: bool = False) -> dict[str, Any]:
    """Register an ordinary local project in personal_edit mode (read-only or editable)."""
    if mode["mode"] not in ("unselected", MODE_PERSONAL) or not _PROJECT_RE.fullmatch(project):
        raise ValueError(trial.UNAVAILABLE)
    existing = dict(mode.get("personal_projects") or {})
    if project in existing:
        raise ValueError("Project name already registered.")
    for other in existing.values():
        a, b = Path(str(root).casefold()), Path(str(other["root"]).casefold())
        if a.is_relative_to(b) or b.is_relative_to(a):
            raise ValueError("Registered projects must be separate directories.")
    root_id = trial.root_identity(root, allow_group_write=True)
    if editable and root_id[0] != mode["state_identity"][0]:
        raise ValueError("Editable project must reside on the same APFS volume as the bridge installation.")
    try:
        if mode["mode"] == "unselected":
            key = initialize_trial_key(state, mode["state_identity"])
            commitment = key_commitment(key, mode["installation"])
        else:
            commitment = mode["proof_key_v2"]
            key = require_committed_key(state, mode["state_identity"], mode["installation"], commitment)
    except (OSError, SecurityRefusal) as exc:
        raise ValueError("Unable to initialize or verify bridge security key.") from exc

    gen = uuid4().hex
    reg: dict[str, Any] = {
        "project": project,
        "root": str(root),
        "root_identity": root_id,
        "generation": gen,
        "policy": POLICY,
        "editable": editable,
    }
    if editable:
        try:
            with _state(state, mode["state_identity"]) as sfd:
                _ensure_private_dir(sfd, PERSONAL_DIR)
                pfd = os.open(PERSONAL_DIR, _DIR, dir_fd=sfd)
                try:
                    _ensure_private_dir(pfd, gen)
                    gfd = os.open(gen, _DIR, dir_fd=pfd)
                    try:
                        base_path = state / PERSONAL_DIR / gen
                        mutex_id = _create_lock(gfd, "mutex.lock", base_path / "mutex.lock")
                        session_id = _create_lock(gfd, "session.lock", base_path / "session.lock")
                        stage_id = _ensure_private_dir(gfd, "stage")
                    finally:
                        os.close(gfd)
                finally:
                    os.close(pfd)
            ns = _project_namespace(reg)
            # Initialize SQLite timeline inside state/personal-edit/<gen>/private/
            d_id, f_id = _init_project_ledger(state, mode["state_identity"], key[0],
                                              mode["installation"], gen, ns)
            reg.update(
                mutex_identity=mutex_id,
                session_identity=session_id,
                directory_identity=d_id,
                file_identity=f_id,
                stage_identity=stage_id,
            )
        except (OSError, DraftFailure, SecurityRefusal, sqlite3.Error) as exc:
            import shutil
            shutil.rmtree(state / PERSONAL_DIR / gen, ignore_errors=True)
            raise ValueError(f"Failed to initialize editable project state: {exc}") from exc

    existing[project] = reg
    default_proj = project if (make_default or not mode.get("default_project")) else mode["default_project"]
    updated = {
        **mode,
        "mode": MODE_PERSONAL,
        "registration": None,
        "proof_key_v2": commitment,
        "personal_projects": existing,
        "default_project": default_proj,
    }
    trial._write_mode(state, updated)
    return updated


def unregister_project(state: Path, mode: dict[str, Any], name: str) -> dict[str, Any]:
    if mode.get("mode") != MODE_PERSONAL:
        raise ValueError(trial.UNAVAILABLE)
    projs = dict(mode.get("personal_projects") or {})
    if name not in projs:
        raise ValueError("Project not registered.")
    del projs[name]
    default_proj = mode.get("default_project")
    if default_proj == name:
        default_proj = next(iter(projs), None)
    if not projs:
        (state / "enabled").unlink(missing_ok=True)
    updated = {**mode, "personal_projects": projs, "default_project": default_proj}
    trial._write_mode(state, updated)
    from . import local_personal_tasks
    local_personal_tasks.delete_project_tasks(state, mode["installation"], name)
    return updated


def set_default_project(state: Path, mode: dict[str, Any], project: str) -> dict[str, Any]:
    """Switch the default project in Personal Edit Mode without altering generations or tasks."""
    if mode.get("mode") != MODE_PERSONAL:
        raise ValueError(trial.UNAVAILABLE)
    projs = dict(mode.get("personal_projects") or {})
    if project not in projs:
        raise ValueError("Project not registered.")
    changed = mode.get("default_project") != project
    if changed:
        updated = {**mode, "default_project": project}
        trial._write_mode(state, updated)
    return {"status": "ok", "default": project, "changed": changed}


def set_project_editable(
    state: Path,
    mode: dict[str, Any],
    project: str,
    *,
    editable: bool,
) -> dict[str, Any]:
    """Toggle editable/read_only mode for an existing project while preserving its generation."""
    if mode.get("mode") != MODE_PERSONAL:
        raise ValueError(trial.UNAVAILABLE)
    projs = dict(mode.get("personal_projects") or {})
    if project not in projs:
        raise ValueError("Project not registered.")
    reg = dict(projs[project])
    current = bool(reg.get("editable"))
    if current == editable:
        return {
            "status": "ok",
            "project": project,
            "editable": editable,
            "mode": "editable" if editable else "read_only",
            "changed": False,
            "disabled_tasks": [],
        }

    gen = reg["generation"]
    if editable:
        # Upgrade read_only -> editable
        root = Path(reg["root"])
        root_id = trial.root_identity(root, allow_group_write=True)
        if root_id != reg["root_identity"]:
            raise ValueError("项目目录已发生变化，请先移除并重新添加。")
        if root_id[0] != mode["state_identity"][0]:
            raise ValueError("可编辑项目必须与 Bridge 安装目录位于同一 APFS 卷。")
        try:
            key = require_committed_key(
                state, mode["state_identity"], mode["installation"], mode["proof_key_v2"]
            )
        except (OSError, SecurityRefusal) as exc:
            raise ValueError("Unable to verify bridge security key.") from exc

        import shutil
        gen_dir = state / PERSONAL_DIR / gen
        created_gen = False
        try:
            with _state(state, mode["state_identity"]) as sfd:
                _ensure_private_dir(sfd, PERSONAL_DIR)
                pfd = os.open(PERSONAL_DIR, _DIR, dir_fd=sfd)
                try:
                    if os.path.lexists(gen_dir):
                        try:
                            st = os.stat(gen, dir_fd=pfd, follow_symlinks=False)
                        except OSError:
                            raise ValueError("项目历史目录状态异常，无法切换。") from None
                        if stat.S_ISLNK(st.st_mode):
                            os.unlink(gen, dir_fd=pfd)
                        elif stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid():
                            shutil.rmtree(gen_dir, ignore_errors=False)
                        else:
                            raise ValueError("项目历史目录状态异常，无法切换。")
                    _ensure_private_dir(pfd, gen)
                    created_gen = True
                    gfd = os.open(gen, _DIR, dir_fd=pfd)
                    try:
                        base_path = state / PERSONAL_DIR / gen
                        mutex_id = _create_lock(gfd, "mutex.lock", base_path / "mutex.lock")
                        session_id = _create_lock(gfd, "session.lock", base_path / "session.lock")
                        stage_id = _ensure_private_dir(gfd, "stage")
                    finally:
                        os.close(gfd)
                finally:
                    os.close(pfd)
            ns = _project_namespace(reg)
            d_id, f_id = _init_project_ledger(
                state, mode["state_identity"], key[0], mode["installation"], gen, ns
            )
            reg.update(
                editable=True,
                mutex_identity=mutex_id,
                session_identity=session_id,
                directory_identity=d_id,
                file_identity=f_id,
                stage_identity=stage_id,
            )
            projs[project] = reg
            updated = {**mode, "personal_projects": projs}
            trial._write_mode(state, updated)
        except (OSError, DraftFailure, SecurityRefusal, sqlite3.Error, ValueError) as exc:
            if created_gen and os.path.lexists(gen_dir) and not os.path.islink(gen_dir):
                shutil.rmtree(gen_dir, ignore_errors=True)
            raise ValueError("无法初始化可编辑项目状态，请检查目录权限与磁盘空间。") from None

        return {
            "status": "ok",
            "project": project,
            "editable": True,
            "mode": "editable",
            "changed": True,
            "disabled_tasks": [],
        }

    # Downgrade editable -> read_only (must hold exclusive session lock first)
    with project_session_lock(state, reg, exclusive=True):
        from . import local_personal_tasks
        disabled_tasks: list[str] = []
        existing_tasks = local_personal_tasks.load_project_tasks(
            state, mode["installation"], project, gen
        )
        for tid, item in existing_tasks.items():
            if item.get("tier") == "task" and item.get("enabled"):
                res = local_personal_tasks.set_task_enabled(
                    state, mode["installation"], project, gen, tid, False
                )
                if res.get("status") == "ok":
                    disabled_tasks.append(tid)
        ro_reg = {
            "project": reg["project"],
            "root": reg["root"],
            "root_identity": reg["root_identity"],
            "generation": gen,
            "policy": reg["policy"],
            "editable": False,
        }
        projs[project] = ro_reg
        updated = {**mode, "personal_projects": projs}
        trial._write_mode(state, updated)

    import shutil
    shutil.rmtree(state / PERSONAL_DIR / gen, ignore_errors=True)
    return {
        "status": "ok",
        "project": project,
        "editable": False,
        "mode": "read_only",
        "changed": True,
        "disabled_tasks": disabled_tasks,
    }


def _init_project_ledger(state: Path, state_id, key: bytes, installation: str, generation: str, namespace):
    rel_dir, _, _, domain = namespace
    parts = rel_dir.split("/")
    with _state(state, state_id) as sfd:
        cur_fd = sfd
        opened_fds = []
        try:
            for part in parts[:-1]:
                nfd = os.open(part, _DIR, dir_fd=cur_fd)
                opened_fds.append(nfd)
                cur_fd = nfd
            leaf_dir = parts[-1]
            os.mkdir(leaf_dir, 0o700, dir_fd=cur_fd)
            dfd = os.open(leaf_dir, _DIR, dir_fd=cur_fd)
            opened_fds.append(dfd)
            d_info = os.fstat(dfd)
            if not _private_dir(d_info):
                raise DraftFailure("sequence_unavailable")
            _private_ok_acl(dfd, directory=True)
            fd = os.open(DATABASE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NO, 0o600, dir_fd=dfd)
            try:
                expected_file = _id(os.fstat(fd))
                from contextlib import closing
                from .local_edit_b2_store import _open, _auth, _private
                with closing(_open(state / rel_dir / DATABASE, writable=True)) as db:
                    if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                        raise DraftFailure("sequence_unavailable")
                    db.execute("PRAGMA page_size=4096")
                    db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("CREATE TABLE head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), count INTEGER NOT NULL, tail TEXT NOT NULL, mac TEXT NOT NULL)")
                    db.execute("CREATE TABLE facts (number INTEGER PRIMARY KEY, plan TEXT NOT NULL, step INTEGER NOT NULL, phase TEXT NOT NULL, body BLOB NOT NULL, mac TEXT NOT NULL, UNIQUE(plan,step,phase))")
                    tail = "0" * 64
                    db.execute("INSERT INTO head VALUES (1,0,?,?)",
                               (tail, _auth(key, installation, generation, "head", [0, tail], domain)))
                    db.execute("COMMIT")
                if (_id(os.stat(DATABASE, dir_fd=dfd, follow_symlinks=False)) != expected_file
                        or _id(os.stat(leaf_dir, dir_fd=cur_fd, follow_symlinks=False)) != _id(d_info)
                        or not _private(os.fstat(fd), "file")):
                    raise DraftFailure("sequence_unavailable")
                _private_ok_acl(fd)
                os.fsync(fd)
                os.fsync(dfd)
                os.fsync(cur_fd)
                return _id(d_info), expected_file
            finally:
                os.close(fd)
        finally:
            for f in reversed(opened_fds):
                os.close(f)


class PersonalLedger(BaseLedger):
    """HMAC-authenticated per-project SQLite ledger stored under state/personal-edit/<gen>/private."""

    def __init__(self, state: Path, binding: dict[str, Any]):
        self.namespace = _project_namespace(binding["registration"])
        super().__init__(state, binding)

    @contextmanager
    def open(self, *, write: bool = False):
        from contextlib import closing
        from .local_edit_b2_store import _open, _private
        from .local_edit_security import stable_key

        rel_dir, dir_key, file_key, _ = self.namespace
        parts = rel_dir.split("/")
        with _state(self.state, self.bound["state_identity"]) as sfd:
            opened_fds = []
            cur_fd = sfd
            fd = None
            try:
                for part in parts[:-1]:
                    nfd = os.open(part, _DIR, dir_fd=cur_fd)
                    opened_fds.append(nfd)
                    cur_fd = nfd
                leaf_dir = parts[-1]
                dfd = os.open(leaf_dir, _DIR, dir_fd=cur_fd)
                opened_fds.append(dfd)
                fd = os.open(DATABASE, os.O_RDONLY | _NO, dir_fd=dfd)

                def proof():
                    d, f = os.fstat(dfd), os.fstat(fd)
                    if (not _private(d, "directory") or not _private(f, "file")
                            or _id(d) != self.reg[dir_key] or _id(f) != self.reg[file_key]
                            or _id(os.stat(leaf_dir, dir_fd=cur_fd, follow_symlinks=False)) != _id(d)
                            or _id(os.stat(DATABASE, dir_fd=dfd, follow_symlinks=False)) != _id(f)
                            or not stable_key(self.key, self.current_key())):
                        raise DraftFailure("sequence_unavailable")
                    _private_ok_acl(dfd, directory=True)
                    _private_ok_acl(fd)
                    if set(os.listdir(dfd)) != {DATABASE}:
                        raise DraftFailure("sequence_unavailable")

                proof()
                with closing(_open(self.state / rel_dir / DATABASE, writable=write)) as db:
                    if (db.execute("PRAGMA journal_mode").fetchone() != ("delete",)
                            or db.execute("PRAGMA page_size").fetchone() != (4096,)
                            or db.execute("PRAGMA page_count").fetchone()[0] > MAX_PAGES):
                        raise DraftFailure("sequence_unavailable")
                    if write:
                        db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
                    proof()
                    yield db
                    proof()
                if write:
                    os.fsync(dfd)
            finally:
                if fd is not None:
                    os.close(fd)
                for f in reversed(opened_fds):
                    os.close(f)


@contextmanager
def project_mutex(state: Path, reg: dict[str, Any]):
    """Per-project nonblocking exclusive mutex opened O_RDONLY (OS releases immediately on SIGKILL)."""
    lock = state / PERSONAL_DIR / reg["generation"] / "mutex.lock"
    fd = os.open(lock, os.O_RDONLY | _NO)
    try:
        if trial._mutex_identity(fd, lock) != reg["mutex_identity"]:
            raise ValueError(trial.UNAVAILABLE)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if trial._mutex_identity(fd, lock) != reg["mutex_identity"]:
                raise ValueError(trial.UNAVAILABLE) from None
            raise trial.VerifiedProjectBusy() from None
        if trial._mutex_identity(fd, lock) != reg["mutex_identity"]:
            raise ValueError(trial.UNAVAILABLE)
        yield
    finally:
        os.close(fd)


@contextmanager
def project_session_lock(state: Path, reg: dict[str, Any], *, exclusive: bool):
    lock = state / PERSONAL_DIR / reg["generation"] / "session.lock"
    fd = os.open(lock, os.O_RDONLY | _NO)
    try:
        def verify():
            if trial._mutex_identity(fd, lock) != reg["session_identity"]:
                raise ValueError(trial.UNAVAILABLE)
        verify()
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            verify()
            raise PersonalSessionBusy() from None
        verify()
        yield verify
        verify()
    finally:
        os.close(fd)


@contextmanager
def personal_stage_root(state: Path, bound: dict[str, Any]):
    reg = bound["registration"]
    rel = _project_staging(reg)
    parts = rel.split("/")
    with _state(state, bound["state_identity"]) as sfd:
        opened_fds = []
        cur_fd = sfd
        try:
            for part in parts[:-1]:
                nfd = os.open(part, _DIR, dir_fd=cur_fd)
                opened_fds.append(nfd)
                cur_fd = nfd
            leaf = parts[-1]
            fd = os.open(leaf, _DIR, dir_fd=cur_fd)
            opened_fds.append(fd)

            def verify():
                s = os.fstat(fd)
                wanted = reg["stage_identity"]
                if (not _private_dir(s) or _id(s) != wanted
                        or _id(os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)) != wanted):
                    raise DraftFailure("private_stage_unavailable")
                _private_ok_acl(fd, directory=True)

            verify()
            yield fd, verify
            verify()
        finally:
            for f in reversed(opened_fds):
                os.close(f)


def check_stage_capacity(state: Path, stage_fd: int, bound: dict[str, Any]) -> None:
    reg = bound["registration"]
    rel_dir = _project_namespace(reg)[0]
    db_stat = (state / rel_dir / DATABASE).lstat()
    if _id(db_stat) != reg["file_identity"]:
        raise DraftFailure("sequence_unavailable")
    tally = db_stat.st_size
    with os.scandir(stage_fd) as entries:
        for i, e in enumerate(islice(entries, MAX_ROWS + 1)):
            info = e.stat(follow_symlinks=False)
            is_swap = bool(SWAP_RE.fullmatch(e.name) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            is_obj = bool(OBJECT_RE.fullmatch(e.name) and (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)))
            if (i >= MAX_ROWS or not (is_swap or is_obj)
                    or info.st_uid != os.getuid() or info.st_dev != db_stat.st_dev
                    or (stat.S_ISREG(info.st_mode) and info.st_size > MAX_FILE)):
                raise DraftFailure("private_stage_unavailable")
            if stat.S_ISREG(info.st_mode):
                tally += info.st_size
    if tally + 2 * 1024 * 1024 > MAX_SIZE:
        raise DraftFailure("sequence_capacity")


# --- Display text formatting for native Gemini approval cards ---

def format_display_text(project: str, step_index: int, total_steps: int,
                        kind: str, path: str, diff: str, content: str | None = None) -> str:
    header = f"[{project}] Step {step_index + 1}/{total_steps} | {kind.upper()} {path}\n"
    if kind == "mkdir":
        body = "Create empty directory."
    elif kind == "create":
        body = diff if diff else (content or "")
    else:
        body = diff
    text = header + body
    if len(text.encode("utf-8")) > MAX_DISPLAY_BYTES:
        raise DraftFailure("display_budget", step_index)
    return text


def rejected(reason: str, index: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "rejected", "reason": reason}
    if index is not None:
        out["index"] = index
    return out


def _danger(reason: str = "sequence_unavailable") -> dict[str, Any]:
    return {"status": "unknown", "effect": "unknown", "verified": False, "reason": reason, "next_index": None}


def _response_budget(result: dict[str, Any]) -> bool:
    return len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= MAX_RESPONSE_BYTES


# --- Plan timeline state machine ---

def _validate_create_observed(value, item) -> bool:
    return (type(value) is dict and set(value) == {"fact", "tag", "sha256"}
            and type(value["fact"]) is list and len(value["fact"]) == 6
            and all(type(i) is int for i in value["fact"])
            and type(value["tag"]) is str and len(value["tag"]) == 64
            and value["sha256"] == item["after_sha256"])


def _stages(plan) -> list[str]:
    result = []
    is_closed = plan[2] is not None and plan[2][0] == "closed"
    for item, log in zip(plan[0]["items"], plan[1]):
        if item["status"] == "no_change":
            result.append("no_change")
        elif not log:
            result.append("closed_unattempted" if is_closed else "unattempted")
        elif log[-1][0] == "witness":
            result.append("written_verified")
        elif log[-1][0] == "stopped":
            result.append("conflict")
        else:
            result.append("unknown")
    return result


def _closed(plan) -> bool:
    return plan[2] is not None and plan[2][0] == "closed"


def _frozen(plan) -> bool:
    return (plan[2] is not None and plan[2][0] == "pending") or "unknown" in _stages(plan)


def _finished(plan) -> bool:
    return _closed(plan) or all(s in {"no_change", "written_verified"} for s in _stages(plan))


def _close_body(plan) -> dict[str, Any]:
    if plan[2] is not None or _frozen(plan):
        raise DraftFailure("attempt_frozen")
    if _finished(plan):
        raise DraftFailure("not_closable")
    return {"unattempted": [i for i, s in enumerate(_stages(plan)) if s == "unattempted"]}


def _plan_state(plan):
    timing, remain = clock_state(plan[0]["clock"])
    rows = _stages(plan)
    if _frozen(plan):
        return "unknown", remain
    if _closed(plan):
        return "closed", None
    if "conflict" in rows:
        return "conflict", remain
    if _finished(plan):
        return "written_verified", remain
    return (timing if timing != "draft" else "partial" if "written_verified" in rows else "draft"), remain


def _candidate_view(plan, *, index: int) -> bool:
    rows = _stages(plan)
    first = next((i for i, v in enumerate(rows) if v not in {"written_verified", "no_change"}), None)
    return not _frozen(plan) and not _closed(plan) and first == index and rows[index] == "unattempted"


def _valid_personal_record(record, bound, store_id) -> bool:
    if not isinstance(record, dict):
        return False
    display_map = record.get("display_texts")
    if not isinstance(display_map, list):
        return False
    base = {k: v for k, v in record.items() if k != "display_texts"}
    if not _valid_record(base, bound, store_id):
        return False
    items = base["items"]
    if len(display_map) != len(items):
        return False
    for item, dt in zip(items, display_map):
        if item["status"] == "no_change":
            if dt is not None:
                return False
        elif not isinstance(dt, str) or not 0 < len(dt.encode("utf-8")) <= MAX_DISPLAY_BYTES:
            return False
    return True


def numbered(rows, bound):
    plans = {}
    active = None
    store_id = bound["registration"]["file_identity"]
    for pid, index, phase, body, mac in rows:
        if phase == "draft":
            if (pid in plans or len(plans) >= MAX_PLANS
                    or (active is not None and not _finished(plans[active]))
                    or not _valid_personal_record(body, bound, store_id)
                    or body["plan_id"] != pid):
                raise DraftFailure("sequence_unavailable")
            plans[pid] = (body, [[] for _ in body["items"]], None)
            active = pid
            continue
        if pid != active or pid not in plans:
            raise DraftFailure("sequence_unavailable")
        record, logs, close = plans[pid]
        if phase == "close_requested":
            try:
                required = _close_body(plans[pid])
            except DraftFailure:
                raise DraftFailure("sequence_unavailable") from None
            if body != required:
                raise DraftFailure("sequence_unavailable")
            plans[pid] = (record, logs, ("pending", mac))
            continue
        if phase == "closed":
            if close is None or close[0] != "pending" or body != {"close_mac": close[1]}:
                raise DraftFailure("sequence_unavailable")
            plans[pid] = (record, logs, ("closed", mac))
            continue
        if close is not None or not 0 <= index < len(logs):
            raise DraftFailure("sequence_unavailable")
        log = logs[index]
        item = record["items"][index]
        is_patch = item["kind"] == "patch"
        if (item["status"] == "no_change"
                or any(v not in {"no_change", "written_verified"} for v in _stages(plans[pid])[:index])):
            raise DraftFailure("sequence_unavailable")
        if phase == "stopped":
            expected = {"status": "conflict", "reason": "preflight_conflict"} if is_patch else {"reason": "preflight_conflict"}
            if log or body != expected:
                raise DraftFailure("sequence_unavailable")
        elif len(log) >= len(PHASES) or phase != PHASES[len(log)] or (log and log[-1][0] == "stopped"):
            raise DraftFailure("sequence_unavailable")
        if phase == "claimed" and body != {"step_sha256": item["step_sha256"]}:
            raise DraftFailure("sequence_unavailable")
        if phase == "intent":
            if is_patch:
                if (body["before"] != item["before_sha256"] or body["after"] != item["after_sha256"]
                        or digest(b64decode(body["original"], validate=True)) != item["before_sha256"]):
                    raise DraftFailure("sequence_unavailable")
            elif body != {"stage": f"object-{pid[:12]}-{index}", "expected_absent": True, "after_sha256": item["after_sha256"]}:
                raise DraftFailure("sequence_unavailable")
        if phase == "publishing" and not is_patch and not _validate_create_observed(body, item):
            raise DraftFailure("sequence_unavailable")
        if phase == "terminal":
            if is_patch:
                if body["status"] != "written_verified" or body["observed_sha256"] != item["after_sha256"]:
                    raise DraftFailure("sequence_unavailable")
            elif body != log[-1][1]:
                raise DraftFailure("sequence_unavailable")
        if phase == "witness" and body != {"terminal_mac": log[-1][2]}:
            raise DraftFailure("sequence_unavailable")
        log.append((phase, body, mac))
    return plans, active


def _clock_active(record):
    status, remainder = clock_state(record["clock"])
    if status != "draft":
        raise DraftFailure(status)
    return remainder


def _close_plan_in_ledger(db: PersonalLedger, bound, plan_id: str, check) -> None:
    """Safely archive remaining unattempted steps of an unfinished non-unknown plan."""
    plans, active = numbered(db.snapshot(), bound)
    if active != plan_id or _closed(plans[plan_id]):
        return
    body = _close_body(plans[plan_id])

    def guard(events):
        check()
        again, cur = numbered(events, bound)
        if cur != plan_id or _close_body(again[plan_id]) != body:
            raise DraftFailure("sequence_unavailable")

    sig = db.append(plan_id, -1, "close_requested", body, guard)

    def witness(events):
        check()
        again, cur = numbered(events, bound)
        if cur != plan_id or again[plan_id][2] != ("pending", sig):
            raise DraftFailure("sequence_unavailable")

    db.append(plan_id, -1, "closed", {"close_mac": sig}, witness)


def _apply_args_for(project: str, plan_id: str, record: dict[str, Any], index: int) -> dict[str, Any] | None:
    if index is None or not 0 <= index < len(record["items"]):
        return None
    item = record["items"][index]
    if item["status"] == "no_change":
        return None
    return {
        "project": project,
        "plan_id": plan_id,
        "index": index,
        "kind": item["kind"],
        "path": item["path"],
        "step_sha256": item["step_sha256"],
        "display_text": record["display_texts"][index],
    }


# --- Generic patch and create executors ---

def _proof(selected, bound, secret, stop):
    return ProjectProof(
        selected, registration=bound, secret=secret, stop=stop,
        allow_readme=True, allow_config_dotfiles=True, allow_nested_mkdir=True,
    )


def _read_existing(selected, bound, secret, stop, item):
    walk = _proof(selected, bound, secret, stop)
    return walk.existing(item["path"], Budget(MAX_FILE))


def _same_patch_bound(seen, raw, item, verified) -> bool:
    if verified is None:
        return seen == item["observation"] and digest(raw) == item["before_sha256"]
    return (seen["chain"] == item["observation"]["chain"]
            and seen["leaf"][:2] == verified["identity"]
            and seen["leaf_tag"] == verified["tag"]
            and digest(raw) == item["after_sha256"])


def _expected_create_mode(directory: bool, terminal=None) -> int:
    if terminal is not None and isinstance(terminal, dict):
        fact = terminal.get("fact")
        if isinstance(fact, list) and len(fact) >= 3 and isinstance(fact[2], int):
            return stat.S_IMODE(fact[2])
    return _PERSONAL_DIR_MODE if directory else _PERSONAL_FILE_MODE


def _verify_create_scope(projects, project_name: str, bound, key: bytes, stop,
                         record, logs, item, actual_parent, *, absent: bool):
    """Generic parent-chain & target-slot verification for arbitrary nested mkdir/create paths."""
    path = item["path"]
    parts = tuple(path.split("/"))
    parent_parts = parts[:-1]
    virtual_idx = item["observation"]["virtual_parent"]
    vchain: list[tuple[int, tuple[str, ...], dict[str, Any]]] = []
    cur_idx = virtual_idx
    seen_v: set[int] = set()
    while cur_idx is not None:
        if cur_idx in seen_v or not (logs[cur_idx] and logs[cur_idx][-1][0] == "witness"):
            raise _Conflict("preflight_conflict")
        seen_v.add(cur_idx)
        v_item = record["items"][cur_idx]
        vchain.append((cur_idx, tuple(v_item["path"].split("/")), logs[cur_idx][-2][1]))
        cur_idx = v_item["observation"]["virtual_parent"]
    vchain.reverse()
    prior = vchain[-1][2] if vchain else None

    with _inspection(projects, project_name) as selected:
        walk = _proof(selected, bound, key, stop)
        chain = item["observation"]["chain"]
        if prior is None:
            # All parent components already existed during prepare.
            for depth, node in enumerate(chain):
                anc = parent_parts[:depth]
                with selected.directory(anc) as fd:
                    if walk._strong_components(anc, fd, node["role"]) != node:
                        raise _Conflict("preflight_conflict")
            expected_parent = chain[-1]
            if walk._strong_components(parent_parts, actual_parent, expected_parent["role"]) != expected_parent:
                raise _Conflict("preflight_conflict")
            if absent:
                if walk.absent(path, item["kind"], {}) != item["observation"]:
                    raise _Conflict("preflight_conflict")
        else:
            # One or more parent directories were newly created in earlier steps of this plan.
            for depth, node in enumerate(chain):
                anc = parent_parts[:depth]
                with selected.directory(anc) as fd:
                    if walk._strong_components(anc, fd, node["role"]) != node:
                        raise _Conflict("preflight_conflict")
            for _, v_parts, v_prior in vchain:
                v_mode = _expected_create_mode(True, v_prior)
                with selected.directory(v_parts) as v_fd:
                    if create_observation(v_fd, bound, key, v_parts, directory=True,
                                          need_empty=False, expected_mode=v_mode) != v_prior:
                        raise _Conflict("preflight_conflict")
            p_mode = _expected_create_mode(True, prior)
            held = create_observation(actual_parent, bound, key, parent_parts, directory=True,
                                      need_empty=False, expected_mode=p_mode)
            with selected.directory(parent_parts) as fresh:
                named = create_observation(fresh, bound, key, parent_parts, directory=True,
                                           need_empty=False, expected_mode=p_mode)
            if held != prior or named != prior:
                raise _Conflict("preflight_conflict")
            if absent:
                found = walk.absent(path, item["kind"], {})
                if found["parent"] != prior["fact"] or found["chain"][-1]["tag"] != prior["tag"]:
                    raise _Conflict("preflight_conflict")

        if not absent:
            if item["kind"] == "mkdir":
                walk.scope(path)
            else:
                walk.check_file(path)

        spelled = walk._entry_names(parent_parts, actual_parent)
        matches = {name for name in spelled if fold(name) == fold(parts[-1])}
        if matches != (set() if absent else {parts[-1]}):
            raise _Conflict("preflight_conflict")


def _check_all_prior_steps(projects, project_name: str, bound, key: bytes, stop, record, logs) -> None:
    """Verify untouched files and already-completed steps in the same plan haven't drifted."""
    with _inspection(projects, project_name) as selected:
        for i, item in enumerate(record["items"]):
            completed = bool(logs[i] and logs[i][-1][0] == "witness")
            if item["kind"] == "patch":
                terminal = logs[i][-2][1] if completed else None
                seen, raw = _read_existing(selected, bound, key, stop, item)
                if not _same_patch_bound(seen, raw, item, terminal):
                    raise Halt("preflight_conflict")
            elif completed:
                parts = tuple(item["path"].split("/"))
                is_dir = item["kind"] == "mkdir"
                terminal = logs[i][-2][1]
                with selected.directory(parts[:-1]) as parent:
                    _verify_create_scope(projects, project_name, bound, key, stop,
                                         record, logs, item, parent, absent=False)
                    with create_opened(parent, parts[-1], directory=is_dir) as fd:
                        if create_observation(fd, bound, key, parts,
                                              directory=is_dir, need_empty=False,
                                              expected_mode=_expected_create_mode(is_dir, terminal)) != terminal:
                            raise Halt("preflight_conflict")


def _receipt(record, index: int, status: str, *, project: str, reason: str | None = None,
             observed_sha: str | None = None, next_index: int | None = None, retained: bool = False) -> dict[str, Any]:
    item = record["items"][index]
    verified = status == "written_verified"
    out: dict[str, Any] = {
        "status": status,
        "effect": "published_verified" if verified else "unknown" if status == "unknown" else "not_published",
        "project": project,
        "plan_id": record["plan_id"],
        "index": index,
        "kind": item["kind"],
        "path": item["path"],
        "before_sha256": item["before_sha256"],
        "after_sha256": item["after_sha256"],
        "observed_sha256": observed_sha,
        "verified": verified,
        "next_index": next_index,
        "recovery_evidence": "retained" if retained else "unknown" if status == "unknown" else "unavailable",
    }
    if next_index is not None:
        out["next_apply_args"] = _apply_args_for(project, record["plan_id"], record, next_index)
    if reason is not None:
        out["reason"] = reason
    return out


class _PersonalPatch:
    def __init__(self, projects, project: str, db: PersonalLedger, bound, plan, index: int, stop, recheck):
        self.projects = projects
        self.project = project
        self.db = db
        self.bound = bound
        self.plan = plan
        self.index = index
        self.stop = stop
        self.recheck = recheck
        self.record, self.log = plan[:2]
        self.item = self.record["items"][index]
        self.key = db.key[0]
        self.pid = self.record["plan_id"]
        self.parts = tuple(self.item["path"].split("/"))
        self.leaf = self.parts[-1]
        self.stage = ".gbl-p-" + token_hex(16) + ".swap"
        self.claimed = False
        self.called = False

    def checking(self):
        self.recheck()
        _clock_active(self.record)

    def parent_ok(self, selected, fd):
        expected = self.item["observation"]["chain"][-1]
        proof = _proof(selected, self.bound, self.key, self.stop)
        if proof._strong_components(self.parts[:-1], fd, expected["role"]) != expected:
            raise Halt("preflight_conflict")

    def start_guard(self, rows):
        plans, active = numbered(rows, self.bound)
        if active != self.pid or not _candidate_view(plans[self.pid], index=self.index):
            raise DraftFailure("sequence_active")

    def commit(self, phase, data, verify=lambda: None):
        def guard(rows):
            plans, active = numbered(rows, self.bound)
            if active != self.pid:
                raise DraftFailure("sequence_unavailable")
            prev = plans[self.pid][1][self.index]
            if len(prev) >= len(PHASES) or phase != PHASES[len(prev)]:
                raise DraftFailure("sequence_unavailable")
            verify()
        return self.db.append(self.pid, self.index, phase, data, guard)

    def live_or_conflict(self):
        self.checking()
        try:
            _check_all_prior_steps(self.projects, self.project, self.bound, self.key,
                                   self.stop, self.record, self.log)
        except Halt:
            raise
        except (Boundary, DraftFailure, OSError):
            self.checking()
            raise Halt("preflight_conflict") from None

    def run(self):
        self.checking()
        native = PatchNative()
        self.live_or_conflict()
        after = b64decode(self.item["after_bytes"], validate=True)
        expected = self.item["observation"]

        def sample(fd):
            return native.observe(fd, self.bound, self.key, parts=self.parts)

        with (_inspection(self.projects, self.project) as p,
              p.directory(self.parts[:-1]) as parent,
              personal_stage_root(self.db.state, self.bound) as (stage_fd, verify_stage)):
            self.parent_ok(p, parent)
            native.private_swap_available(stage_fd, parent)
            check_stage_capacity(self.db.state, stage_fd, self.bound)
            with native.file(parent, self.leaf) as old_fd:
                before = sample(old_fd)
                if (before["fact"] != expected["leaf"] or before["tag"] != expected["leaf_tag"]
                        or digest(before["bytes"]) != self.item["before_sha256"]):
                    raise Halt("preflight_conflict")

                def still_old():
                    self.live_or_conflict()
                    self.parent_ok(p, parent)
                    verify_stage()
                    if not same_object(before, sample(old_fd), before["bytes"], same_stamp=True):
                        raise Halt("preflight_conflict")

                still_old()
                self.commit("claimed", {"step_sha256": self.item["step_sha256"]}, still_old)
                self.claimed = True
                self.commit("intent", {
                    "original": b64encode(before["bytes"]).decode("ascii"),
                    "before": self.item["before_sha256"],
                    "after": self.item["after_sha256"],
                    "original_scope": expected,
                    "temporary": self.stage,
                }, still_old)
                still_old()
                native.native_clone(old_fd, stage_fd, self.stage)
                with native.file(stage_fd, self.stage) as first:
                    staged = sample(first)
                if not compatible_clone(before, staged):
                    raise DraftFailure("staging_unavailable")
                with native.file(stage_fd, self.stage, writable=True) as fill:
                    if not same_object(staged, sample(fill), before["bytes"], same_stamp=True):
                        raise DraftFailure("staging_unavailable")
                    native.fill(fill, after)
                    new = sample(fill)
                if not same_object(staged, new, after):
                    raise DraftFailure("staging_unavailable")
                os.fsync(stage_fd)

                def before_swap():
                    still_old()
                    native.private_swap_available(stage_fd, parent)
                    with native.file(stage_fd, self.stage) as panel:
                        if not same_object(staged, sample(panel), after):
                            raise DraftFailure("staging_unavailable")

                self.commit("publishing", {"identity": new["fact"][:2], "tag": new["tag"]}, before_swap)
                before_swap()
                self.parent_ok(p, parent)
                self.checking()
                if self.stop is not None and self.stop.is_set():
                    raise DraftFailure("cancelled")
                self.called = True
                native.native_swap_private(stage_fd, self.stage, parent, self.leaf)
                os.fsync(parent)
                os.fsync(stage_fd)

            terminal = {
                "status": "written_verified",
                "observed_sha256": digest(after),
                "identity": new["fact"][:2],
                "tag": new["tag"],
            }

            def readback():
                self.recheck()
                with _inspection(self.projects, self.project) as reopened:
                    seen, raw = _read_existing(reopened, self.bound, self.key, self.stop, self.item)
                    if not _same_patch_bound(seen, raw, self.item, terminal):
                        raise DraftFailure("readback_unavailable")
                    with (reopened.directory(self.parts[:-1]) as fresh,
                          personal_stage_root(self.db.state, self.bound) as (private_fresh, verify_fresh)):
                        self.parent_ok(reopened, fresh)
                        verify_fresh()
                        x, y = os.fstat(stage_fd), os.fstat(private_fresh)
                        if (x.st_dev, x.st_ino) != (y.st_dev, y.st_ino):
                            raise DraftFailure("readback_unavailable")
                        native.private_swap_available(private_fresh, fresh)
                        with native.file(fresh, self.leaf) as in_fd, native.file(private_fresh, self.stage) as out_fd:
                            incoming, outgoing = sample(in_fd), sample(out_fd)
                        if (not same_object(staged, incoming, after)
                                or not same_object(before, outgoing, before["bytes"])):
                            raise DraftFailure("readback_unavailable")
                        os.fsync(fresh)
                        os.fsync(private_fresh)
                        self.parent_ok(reopened, fresh)
                        verify_fresh()

            readback()
            sig = self.commit("terminal", terminal, readback)
            self.commit("witness", {"terminal_mac": sig})

        plans, _ = numbered(self.db.snapshot(), self.bound)
        rows = _stages(plans[self.pid])
        next_idx = next((j for j, x in enumerate(rows) if x == "unattempted"), None)
        return _receipt(self.record, self.index, "written_verified", project=self.project,
                        observed_sha=terminal["observed_sha256"], next_index=next_idx, retained=True)

    def failure(self, exc):
        if isinstance(exc, Halt) and not self.claimed:
            try:
                self.db.append(self.pid, self.index, "stopped",
                               {"status": "conflict", "reason": "preflight_conflict"}, self.start_guard)
            except FAIL:
                return _danger()
            return _receipt(self.record, self.index, "conflict", project=self.project, reason="preflight_conflict")
        if self.claimed or self.called:
            return _danger()
        if isinstance(exc, DraftFailure) and exc.reason in {
            "expired", "clock_unavailable", "cancelled", "native_b1_unavailable",
            "native_private_stage_unavailable", "private_stage_unavailable",
            "sequence_capacity", "metadata_unsupported", "metadata_unavailable",
        }:
            return _receipt(self.record, self.index, "rejected", project=self.project, reason=exc.reason)
        return _danger()


def _run_create(projects, project: str, state: Path, db: PersonalLedger, bound, plan, index: int, stop, recheck):
    record, logs = plan[:2]
    item = record["items"][index]
    pid = record["plan_id"]
    parts = tuple(item["path"].split("/"))
    directory = item["kind"] == "mkdir"
    raw = None if directory else b64decode(item["after_bytes"], validate=True)
    stage_name = f"object-{pid[:12]}-{index}"
    started = False
    claimed = False
    called = False

    def ensure():
        recheck()
        _clock_active(record)

    def append(phase, body, verify, expected_phases):
        def guard(rows):
            plans, active = numbered(rows, bound)
            if active != pid or _closed(plans[pid]):
                raise DraftFailure("sequence_unavailable")
            cur = plans[pid][1][index]
            if tuple(o[0] for o in cur) != expected_phases:
                raise DraftFailure("sequence_unavailable")
            verify()
        return db.append(pid, index, phase, body, guard)

    def preflight(parent):
        ensure()
        try:
            _check_all_prior_steps(projects, project, bound, db.key[0], stop, record, logs)
            _verify_create_scope(projects, project, bound, db.key[0], stop,
                                 record, logs, item, parent, absent=True)
        except FAIL:
            ensure()
            raise _Conflict("preflight_conflict") from None

    try:
        ensure()
        native = CreateNative()
        with _inspection(projects, project) as selected, selected.directory(parts[:-1]) as parent:
            preflight(parent)
            with personal_stage_root(state, bound) as (private, verify_stage):
                native.available(private, parent)
                check_stage_capacity(state, private, bound)
                append("claimed", {"step_sha256": item["step_sha256"]}, lambda: preflight(parent), ())
                started = True
                claimed = True
                append("intent", {"stage": stage_name, "expected_absent": True, "after_sha256": item["after_sha256"]},
                       lambda: preflight(parent), PHASES[:1])
                materialize(private, stage_name, raw,
                            file_mode=_PERSONAL_FILE_MODE, dir_mode=_PERSONAL_DIR_MODE)
                want_mode = _PERSONAL_DIR_MODE if directory else _PERSONAL_FILE_MODE
                with create_opened(private, stage_name, directory=directory) as fd:
                    proof = create_observation(fd, bound, db.key[0], parts, directory=directory,
                                               expected_mode=want_mode)
                if proof["sha256"] != item["after_sha256"]:
                    raise DraftFailure("private_stage_unavailable")

                def ready():
                    verify_stage()
                    preflight(parent)
                    native.available(private, parent)
                    with create_opened(private, stage_name, directory=directory) as fd:
                        if create_observation(fd, bound, db.key[0], parts, directory=directory,
                                              expected_mode=want_mode) != proof:
                            raise DraftFailure("private_stage_unavailable")

                append("publishing", proof, ready, PHASES[:2])
                ready()
                ensure()
                called = True
                native.publish(private, stage_name, parent, parts[-1])
                os.fsync(parent)
                os.fsync(private)

                def readback():
                    recheck()
                    verify_stage()
                    try:
                        os.stat(stage_name, dir_fd=private, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise DraftFailure("readback_unavailable")
                    with _inspection(projects, project) as reopened, reopened.directory(parts[:-1]) as actual:
                        _verify_create_scope(projects, project, bound, db.key[0], stop,
                                             record, logs, item, actual, absent=False)
                        with create_opened(actual, parts[-1], directory=directory) as fd:
                            if create_observation(fd, bound, db.key[0], parts, directory=directory,
                                                  expected_mode=want_mode) != proof:
                                raise DraftFailure("readback_unavailable")
                        if os.fstat(actual).st_ino != os.fstat(parent).st_ino:
                            raise DraftFailure("readback_unavailable")

                readback()
                sig = append("terminal", proof, readback, PHASES[:3])
                append("witness", {"terminal_mac": sig}, readback, PHASES[:4])

        plans, _ = numbered(db.snapshot(), bound)
        rows = _stages(plans[pid])
        if rows[index] != "written_verified":
            return _danger()
        next_idx = next((j for j, x in enumerate(rows) if x == "unattempted"), None)
        return _receipt(record, index, "written_verified", project=project,
                        observed_sha=item["after_sha256"], next_index=next_idx, retained=False)
    except (Boundary, _Conflict, FileNotFoundError):
        if started:
            return _danger()
        try:
            ensure()
            append("stopped", {"reason": "preflight_conflict"}, ensure, ())
        except FAIL:
            return _danger()
        return _receipt(record, index, "conflict", project=project, reason="preflight_conflict")
    except DraftFailure as exc:
        if not (started or claimed or called) and exc.reason in {
            "expired", "clock_unavailable", "cancelled", "native_c1_unavailable",
            "private_stage_unavailable", "sequence_capacity",
            "metadata_unsupported", "metadata_unavailable",
        }:
            return _receipt(record, index, "rejected", project=project, reason=exc.reason)
        return _danger()
    except FAIL:
        return _danger()


# --- Public MCP operations ---

def _require_editable(projects, project: str, stop=None):
    bound = projects.personal_edit_binding(project)
    if not bound["registration"].get("editable"):
        raise DraftFailure("project_read_only")
    if stop is not None and stop.is_set():
        raise DraftFailure("cancelled")
    return bound


def _has_unsafe_control(text: str) -> bool:
    return any((ord(ch) < 32 and ch not in "\r\n\t") or 127 <= ord(ch) < 160 or ch in _BIDI_CHARS for ch in text)


def prepare(projects, state: Path, project: str, request: PPrepare, *, stop) -> dict[str, Any]:
    if request.project != project:
        return rejected("project_mismatch")
    for ch in request.changes:
        if ch.content is not None and _has_unsafe_control(ch.content):
            return rejected("invalid_text")
        for ed in (ch.edits or ()):
            if _has_unsafe_control(ed.old_text) or _has_unsafe_control(ed.new_text):
                return rejected("invalid_text")
    try:
        bound = _require_editable(projects, project, stop)
        with project_mutex(state, bound["registration"]):
            def recheck():
                if _require_editable(projects, project, stop) != bound:
                    raise DraftFailure("registration_unavailable")

            recheck()
            db = PersonalLedger(state, bound)
            plans, active = numbered(db.snapshot(), bound)
            need_close_active = None
            if active is not None and not _finished(plans[active]):
                if _frozen(plans[active]):
                    return rejected("attempt_frozen")
                need_close_active = active
            if len(plans) >= MAX_PLANS:
                return rejected("sequence_capacity")

            with _inspection(projects, project) as selected:
                walk = _proof(selected, bound, db.key[0], stop)
                rows, raw = build_items(walk, request.changes, bound)
                changed = sum(i["status"] != "no_change" for i in rows)
                if not changed:
                    result = {
                        "status": "no_change", "project": project,
                        "step_count": len(rows), "change_count": 0, "items": rows,
                    }
                    return result if _response_budget(result) else rejected("preview_budget")

                pid = token_hex(24)
                display_texts: list[str | None] = []
                for row in rows:
                    if row["status"] == "no_change":
                        display_texts.append(None)
                        continue
                    dt = format_display_text(
                        project, row["index"], len(rows),
                        row["kind"], row["path"], row["diff"], row.get("content"),
                    )
                    display_texts.append(dt)
                    row["display_text"] = dt
                    row["apply_args"] = {
                        "project": project,
                        "plan_id": pid,
                        "index": row["index"],
                        "kind": row["kind"],
                        "path": row["path"],
                        "step_sha256": row["step_sha256"],
                        "display_text": dt,
                    }

                first_idx = next(r["index"] for r in rows if r["status"] != "no_change")
                result = {
                    "status": "draft",
                    "project": project,
                    "plan_id": pid,
                    "expires_in_seconds": 600,
                    "step_count": len(rows),
                    "change_count": changed,
                    "next_index": first_idx,
                    "items": rows,
                }
                if not _response_budget(result):
                    return rejected("preview_budget")

                record = {
                    "format": RECORD_VERSION,
                    "policy": POLICY,
                    "plan_id": pid,
                    "binding": bound,
                    "store_identity": bound["registration"]["file_identity"],
                    "clock": new_clock(),
                    "display_texts": display_texts,
                    "items": [
                        {**m, "after_bytes": b64encode(data).decode("ascii") if data is not None else None}
                        for m, data in raw
                    ],
                }
                if not _valid_personal_record(record, bound, record["store_identity"]):
                    raise DraftFailure("sequence_unavailable")

                # Only archive the previous unfinished non-unknown plan after the new plan
                # has completely validated (never close an active plan on a failed/no_change prepare).
                if need_close_active is not None:
                    _close_plan_in_ledger(db, bound, need_close_active, recheck)

                def guard(events):
                    recheck()
                    p2, act2 = numbered(events, bound)
                    if act2 is not None and not _finished(p2[act2]):
                        raise DraftFailure("sequence_active")
                    if len(p2) >= MAX_PLANS:
                        raise DraftFailure("sequence_capacity")
                    _clock_active(record)
                    proof_again(walk, [entry for entry, _ in raw])

                db.append(pid, -1, "draft", record, guard)
                return result
    except trial.VerifiedProjectBusy:
        return rejected("project_busy")
    except DraftFailure as exc:
        return rejected(exc.reason, exc.index)
    except PermissionError:
        return rejected("project_not_registered")
    except FAIL:
        return _danger()


def apply(projects, state: Path, request: PApply, *, stop) -> dict[str, Any]:
    project = request.project
    try:
        bound = _require_editable(projects, project, stop)
        with project_mutex(state, bound["registration"]):
            def recheck():
                if _require_editable(projects, project, stop) != bound:
                    raise DraftFailure("registration_unavailable")

            recheck()
            db = PersonalLedger(state, bound)
            plans, active = numbered(db.snapshot(), bound)
            plan = plans.get(request.plan_id)
            if plan is None:
                return rejected("draft_not_found")
            record, logs = plan[:2]
            i = request.index
            if not 0 <= i < len(record["items"]):
                return rejected("wrong_step")
            item = record["items"][i]
            expected_display = record["display_texts"][i]
            if (request.kind != item["kind"] or request.path != item["path"]
                    or item["step_sha256"] is None
                    or not hmac.compare_digest(item["step_sha256"], request.step_sha256)
                    or expected_display is None
                    or not hmac.compare_digest(expected_display.encode("utf-8"), request.display_text.encode("utf-8"))):
                return rejected("step_mismatch")

            known = _stages(plan)[i]
            if known == "written_verified":
                obs = logs[i][-2][1].get("observed_sha256", item["after_sha256"])
                return _receipt(record, i, known, project=project, observed_sha=obs, retained=item["kind"] == "patch")
            if plan[2] is not None and not _closed(plan) and known == "unattempted":
                return _receipt(record, i, "unknown", project=project, reason="attempt_frozen")
            if known == "closed_unattempted":
                return _receipt(record, i, known, project=project, reason="plan_closed")
            if known in {"unknown", "conflict"}:
                return _receipt(record, i, known, project=project,
                                reason="attempt_frozen" if known == "unknown" else "preflight_conflict")
            if active != request.plan_id or not _candidate_view(plan, index=i):
                return rejected("wrong_step")

            if item["kind"] == "patch":
                op = _PersonalPatch(projects, project, db, bound, plan, i, stop, recheck)
                try:
                    return op.run()
                except FAIL as exc:
                    return op.failure(exc)
            return _run_create(projects, project, state, db, bound, plan, i, stop, recheck)
    except trial.VerifiedProjectBusy:
        return rejected("project_busy")
    except DraftFailure as exc:
        return rejected(exc.reason, exc.index)
    except PermissionError:
        return rejected("project_not_registered")
    except FAIL:
        return _danger()


def _inspect_locked(projects, state: Path, project: str, plan_id: str, stop, bound) -> dict[str, Any]:
    try:
        db = PersonalLedger(state, bound)
        plans, active = numbered(db.snapshot(), bound)
        plan = plans.get(plan_id)
        if plan is None:
            return rejected("draft_not_found")
        record, logs = plan[:2]
        state_rows = _stages(plan)
        key = db.key[0]
        result = []
        with _inspection(projects, project) as selected:
            for i, item in enumerate(record["items"]):
                kind = item["kind"]
                outcome = state_rows[i]
                verified = outcome == "written_verified"
                terminal = logs[i][-2][1] if verified else None
                observed = None
                current = "not_verified"
                if kind == "patch":
                    try:
                        seen, raw = _read_existing(selected, bound, key, stop, item)
                        observed = digest(raw)
                        if _same_patch_bound(seen, raw, item, terminal):
                            current = "matches_after" if terminal else "matches_before"
                        else:
                            current = "changed"
                    except FAIL:
                        current = "unavailable"
                elif verified:
                    parts = tuple(item["path"].split("/"))
                    try:
                        with selected.directory(parts[:-1]) as parent:
                            _verify_create_scope(projects, project, bound, key, stop,
                                                 record, logs, item, parent, absent=False)
                            with create_opened(parent, parts[-1], directory=kind == "mkdir") as fd:
                                got = create_observation(
                                    fd, bound, key, parts, directory=kind == "mkdir", need_empty=False,
                                    expected_mode=_expected_create_mode(kind == "mkdir", terminal),
                                )
                        observed = got["sha256"]
                        current = "matches_after" if got == terminal else "changed"
                    except FAIL:
                        current = "changed_or_unavailable"
                result.append({
                    "index": i,
                    "kind": kind,
                    "path": item["path"],
                    "status": outcome,
                    "verified": verified,
                    "current": current,
                    "before_sha256": item["before_sha256"],
                    "after_sha256": item["after_sha256"],
                    "observed_sha256": observed,
                })
        p_state, remaining = _plan_state(plan)
        next_index = None
        if active == plan_id and p_state in {"draft", "partial"}:
            next_index = next((i for i, v in enumerate(state_rows) if v == "unattempted"), None)
        if _require_editable(projects, project, stop) != bound:
            return _danger()
        return {
            "status": "ok",
            "project": project,
            "plan_id": plan_id,
            "plan_state": p_state,
            "remaining_state": "closed" if _closed(plan) else ("frozen" if _frozen(plan) else "open"),
            "expires_in_seconds": remaining,
            "verified_count": state_rows.count("written_verified"),
            "next_index": next_index,
            "items": result,
        }
    except FAIL:
        return _danger()


def inspect(projects, state: Path, project: str, plan_id: str, *, stop) -> dict[str, Any]:
    try:
        bound = _require_editable(projects, project, stop)
        with project_mutex(state, bound["registration"]):
            return _inspect_locked(projects, state, project, plan_id, stop, bound)
    except trial.VerifiedProjectBusy:
        return {"status": "busy", "reason": "project_busy", "next_index": None}
    except DraftFailure as exc:
        return rejected(exc.reason, exc.index)
    except PermissionError:
        return rejected("project_not_registered")
    except FAIL:
        return _danger()


# --- Disconnected owner CLI: changes list/show/close & read-only restore preview (U0) ---

def _preview_inverse(projects, project: str, bound, db: PersonalLedger, plan, index: int) -> dict[str, Any]:
    if not 0 <= index < len(plan[0]["items"]):
        return rejected("wrong_step")
    record, logs = plan[:2]
    if _stages(plan)[index] != "written_verified":
        return rejected("not_verified")
    log = logs[index]
    item = record["items"][index]
    if item["kind"] != "patch":
        return rejected("no_original_content")
    original = b64decode(log[1][1]["original"], validate=True)
    terminal = log[-2][1]
    if digest(original) != item["before_sha256"]:
        return _danger()
    try:
        with _inspection(projects, project) as selected:
            fact, current = _read_existing(selected, bound, db.key[0], None, item)
            if not _same_patch_bound(fact, current, item, terminal):
                return rejected("current_changed")
    except FAIL:
        return rejected("current_unavailable")
    diff, from_layout, to_layout = _reverse(item["path"], current, original)
    return {
        "status": "preview",
        "project": project,
        "plan_id": record["plan_id"],
        "index": index,
        "path": item["path"],
        "read_only": True,
        "from_sha256": digest(current),
        "to_sha256": digest(original),
        "from_layout": from_layout,
        "to_layout": to_layout,
        "diff": diff,
    }


def _prune_project_history(state: Path, bound, db: PersonalLedger, plans: dict[str, Any], *, force: bool) -> dict[str, Any]:
    if not force and any(_frozen(plan) for plan in plans.values()):
        raise DraftFailure("attempt_frozen")
    _, _, _, domain = db.namespace
    from .local_edit_b2_store import _auth
    with db.open(write=True) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM facts")
        conn.execute("DELETE FROM head")
        tail = "0" * 64
        mac = _auth(db.key[0], bound["installation"], bound["registration"]["generation"], "head", [0, tail], domain)
        conn.execute("INSERT INTO head VALUES (1,0,?,?)", (tail, mac))
        conn.execute("COMMIT")
        conn.execute("VACUUM")
    if db.snapshot() != []:
        raise DraftFailure("sequence_unavailable")
    removed_stage = 0
    with personal_stage_root(state, bound) as (stage_fd, verify_stage):
        verify_stage()
        with os.scandir(stage_fd) as it:
            entries = list(it)
        for entry in entries:
            if SWAP_RE.fullmatch(entry.name) or OBJECT_RE.fullmatch(entry.name):
                try:
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(st.st_mode):
                        os.rmdir(entry.name, dir_fd=stage_fd)
                    else:
                        os.unlink(entry.name, dir_fd=stage_fd)
                    removed_stage += 1
                except OSError:
                    pass
        os.fsync(stage_fd)
        verify_stage()
    return {
        "status": "ok",
        "project": bound["registration"]["project"],
        "pruned_plans": len(plans),
        "removed_stage_entries": removed_stage,
    }


def run_owner_history(projects, state: Path, project: str, op: str, plan_id: str | None,
                      index: str | None, *, force: bool = False) -> dict[str, Any]:
    if op not in {"list", "prune"} and (type(plan_id) is not str or not HEX.fullmatch(plan_id)):
        return rejected("invalid_plan_id")
    if op == "preview" and (type(index) is not str or not re.fullmatch(r"[0-7]", index)):
        return rejected("wrong_step")
    try:
        bound = _require_editable(projects, project)
        reg = bound["registration"]
        with project_session_lock(state, reg, exclusive=True) as verify_session:
            with project_mutex(state, reg):
                def check():
                    verify_session()
                    if _require_editable(projects, project) != bound:
                        raise DraftFailure("registration_unavailable")

                check()
                db = PersonalLedger(state, bound)
                plans, active = numbered(db.snapshot(), bound)
                if op == "list":
                    items = []
                    for pid, plan in plans.items():
                        status, _ = _plan_state(plan)
                        rows = _stages(plan)
                        items.append({
                            "plan_id": pid,
                            "plan_state": status,
                            "step_count": len(rows),
                            "verified_count": rows.count("written_verified"),
                        })
                    result = {"status": "ok", "project": project, "plans": items}
                elif op == "prune":
                    result = _prune_project_history(state, bound, db, plans, force=force)
                elif plan_id not in plans:
                    return rejected("draft_not_found")
                elif op == "show":
                    result = _inspect_locked(projects, state, project, plan_id, None, bound)
                elif op == "preview":
                    result = _preview_inverse(projects, project, bound, db, plans[plan_id], int(index))
                elif op == "close":
                    plan = plans[plan_id]
                    if not _closed(plan):
                        if active != plan_id:
                            return rejected("not_closable")
                        _close_plan_in_ledger(db, bound, plan_id, check)
                    result = _inspect_locked(projects, state, project, plan_id, None, bound)
                    if result["status"] == "ok" and result["plan_state"] == "closed":
                        result["status"] = "closed"
                    else:
                        result = _danger()
                else:
                    return rejected("invalid_action")
                check()
                return result
    except PersonalSessionBusy:
        return {"status": "busy", "reason": "session_busy"}
    except trial.VerifiedProjectBusy:
        return {"status": "busy", "reason": "project_busy"}
    except DraftFailure as exc:
        if exc.reason in {"attempt_frozen", "not_closable", "diff_budget", "project_read_only"}:
            return rejected(exc.reason)
        return _danger()
    except PermissionError:
        return rejected("project_not_registered")
    except FAIL:
        return _danger()


# --- MCP Tool Registration (Fixed Schema) ---

def _format_validation_hint(exc) -> str:
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_input=False)[:3]:
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = str(err.get("msg", "invalid value"))
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, "):]
        parts.append(f"{loc}: {msg}" if loc else msg)
    detail = "; ".join(parts)
    if len(detail) > 320:
        detail = detail[:317] + "..."
    return f"Invalid MCP tool arguments: {detail}" if detail else "Invalid MCP tool arguments."


def _strict_personal_arguments(mcp, tool_name: str, model: type[BaseModel]) -> None:
    import logging
    from mcp.types import CallToolRequest, CallToolResult, ServerResult, TextContent
    from pydantic import ValidationError

    tool = mcp._tool_manager.get_tool(tool_name)
    if tool is not None:
        tool.parameters = model.model_json_schema()
    handlers = mcp._mcp_server.request_handlers
    existing = handlers[CallToolRequest]

    async def handle(request):
        if request.params.name == tool_name:
            try:
                args = request.params.arguments
                model.model_validate({} if args is None else args)
            except ValidationError as exc:
                logging.getLogger("gemini_bridge.local_protocol").warning("mcp_protocol_rejected")
                if getattr(mcp, "_forge_diagnostic", False):
                    logging.getLogger("gemini_bridge.local_protocol").info("forge_diag invalid_arguments")
                return ServerResult(CallToolResult(
                    content=[TextContent(type="text", text=_format_validation_hint(exc))],
                    isError=True,
                ))
        return await existing(request)

    handlers[CallToolRequest] = handle


def register_personal_edit_tools(mcp, projects, state: Path, pool) -> None:
    scoped = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
    mutating = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)
    reading = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

    @mcp.tool(annotations=scoped)
    async def prepare_project_changes(project: PProject, changes: PChanges) -> dict[str, Any]:
        """Preview 1-8 file changes and save one immutable plan (never modifies files on disk). Each item in changes requires kind ('patch'|'mkdir'|'create') and relative path: 'patch' needs edits=[{old_text, new_text}] (expected_sha256 is optional); 'mkdir' needs only path; 'create' needs content. When status='draft', call apply_project_change step-by-step passing each item's apply_args verbatim."""
        try:
            return await pool.run(prepare, projects, state, project, PPrepare(project=project, changes=changes))
        except Boundary:
            return rejected("project_busy")

    @mcp.tool(annotations=mutating)
    async def apply_project_change(
        project: PProject,
        plan_id: PPlanId,
        index: PIndex,
        kind: PKind,
        path: PPathArg,
        step_sha256: PDigest,
        display_text: PDisplayText,
    ) -> dict[str, Any]:
        """Commit exactly one reviewed step from a prepared plan. Pass the apply_args object returned by prepare_project_changes (or next_apply_args from the previous apply_project_change) verbatim without altering display_text or step_sha256."""
        try:
            req = PApply(
                project=project, plan_id=plan_id, index=index, kind=kind,
                path=path, step_sha256=step_sha256, display_text=display_text,
            )
            return await pool.run(apply, projects, state, req)
        except Boundary:
            return rejected("project_busy")

    @mcp.tool(annotations=reading)
    async def inspect_project_changes(project: PProject, plan_id: PPlanId) -> dict[str, Any]:
        """Inspect plan progress, verification status, and current disk hashes across sessions (read-only; works after plan expiry)."""
        try:
            return await pool.run(inspect, projects, state, project, plan_id)
        except Boundary:
            return rejected("project_busy")

    for name, model in (
        ("prepare_project_changes", PPrepare),
        ("apply_project_change", PApply),
        ("inspect_project_changes", PInspect),
    ):
        _strict_personal_arguments(mcp, name, model)

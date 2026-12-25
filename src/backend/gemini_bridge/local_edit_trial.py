"""Owner-bound Local edit trial registration and tool surface.

The metadata is not an approval token. Only the owner launcher can change the
registration. A2 drafts never publish project changes or run commands.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Annotated, Any, Literal, Self
from uuid import uuid4

from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .local_inspection import Boundary, strict_local_arguments
from .platform_files import open_dir_nofollow

MODE_FILE = "workspace-mode.json"
LOCK_FILE = "edit-trial.lock"
POLICY = "edit-trial-v1"
TRIAL = "edit_trial"
B1_PROFILE = "edit_trial_b1"
B1_PROJECT = "b1fixture"
B1_LEAF = "fixture.txt"
B2_PROFILE = "edit_trial_b2"
B2_PROJECT = "b2fixture"
_B1_KEYS = {"b1_offline","b1_evidence_identity","b1_claim_identity"}
_B2_KEYS = {"b2_offline","b2_directory_identity","b2_file_identity","b2_session_identity"}
B2_SESSION_LOCK = "b2-session.lock"
C1_PROFILE = "edit_trial_c1"
C1_PROJECT = "c1fixture"
D_PROFILE = "edit_trial_d"
D_PROJECT = "forge050"
D_SESSION_LOCK = "d-session.lock"
_D_ID_KEYS={"d_directory_identity","d_file_identity","d_stage_identity","d_session_identity"}
_D_KEYS=_D_ID_KEYS|{"d_offline"}
_C1_KEYS={"c1_offline","c1_directory_identity","c1_file_identity","c1_stage_identity","c1_fixture_kind"}
_C1_ID_KEYS={"c1_directory_identity","c1_file_identity","c1_stage_identity"}
C1_PLAIN_MARKER=b"C1 explicitly isolated text fixture v1\n"
C1_FORGE_MARKER=b"Owner sentinel from other work. Never edit this.\n"
READ_TOOLS = frozenset({
    "workspace_status", "read_files", "project_overview", "check_project_syntax",
    "search_many", "code_outline",
})
EDIT_TOOLS = frozenset({"prepare_project_changes", "apply_project_change", "inspect_project_changes"})
UNAVAILABLE = "Edit trial registration unavailable."
_MAX_METADATA = 8192
_ID = re.compile(r"[0-9a-f]{32}")
_KEY_COMMITMENT = re.compile(r"[0-9a-f]{64}")
_PROJECT = re.compile(r"[A-Za-z0-9_-]{1,64}")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _physical_id(info):
    return [info.st_dev, info.st_ino]


def _valid_id(value):
    return type(value) is list and len(value) == 2 and all(type(x) is int for x in value) and value[0] >= 0 and value[1] > 0


def _nonce(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _private_regular(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not (info.st_mode & 0o077) and info.st_nlink == 1)


def _stable_file(info):
    return (_physical_id(info), info.st_mode, info.st_nlink, info.st_uid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_mode_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | _NOFOLLOW), "rb") as src:
        before = os.fstat(src.fileno())
        if not _private_regular(before) or not (0 < before.st_size <= _MAX_METADATA):
            raise ValueError(UNAVAILABLE)
        raw = src.read(_MAX_METADATA + 1)
        if (len(raw) != before.st_size or _stable_file(before) != _stable_file(os.fstat(src.fileno()))
                or _stable_file(before) != _stable_file(path.lstat())):
            raise ValueError(UNAVAILABLE)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(UNAVAILABLE)
        out[key] = value
    return out


def load_mode(root, state, version):
    mode = _read_mode_file(state / MODE_FILE)
    keys = {"format", "version", "installation", "prefix_identity", "state_identity",
            "mode", "registration"}
    if type(mode) is not dict:
        raise ValueError(UNAVAILABLE)
    kind = mode.get("mode")
    if kind == TRIAL:
        keys.add("proof_key_v2")
        commitment = mode.get("proof_key_v2")
        if type(commitment) is not str or not _KEY_COMMITMENT.fullmatch(commitment):
            raise ValueError(UNAVAILABLE)
    elif kind == "personal_edit":
        keys |= {"proof_key_v2", "personal_projects", "default_project"}
        commitment = mode.get("proof_key_v2")
        if type(commitment) is not str or not _KEY_COMMITMENT.fullmatch(commitment):
            raise ValueError(UNAVAILABLE)
    if (set(mode) != keys or type(mode["format"]) is not int or mode["format"] != 1
        or mode["version"] != version or not _nonce(mode["installation"])
        or not _valid_id(mode["prefix_identity"]) or not _valid_id(mode["state_identity"])
        or mode["prefix_identity"] != _physical_id(root.lstat())
        or mode["state_identity"] != _physical_id(state.lstat())
        or kind not in ("unselected", "legacy", TRIAL, "personal_edit")):
        raise ValueError(UNAVAILABLE)
    if kind == "personal_edit":
        from .local_edit_personal import valid_personal_mode
        if not valid_personal_mode(mode):
            raise ValueError(UNAVAILABLE)
        return mode
    reg = mode["registration"]
    if reg is not None:
        if (mode["mode"] != TRIAL or type(reg) is not dict
                or set(reg)-(_B1_KEYS|_B2_KEYS|_C1_KEYS|_D_KEYS) !=
                    {"project", "root", "root_identity", "generation", "policy", "mutex_identity"}
                or (set(reg)&_B1_KEYS and (set(reg)&_B2_KEYS or not is_b1_fixture(reg)))
                or (set(reg)&_B2_KEYS and not is_b2_fixture(reg))
                or (set(reg)&_C1_KEYS and (set(reg)&(_B1_KEYS|_B2_KEYS) or not is_c1_fixture(reg)))
                or (set(reg)&_D_KEYS and (set(reg)&(_B1_KEYS|_B2_KEYS|_C1_KEYS) or not is_d_fixture(reg)))
                or type(reg["project"]) is not str or not _PROJECT.fullmatch(reg["project"])
                or type(reg["root"]) is not str or not Path(reg["root"]).is_absolute()
                or not _valid_id(reg["root_identity"]) or not _valid_id(reg["mutex_identity"])
                or not _nonce(reg["generation"]) or reg["policy"] != POLICY):
            raise ValueError(UNAVAILABLE)
    return mode


def _write_mode(state, mode):
    """Called only under the owner's installation management lock."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=state, delete=False) as fp:
        pending = Path(fp.name)
        try:
            json.dump(mode, fp, ensure_ascii=True, separators=(",", ":"))
            fp.write("\n")
            fp.flush()
            os.fsync(fp.fileno())
            fp.close()
            pending.replace(state / MODE_FILE)
        finally:
            pending.unlink(missing_ok=True)


def pin_legacy(state, mode):
    if mode["mode"] in (TRIAL, "personal_edit"):
        raise ValueError(UNAVAILABLE)
    if mode["mode"] == "unselected":
        _write_mode(state, {**mode, "mode": "legacy"})


def root_identity(path, *, allow_group_write=False):
    if path.resolve(strict=True) != path:
        raise ValueError(UNAVAILABLE)
    fd = open_dir_nofollow(path)
    try:
        info = os.fstat(fd)
        leaf = path.lstat()
        bad_mode = 0o002 if allow_group_write else 0o022
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & bad_mode or not stat.S_ISDIR(leaf.st_mode)
                or _physical_id(info) != _physical_id(leaf)):
            raise ValueError(UNAVAILABLE)
        return _physical_id(info)
    finally:
        os.close(fd)


def _mutex_identity(fd, path):
    info = os.fstat(fd)
    if not _private_regular(info) or _stable_file(info) != _stable_file(path.lstat()) or info.st_size:
        raise ValueError(UNAVAILABLE)
    return _physical_id(info)


def is_b1_fixture(reg):
    return (reg["project"]==B1_PROJECT and reg.get("b1_offline") is True
            and _valid_id(reg.get("b1_evidence_identity")) and _valid_id(reg.get("b1_claim_identity")))


def _b1_original(project, root, identity):
    from itertools import islice
    from unicodedata import normalize
    if project!=B1_PROJECT:
        raise ValueError(UNAVAILABLE)
    fd=open_dir_nofollow(root)
    try:
        if _physical_id(os.fstat(fd))!=identity:
            raise ValueError(UNAVAILABLE)
        with os.scandir(fd) as entries:
            names=[x.name for x in islice(entries,257)]
        if (len(names)>256 or [n for n in names if normalize("NFC",n.casefold())==B1_LEAF]!=[B1_LEAF]):
            raise ValueError(UNAVAILABLE)
        # Confirm exact plain inode before passing the project to prepare.
        expected=os.stat(B1_LEAF,dir_fd=fd,follow_symlinks=False)
        if (not stat.S_ISREG(expected.st_mode) or expected.st_nlink!=1
                or expected.st_uid!=os.getuid() or expected.st_mode&0o7133
                or expected.st_mode&0o600!=0o600 or expected.st_size>64*1024):
            raise ValueError(UNAVAILABLE)
        leaf=os.open(B1_LEAF,os.O_RDONLY|_NOFOLLOW,dir_fd=fd)
        try:
            if _stable_file(expected)!=_stable_file(os.fstat(leaf)):
                raise ValueError(UNAVAILABLE)
        finally:
            os.close(leaf)
        if _physical_id(root.lstat())!=identity:
            raise ValueError(UNAVAILABLE)
    finally:
        os.close(fd)


def is_b2_fixture(reg):
    return (reg["project"]==B2_PROJECT and reg.get("b2_offline") is True
            and _valid_id(reg.get("b2_directory_identity")) and _valid_id(reg.get("b2_file_identity"))
            and _valid_id(reg.get("b2_session_identity")))


def _b2_original(project,root,identity):
    from itertools import islice
    from unicodedata import normalize
    if project!=B2_PROJECT:
        raise ValueError(UNAVAILABLE)
    def exact(fd,name):
        with os.scandir(fd) as entries:
            names=[e.name for e in islice(entries,257)]
        return len(names)<=256 and [n for n in names if normalize("NFC",n.casefold())==name]==[name]
    fd=open_dir_nofollow(root)
    try:
        if _physical_id(os.fstat(fd))!=identity:
            raise ValueError(UNAVAILABLE)
        identities=set()
        for part,names in (("api",("policy.py","routes.py")),("web",("policy.ts",))):
            if not exact(fd,part):
                raise ValueError(UNAVAILABLE)
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|_NOFOLLOW,dir_fd=fd)
            try:
                directory=os.fstat(child)
                if (directory.st_dev!=identity[0] or directory.st_uid!=os.getuid()
                        or directory.st_mode&0o0022
                        or _physical_id(directory)!=_physical_id(os.stat(part,dir_fd=fd,follow_symlinks=False))):
                    raise ValueError(UNAVAILABLE)
                for leaf in names:
                    if not exact(child,leaf):
                        raise ValueError(UNAVAILABLE)
                    handle=os.open(leaf,os.O_RDONLY|_NOFOLLOW,dir_fd=child)
                    try:
                        st=os.fstat(handle)
                        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                                or st.st_dev!=identity[0] or st.st_nlink!=1
                                or st.st_mode&0o7133 or st.st_mode&0o600!=0o600 or st.st_size>64*1024
                                or _stable_file(st)!=_stable_file(os.stat(leaf,dir_fd=child,follow_symlinks=False))
                                or st.st_ino in identities):
                            raise ValueError(UNAVAILABLE)
                        identities.add(st.st_ino)
                    finally:
                        os.close(handle)
            finally:
                os.close(child)
        if _physical_id(root.lstat())!=identity:
            raise ValueError(UNAVAILABLE)
    finally:
        os.close(fd)


def is_c1_fixture(reg):
    return (reg["project"]==C1_PROJECT and reg.get("c1_offline") is True
            and reg.get("c1_fixture_kind") in {"plain","forge_f2"}
            and all(_valid_id(reg.get(k)) for k in _C1_ID_KEYS))


def is_d_fixture(reg):
    return (reg["project"]==D_PROJECT and reg.get("d_offline") is True
            and all(_valid_id(reg.get(k)) for k in _D_ID_KEYS))


def c1_fixture_kind(root,identity):
    """Exact inert, immutable fixture marker; no generic existing project opt-in."""
    fd=open_dir_nofollow(root)
    try:
        top=os.fstat(fd)
        if (_physical_id(top)!=identity or top.st_uid!=os.getuid()
                or stat.S_IMODE(top.st_mode)!=0o700 or getattr(top,"st_flags",0)):
            raise ValueError(UNAVAILABLE)
        source=os.open("notes.txt",os.O_RDONLY|_NOFOLLOW,dir_fd=fd)
        try:
            before=os.fstat(source)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.getuid()
                    or before.st_dev!=identity[0] or before.st_size>64 or before.st_mode&0o7022
                    or getattr(before,"st_flags",0)):
                raise ValueError(UNAVAILABLE)
            marker=os.read(source,65)
            if (_stable_file(before)!=_stable_file(os.fstat(source))
                    or _stable_file(before)!=_stable_file(os.stat("notes.txt",dir_fd=fd,follow_symlinks=False))
                    or len(marker)!=before.st_size or _physical_id(root.lstat())!=identity):
                raise ValueError(UNAVAILABLE)
            if marker==C1_PLAIN_MARKER: return "plain"
            if marker==C1_FORGE_MARKER: return "forge_f2"
            raise ValueError(UNAVAILABLE)
        finally:
            os.close(source)
    finally:
        os.close(fd)


def register(state, mode, project, root, *, b1_offline=False,b2_offline=False,c1_offline=False,d_offline=False):
    if (mode["mode"] not in ("unselected", TRIAL) or mode["registration"] is not None
            or not _PROJECT.fullmatch(project)):
        raise ValueError(UNAVAILABLE)
    identity = root_identity(root)
    if d_offline:
        if (b1_offline or b2_offline or c1_offline or mode["mode"]!="unselected"
                or project!=D_PROJECT or identity[0]!=mode["state_identity"][0]
                or c1_fixture_kind(root,identity)!="forge_f2"):
            raise ValueError(UNAVAILABLE)
    elif any(os.path.lexists(state/name) for name in ("d-private","d-stage",D_SESSION_LOCK)):
        raise ValueError(UNAVAILABLE)
    if c1_offline:
        if (b1_offline or b2_offline or mode["mode"]!="unselected"
                or project!=C1_PROJECT or identity[0]!=mode["state_identity"][0]):
            raise ValueError(UNAVAILABLE)
        fixture_kind=c1_fixture_kind(root,identity)
    elif os.path.lexists(state/"c1-private") or os.path.lexists(state/"c1-stage"):
        raise ValueError(UNAVAILABLE)
    if b2_offline:
        if b1_offline or mode["mode"]!="unselected":
            raise ValueError(UNAVAILABLE)
        _b2_original(project,root,identity)
    elif os.path.lexists(state/"b2-private") or os.path.lexists(state/B2_SESSION_LOCK):
        raise ValueError(UNAVAILABLE)
    if b1_offline:
        if mode["mode"]!="unselected":
            raise ValueError(UNAVAILABLE)
        _b1_original(project, root, identity)
    lock = state / LOCK_FILE
    try:
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    except FileExistsError:
        fd = os.open(lock, os.O_RDWR | _NOFOLLOW)
    try:
        mutex = _mutex_identity(fd, lock)
    finally:
        os.close(fd)
    from .local_edit_security import SecurityRefusal, initialize_trial_key, key_commitment, require_committed_key
    try:
        if mode["mode"] == "unselected":
            key = initialize_trial_key(state, mode["state_identity"])
            commitment = key_commitment(key, mode["installation"])
        else:
            commitment = mode["proof_key_v2"]
            require_committed_key(state, mode["state_identity"], mode["installation"], commitment)
    except (OSError, SecurityRefusal):
        raise ValueError(UNAVAILABLE) from None
    reg = {"project": project, "root": str(root), "root_identity": identity,
           "generation": uuid4().hex, "policy": POLICY, "mutex_identity": mutex}
    if b1_offline:
        from .local_edit_b1_journal import initialize
        from .local_edit_plan import DraftFailure
        try:
            proof_dir,claim=initialize(state,mode["state_identity"],key[0],mode["installation"],reg["generation"])
        except (OSError,DraftFailure,SecurityRefusal):
            raise ValueError(UNAVAILABLE) from None
        reg.update(b1_offline=True,b1_evidence_identity=proof_dir,b1_claim_identity=claim)
    if b2_offline:
        from .local_edit_b2_store import initialize
        from .local_edit_plan import DraftFailure
        from sqlite3 import Error as SQLiteError
        try:
            p=state/B2_SESSION_LOCK
            fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_EXCL|_NOFOLLOW,0o600)
            try:
                session=_mutex_identity(fd,p)
                os.fsync(fd)
            finally:
                os.close(fd)
            d,f=initialize(state,mode["state_identity"],key[0],mode["installation"],reg["generation"])
        except (OSError,DraftFailure,SecurityRefusal,SQLiteError):
            raise ValueError(UNAVAILABLE) from None
        reg.update(b2_offline=True,b2_directory_identity=d,b2_file_identity=f,b2_session_identity=session)
    if c1_offline:
        from .local_edit_c1_native import initialize
        from .local_edit_plan import DraftFailure
        from sqlite3 import Error as SQLiteError
        try:
            d,f,stage=initialize(state,mode["state_identity"],key[0],mode["installation"],reg["generation"])
        except (OSError,DraftFailure,SecurityRefusal,SQLiteError):
            raise ValueError(UNAVAILABLE) from None
        reg.update(c1_offline=True,c1_directory_identity=d,c1_file_identity=f,c1_stage_identity=stage,
                   c1_fixture_kind=fixture_kind)
    if d_offline:
        from .local_edit_d import NAMESPACE,STAGING
        from .local_edit_c1_native import initialize
        from .local_edit_plan import DraftFailure
        from sqlite3 import Error as SQLiteError
        try:
            p=state/D_SESSION_LOCK
            fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_EXCL|_NOFOLLOW,0o600)
            try:
                session=_mutex_identity(fd,p)
                os.fsync(fd)
            finally:
                os.close(fd)
            d,f,stage=initialize(state,mode["state_identity"],key[0],mode["installation"],reg["generation"],
                                 namespace=NAMESPACE,staging=STAGING)
        except (OSError,DraftFailure,SecurityRefusal,SQLiteError):
            raise ValueError(UNAVAILABLE) from None
        reg.update(d_offline=True,d_directory_identity=d,d_file_identity=f,d_stage_identity=stage,
                   d_session_identity=session)
    _write_mode(state, {**mode, "mode": TRIAL, "registration": reg, "proof_key_v2": commitment})


def unregister(state, mode, name):
    reg = mode["registration"]
    if reg is None or reg["project"] != name:
        raise ValueError(UNAVAILABLE)
    # Disarm first. A crash cannot make a replaced registration active.
    (state / "enabled").unlink(missing_ok=True)
    _write_mode(state, {**mode, "registration": None})


def verify_checkout(state, reg):
    path = Path(reg["root"])
    if root_identity(path) != reg["root_identity"]:
        raise ValueError(UNAVAILABLE)
    lock = state / LOCK_FILE
    fd = os.open(lock, os.O_RDONLY | _NOFOLLOW)
    try:
        if _mutex_identity(fd, lock) != reg["mutex_identity"]:
            raise ValueError(UNAVAILABLE)
    finally:
        os.close(fd)
    return path


class B2SessionBusy(Exception):
    """The registered physical B2 session lease is busy."""


@contextmanager
def b2_session_lock(state, reg, *, exclusive):
    """The offline service holds a shared lease until its stdio lifecycle ends.

    The shorter project mutex alone cannot prove an idle client detached.
    """
    import fcntl

    if is_b2_fixture(reg):
        name,key=B2_SESSION_LOCK,"b2_session_identity"
    elif is_d_fixture(reg):
        name,key=D_SESSION_LOCK,"d_session_identity"
    else:
        raise ValueError(UNAVAILABLE)
    lock=state/name
    fd=os.open(lock,os.O_RDONLY|_NOFOLLOW)
    try:
        def verify():
            if _mutex_identity(fd,lock)!=reg[key]:
                raise ValueError(UNAVAILABLE)
        verify()
        try:
            fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:
            verify()
            raise B2SessionBusy() from None
        verify()
        yield verify
        verify()
    finally:
        os.close(fd)


class VerifiedProjectBusy(Exception):
    """The owned registered lock was verified around a nonblocking refusal."""


@contextmanager
def project_mutex(state, reg, *, verified_busy=False):
    """Nonblocking across Local processes; caller rechecks authority under lock."""
    import fcntl

    lock = state / LOCK_FILE
    fd = os.open(lock, os.O_RDONLY | _NOFOLLOW)
    try:
        if _mutex_identity(fd, lock) != reg["mutex_identity"]:
            raise ValueError(UNAVAILABLE)
        # BlockingIOError is distinct from invalid state and must not retry.
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not verified_busy:
                raise
            if _mutex_identity(fd, lock) != reg["mutex_identity"]:
                raise ValueError(UNAVAILABLE) from None
            raise VerifiedProjectBusy() from None
        if _mutex_identity(fd, lock) != reg["mutex_identity"]:
            raise ValueError(UNAVAILABLE)
        yield
    finally:
        os.close(fd)


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


Project = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
PathArg = Annotated[str, Field(min_length=1, max_length=512)]
Digest = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]+$")]
PlanId = Annotated[str, Field(min_length=1, max_length=96, pattern=r"^[A-Za-z0-9_-]+$")]
Kind = Literal["patch", "mkdir", "create"]
Fragment = Annotated[str, Field(max_length=4096)]
Line = Annotated[int, Field(ge=1, le=8192)]
Count = Annotated[int, Field(ge=1, le=8)]
Index = Annotated[int, Field(ge=0, le=3)]


def _safe_relpath(path):
    if (path.startswith(("~", "/")) or "\\" in path or len(path.encode("utf-8")) > 512
            or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in path)
            or len(path.split("/")) > 32 or any(p in ("", ".", "..") for p in path.split("/"))):
        raise ValueError("Invalid trial path")


def _text_size(value):
    if "\x00" in value:
        raise ValueError("Invalid trial text")
    return len(value.encode("utf-8"))


class Edit(Strict):
    old_text: Annotated[str, Field(min_length=1, max_length=4096)]
    new_text: Fragment
    expected_matches: Count = 1
    start_line: Line | None = None
    end_line: Line | None = None

    @model_validator(mode="after")
    def limits(self) -> Self:
        if any(_text_size(s) > 4096 or s.count("\n") + (not s.endswith("\n")) > 40
               for s in (self.old_text, self.new_text)):
            raise ValueError("Invalid trial text")
        has_range = self.model_fields_set & {"start_line", "end_line"}
        if has_range and (self.start_line is None or self.end_line is None or self.end_line < self.start_line):
            raise ValueError("Invalid trial line range")
        return self


class Change(Strict):
    # Flat advertised schema, no discriminated-union oneOf. Raw validation
    # enforces the exact allowed key set for each kind.
    kind: Kind
    path: PathArg
    expected_sha256: Digest | None = None
    edits: Annotated[list[Edit], Field(min_length=1, max_length=8)] | None = None
    content: Annotated[str, Field(max_length=24576)] | None = None

    @model_validator(mode="after")
    def limits(self) -> Self:
        _safe_relpath(self.path)
        keys = self.model_fields_set - {"kind", "path"}
        if self.kind == "patch" and keys == {"expected_sha256", "edits"} and self.expected_sha256 and self.edits:
            return self
        if self.kind == "mkdir" and not keys:
            return self
        if self.kind == "create" and keys == {"content"} and self.content is not None \
                and _text_size(self.content) <= 24576:
            return self
        raise ValueError("Invalid trial change")


Changes = Annotated[list[Change], Field(min_length=1, max_length=4)]


class Prepare(Strict):
    project: Project
    changes: Changes

    @model_validator(mode="after")
    def limits(self) -> Self:
        fragments = [s for c in self.changes for e in (c.edits or ()) for s in (e.old_text, e.new_text)]
        contents = [c.content for c in self.changes if c.content is not None]
        if len(fragments) > 32 or sum(map(_text_size, fragments + contents)) > 24576:
            raise ValueError("Invalid trial budget")
        return self


class Inspect(Strict):
    project: Project
    plan_id: PlanId


class Apply(Inspect):
    index: Index
    kind: Kind
    path: PathArg
    step_sha256: Digest

    @model_validator(mode="after")
    def limits(self) -> Self:
        _safe_relpath(self.path)
        return self


def register_tools(mcp, projects, state, pool, *, b1_offline=False,b2_offline=False,c1_offline=False,d_offline=False):
    from .local_edit_service import inspect, prepare, rejected
    if b1_offline:
        from .local_edit_b1 import apply as operation, inspect, prepare
    elif b2_offline:
        from .local_edit_b2 import apply as operation, inspect, prepare

    elif c1_offline:
        from .local_edit_c1 import apply as operation, inspect, prepare
    elif d_offline:
        from .local_edit_d import apply as operation, inspect, prepare

    scoped = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
    mutating = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)
    reading = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

    def inert(project, *, may_change):
        reg = projects.edit_trial_registration()
        if project != reg["project"]:
            return {"status": "unavailable", "reason": "project_not_registered"}
        if may_change:
            try:
                with project_mutex(state, reg):
                    projects.edit_trial_registration()
            except BlockingIOError:
                return {"status": "unavailable", "reason": "edit_trial_busy"}
            except (OSError, ValueError, RuntimeError):
                return {"status": "unavailable", "reason": "registration_unavailable"}
        return {"status": "unavailable", "reason": "edit_trial_disabled"}

    @mcp.tool(annotations=scoped)
    async def prepare_project_changes(project: Project, changes: Changes) -> dict[str, Any]:
        """Preview exact changes and save one private draft. Never edits project files."""
        try:
            return await pool.run(prepare, projects, state, project, Prepare(project=project, changes=changes))
        except Boundary:
            return rejected("edit_trial_busy")

    if b1_offline or b2_offline or c1_offline or d_offline:
        @mcp.tool(annotations=mutating,description=(
            "Forge offline: submit one reviewed next step; stop on refusal or uncertainty."
            if d_offline else "C1 local synthetic fixture: submit only the next explicitly reviewed new object."
            if c1_offline else "B2 local synthetic fixture: submit only the next explicitly reviewed existing-file patch."
            if b2_offline else None))
        async def apply_project_change(project: Project, plan_id: PlanId, index: Index, kind: Kind,
                                       path: PathArg, step_sha256: Digest) -> dict[str, Any]:
            """B1 local synthetic fixture: submit the only reviewed existing-file patch once."""
            try:
                return await pool.run(operation, projects, state, Apply(
                    project=project,plan_id=plan_id,index=index,kind=kind,path=path,step_sha256=step_sha256))
            except Boundary:
                return rejected("edit_trial_busy")
    else:
        @mcp.tool(annotations=mutating)
        def apply_project_change(project: Project, plan_id: PlanId, index: Index, kind: Kind,
                                 path: PathArg, step_sha256: Digest) -> dict[str, str]:
            """Commit exactly one next step; disabled in A2 (cannot change any file)."""
            return inert(project, may_change=True)

    @mcp.tool(annotations=reading)
    async def inspect_project_changes(project: Project, plan_id: PlanId) -> dict[str, Any]:
        """Observe one private draft and current digests. Never advances or renews a draft."""
        try:
            return await pool.run(inspect, projects, state, project, plan_id)
        except Boundary:
            return rejected("edit_trial_busy")

    for name, model in (
        ("prepare_project_changes", Prepare), ("apply_project_change", Apply), ("inspect_project_changes", Inspect),
    ):
        strict_local_arguments(mcp, name, model)

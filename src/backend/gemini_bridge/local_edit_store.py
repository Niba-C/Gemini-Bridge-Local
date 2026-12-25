"""Private A2 immutable draft records: one slot per registration, no write authority."""
from __future__ import annotations

from base64 import b64encode, b64decode
from contextlib import contextmanager
import ctypes
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic_ns
from uuid import UUID, uuid4

from .local_edit_plan import DraftFailure, digest, exact_json, MAX_FILE
from .local_edit_security import POLICY, RECORD_VERSION, _private_ok_acl, require_committed_key, stable_key

DIRECTORY = "edit-trial-drafts"
MAX_DRAFTS = 100
MAX_TOTAL = 64 * 1024 * 1024
MAX_RECORD = 2 * 1024 * 1024
_SECONDS = 1_000_000_000
LIFETIME = 600
_NAMES = re.compile(r"draft-[0-9a-f]{32}\.json")
_PLAN_ID = re.compile(r"[0-9a-f]{48}")
_HEX = re.compile(r"[0-9a-f]{64}")
_OPEN_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
_OPEN_RO = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY


def boot_generation():
    """Return a same-boot generation, never a wall-clock fallback."""
    try:
        if sys.platform.startswith("linux"):
            with Path("/proc/sys/kernel/random/boot_id").open("rb") as stream:
                value = stream.read(64)
        elif sys.platform == "darwin":
            # Apple XNU bsd/kern/kern_sysctl.c registers kern.bootsessionuuid.
            fn = ctypes.CDLL(None, use_errno=True).sysctlbyname
            fn.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                           ctypes.c_void_p, ctypes.c_size_t)
            fn.restype = ctypes.c_int
            buf = ctypes.create_string_buffer(64)
            size = ctypes.c_size_t(len(buf))
            if fn(b"kern.bootsessionuuid", buf, ctypes.byref(size), None, 0) or not 0 < size.value <= len(buf):
                return None
            value = buf.value
        else:
            return None
        generation = UUID(value.strip().decode("ascii"))
        return generation.hex if generation.int else None
    except (AttributeError, OSError, ValueError):
        return None


def new_clock():
    boot, now = boot_generation(), monotonic_ns()
    if boot is None or now < 0:
        raise DraftFailure("clock_unavailable")
    return {"boot": boot, "born_ns": now, "expires_ns": now + LIFETIME * _SECONDS}


def clock_state(clock):
    boot, now = boot_generation(), monotonic_ns()
    if boot is None or boot != clock["boot"] or now < clock["born_ns"]:
        return "clock_unavailable", 0
    remaining = clock["expires_ns"] - now
    if remaining <= 0:
        return "expired", 0
    return "draft", (remaining + _SECONDS - 1) // _SECONDS


def _identity(info):
    return [info.st_dev, info.st_ino]


def _private_dir(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


def _private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= MAX_RECORD)


def _stamp(info):
    return (_identity(info), info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Store:
    """Never instantiate/create this scope in normal Local modes."""

    def __init__(self, state, binding):
        self.state = state
        self.bound = binding
        self.leaf = "draft-" + binding["registration"]["generation"] + ".json"
        if _NAMES.fullmatch(self.leaf) is None:
            raise DraftFailure("state_unavailable")
        self._key = self._pinned_key()

    def _pinned_key(self):
        return require_committed_key(self.state, self.bound["state_identity"],
                                     self.bound["installation"], self.bound["proof_key_v2"])

    @property
    def observation_key(self):
        return self._key[0]

    def verify_key(self):
        if not stable_key(self._key, self._pinned_key()):
            raise DraftFailure("state_unavailable")

    def _record_mac(self, record):
        return hmac.new(self.observation_key, b"a2 private record v2\0"+exact_json(record),"sha256").hexdigest()

    def _prove(self, sfd, dfd=None):
        fst = os.fstat(sfd)
        lst = self.state.lstat()
        if (not _private_dir(fst) or not _private_dir(lst)
                or _identity(fst) != self.bound["state_identity"] or _identity(lst) != _identity(fst)):
            raise DraftFailure("state_unavailable")
        if dfd is not None:
            here = os.fstat(dfd)
            there = os.stat(DIRECTORY, dir_fd=sfd, follow_symlinks=False)
            if not _private_dir(here) or not _private_dir(there) or _identity(here) != _identity(there):
                raise DraftFailure("state_unavailable")
            _private_ok_acl(dfd)

    @contextmanager
    def _opened(self, *, create=False):
        sfd = os.open(self.state, _OPEN_DIR)
        dfd = None
        try:
            self._prove(sfd)
            try:
                dfd = os.open(DIRECTORY, _OPEN_DIR, dir_fd=sfd)
            except FileNotFoundError:
                if create:
                    os.mkdir(DIRECTORY, 0o700, dir_fd=sfd)
                    dfd = os.open(DIRECTORY, _OPEN_DIR, dir_fd=sfd)
                    os.fsync(sfd)
            self._prove(sfd, dfd)
            yield sfd, dfd
            self._prove(sfd, dfd)
        finally:
            if dfd is not None:
                os.close(dfd)
            os.close(sfd)

    def available(self):
        with self._opened() as (_, fd):
            if fd is None:
                return
            try:
                os.stat(self.leaf, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise DraftFailure("draft_exists")

    def _room(self, fd, incoming):
        count, size = 0, 0
        with os.scandir(fd) as entries:
            for e in entries:
                if _NAMES.fullmatch(e.name) is None:
                    # An interrupted private publish needs owner review, not cleanup.
                    raise DraftFailure("state_unavailable")
                if not _private_file(info := e.stat(follow_symlinks=False)):
                    raise DraftFailure("state_unavailable")
                count += 1
                size += info.st_size
                if count >= MAX_DRAFTS or size + incoming > MAX_TOTAL:
                    raise DraftFailure("draft_capacity")
        if size + incoming > MAX_TOTAL:
            raise DraftFailure("draft_capacity")

    def publish(self, plan_id, clock, items, verify):
        """Caller holds the trial project mutex and has projected the complete response."""
        outline = []
        for metadata, after in items:
            outline.append({**metadata,
                            "after_bytes": b64encode(after).decode("ascii") if after is not None else None})
        with self._opened(create=True) as (sfd, fd):
            record = {"format": RECORD_VERSION, "policy": POLICY, "plan_id": plan_id, "binding": self.bound,
                      "store_identity": _identity(os.fstat(fd)), "clock": clock, "items": outline}
            encoded = exact_json({"record_mac": self._record_mac(record), "record": record})
            if len(encoded) > MAX_RECORD:
                raise DraftFailure("draft_capacity")
            self._room(fd, len(encoded))
            temp = ".pending-" + uuid4().hex
            created = False
            try:
                pending = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                created = True
                with os.fdopen(pending, "wb") as stream:
                    _private_ok_acl(stream.fileno())
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                    pending_stamp = _stamp(os.fstat(stream.fileno()))
                    if not _private_file(os.fstat(stream.fileno())):
                        raise DraftFailure("state_unavailable")
                self._prove(sfd, fd)
                verify()
                self._prove(sfd, fd)
                if pending_stamp != _stamp(os.stat(temp, dir_fd=fd, follow_symlinks=False)):
                    raise DraftFailure("state_unavailable")
                # Atomic exclusive publication of the complete *private* draft.
                # No operation touches a project pathname.
                try:
                    os.link(temp, self.leaf, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    raise DraftFailure("draft_exists") from None
            finally:
                if created:
                    os.unlink(temp, dir_fd=fd)
            after_publish = os.stat(self.leaf, dir_fd=fd, follow_symlinks=False)
            if _identity(after_publish) != pending_stamp[0] or not _private_file(after_publish):
                raise DraftFailure("state_unavailable")
            os.fsync(fd)
        # Read the exact private published record before returning a draft ID.
        if self.read(plan_id) != record:
            raise DraftFailure("state_unavailable")

    def read(self, plan_id):
        self.verify_key()
        if _PLAN_ID.fullmatch(plan_id) is None:
            raise DraftFailure("draft_not_found")
        with self._opened() as (_, fd):
            if fd is None:
                raise DraftFailure("draft_not_found")
            store_identity = _identity(os.fstat(fd))
            try:
                source = os.open(self.leaf, _OPEN_RO, dir_fd=fd)
            except FileNotFoundError:
                raise DraftFailure("draft_not_found") from None
            with os.fdopen(source, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not _private_file(info):
                    raise DraftFailure("state_unavailable")
                _private_ok_acl(stream.fileno())
                data = stream.read(MAX_RECORD + 1)
                if (len(data) != info.st_size or _stamp(info) != _stamp(os.fstat(stream.fileno()))
                        or _stamp(info) != _stamp(os.stat(self.leaf, dir_fd=fd, follow_symlinks=False))):
                    raise DraftFailure("state_unavailable")
        try:
            out = json.loads(data.decode("ascii"), object_pairs_hook=_unique)
            record = out["record"]
            if (set(out) != {"record_mac", "record"} or not _digest(out["record_mac"])
                    or not hmac.compare_digest(out["record_mac"], self._record_mac(record))
                    or not _valid_record(record, self.bound, store_identity)):
                raise ValueError
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
            raise DraftFailure("state_unavailable") from None
        self.verify_key()
        if not hmac.compare_digest(record["plan_id"], plan_id):
            raise DraftFailure("draft_not_found")
        return record


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError
    return out


def _digest(value):
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def _valid_record(record, binding, store_identity):
    if (type(record) is not dict
            or set(record) != {"format", "policy", "plan_id", "binding", "store_identity", "clock", "items"}
            or type(record["format"]) is not int or record["format"] != RECORD_VERSION or record["policy"]!=POLICY
            or not isinstance(record["plan_id"], str) or _PLAN_ID.fullmatch(record["plan_id"]) is None
            or record["binding"] != binding or record["store_identity"] != store_identity):
        return False
    clock = record["clock"]
    if (type(clock) is not dict or set(clock) != {"boot", "born_ns", "expires_ns"}
            or type(clock["born_ns"]) is not int or type(clock["expires_ns"]) is not int
            or not 0 <= clock["born_ns"] < clock["expires_ns"]
            or clock["expires_ns"] - clock["born_ns"] != LIFETIME * _SECONDS
            or not isinstance(clock["boot"], str) or not re.fullmatch(r"[0-9a-f]{32}", clock["boot"])):
        return False
    items = record["items"]
    if type(items) is not list or not 1 <= len(items) <= 8:
        return False
    allow_nested = bool(binding.get("registration", {}).get("editable"))
    for i, row in enumerate(items):
        if (type(row) is not dict or set(row) != {"index", "kind", "path", "status", "before_sha256",
                "after_sha256", "expected_absent", "observation", "step_sha256", "after_bytes"}
                or type(row["index"]) is not int or row["index"] != i
                or row["kind"] not in ("patch", "mkdir", "create")
                or row["status"] not in ("no_change", "unattempted")
                or not isinstance(row["path"], str) or not 0 < len(row["path"].encode("utf-8")) <= 512
                or type(row["expected_absent"]) is not bool):
            return False
        if not _valid_observation(row, items=items, allow_nested_mkdir=allow_nested):
            return False
        raw = b64decode(row["after_bytes"], validate=True) if row["after_bytes"] is not None else None
        internal = {k: v for k, v in row.items() if k not in ("step_sha256", "after_bytes")}
        if row["kind"] == "patch":
            if row["expected_absent"] or not _digest(row["before_sha256"]):
                return False
        elif not row["expected_absent"] or row["before_sha256"] is not None:
            return False
        if row["kind"] == "mkdir":
            if raw is not None or row["after_sha256"] is not None:
                return False
        elif row["status"] == "no_change":
            if raw is not None:
                return False
        elif raw is None or len(raw) > MAX_FILE or digest(raw) != row["after_sha256"]:
            return False
        if row["status"] == "no_change":
            if (row["kind"] != "patch" or row["step_sha256"] is not None
                    or row["before_sha256"] != row["after_sha256"]):
                return False
        elif row["step_sha256"] != digest(exact_json({"format": RECORD_VERSION, "policy": POLICY, "binding": binding, "item": internal})):
            return False
    return any(row["status"] == "unattempted" for row in items)



def _valid_observation(item, *, items=None, allow_nested_mkdir=False):
    row = item["observation"]
    if type(row) is not dict or set(row)!={"parent","chain","leaf","leaf_tag","virtual_parent"}:
        return False
    def vector(v,n):
        return type(v) is list and len(v)==n and all(type(x) is int for x in v)
    virtual=row["virtual_parent"]
    v_depth=0
    if virtual is not None:
        allowed_kinds=("mkdir","create") if allow_nested_mkdir else ("create",)
        if item["kind"] not in allowed_kinds or type(virtual) is not int or not 0<=virtual<item["index"]:
            return False
        if allow_nested_mkdir and items is not None:
            cur_idx=virtual
            cur_path=item["path"]
            seen=set()
            while cur_idx is not None:
                if cur_idx in seen or type(cur_idx) is not int or not 0<=cur_idx<item["index"]:
                    return False
                seen.add(cur_idx)
                parent_row=items[cur_idx]
                if parent_row["kind"]!="mkdir" or "/" not in cur_path or cur_path.rsplit("/",1)[0]!=parent_row["path"]:
                    return False
                v_depth+=1
                cur_path=parent_row["path"]
                cur_idx=parent_row["observation"]["virtual_parent"]
        else:
            v_depth=1
    chain=row["chain"]
    expected_count=len(item["path"].split("/"))-v_depth
    if type(chain) is not list or not 1<=len(chain)==expected_count<=32:
        return False
    roles=["root_parent"] if len(chain)==1 else ["root"]+["ancestor"]*(len(chain)-2)+["direct_parent"]
    for node, role in zip(chain,roles):
        if (type(node) is not dict or set(node)!={"role","fact","tag"} or node["role"]!=role
                or not vector(node["fact"],6) or not _digest(node["tag"])):
            return False
    if row["parent"]!=chain[-1]["fact"]:
        return False
    if item["kind"]=="patch":
        return vector(row["leaf"],10) and _digest(row["leaf_tag"])
    return row["leaf"] is None and row["leaf_tag"] is None

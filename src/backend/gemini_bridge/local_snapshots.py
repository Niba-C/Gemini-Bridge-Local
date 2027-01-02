"""Single-operation journal. Only files explicitly named by a validated plan are hashed."""
from __future__ import annotations

from contextlib import contextmanager, suppress
from dataclasses import dataclass
import difflib
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import time

from . import local_host_policy as storage
from .local_agent_state import BridgeError, SNAP_ID, client_session, locked, require_active, require_private
from .local_workspaces import ResolvedPath, resolve_workspace_path, registry
from .platform_files import (open_dir_nofollow, open_project_file_read, write_project_bytes_atomic,
                             verify_dir_fd_unchanged)

MAX_FILE_BYTES = 20 << 20
MAX_BLOB_BYTES = 500 << 20
MAX_RECORDS = 200
TRASH_MAX_AGE = 30 * 86400
HASH = re.compile(r"[a-f0-9]{64}")


@dataclass
class Change:
    target: ResolvedPath
    data: bytes | None = None  # None means removal unless a source or directory action is given.
    mode: int | None = None
    move_from: ResolvedPath | None = None
    copy_from: ResolvedPath | None = None
    expected: str | None | type(Ellipsis) = ...  # None = must be absent.
    directory: str | None = None  # "create" or "delete"
    member: bool = False          # Parent directory will be moved to Trash as a unit.
    metadata_only: bool = False
    expected_tree: list | None = None
    expected_empty: tuple[int,int] | None = None
    directory_bytes: int = 0      # Counted during validation, including metadata-only trees.


def _index(state):
    path = state / "snapshots/index.json"
    if require_private(path).st_size > 32 << 20:
        raise BridgeError("invalid_snapshot_index")
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, list):
        raise BridgeError("invalid_snapshot_index")
    return rows


def _record_path(state, ident):
    if not SNAP_ID.fullmatch(ident):
        raise BridgeError("unknown_snapshot")
    return state / "snapshots/records" / (ident + ".json")


def _blob_path(state, digest):
    if not HASH.fullmatch(digest):
        raise BridgeError("invalid_blob")
    return state / "snapshots/blobs" / digest[:2] / digest


def _read_blob(state, digest):
    path = _blob_path(state, digest)
    require_private(path.parent, stat.S_ISDIR, 0o700)
    if require_private(path).st_size > MAX_FILE_BYTES:
        raise BridgeError("invalid_blob")
    data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise BridgeError("corrupt_snapshot_blob")
    return data


def _put_blob(state, digest, data):
    path = _blob_path(state, digest)
    storage.ensure_dir(path.parent)
    if os.path.lexists(path):
        _read_blob(state, digest)
    else:
        storage.atomic(path, data)


def _public(row):
    return {k: v for k, v in row.items() if k != "_refs"}


def _usage(rows):
    blobs = {}
    for row in rows:
        blobs.update(row["_refs"])
    trash = sum(row.get("trash_bytes", 0) for row in rows)
    content = sum(blobs.values())
    return dict(records=len(rows), max_records=MAX_RECORDS, blob_bytes=content,
                trash_bytes=trash, total_bytes=content + trash, trash_max_age_seconds=TRASH_MAX_AGE,
                max_blob_bytes=MAX_BLOB_BYTES, max_file_bytes=MAX_FILE_BYTES)


def list_snapshots(state, limit=30, workspace=None):
    with locked(state, "snapshots.lock", shared=True):
        rows = _index(state)
        items = [_public(r) for r in rows if not workspace or workspace in r["workspaces"]]
        return dict(snapshots=items[:limit], quota=_usage(rows))


def _load_record(state, ident):
    try:
        record = storage.read(_record_path(state, ident), 32 << 20)
    except FileNotFoundError:
        raise BridgeError("unknown_snapshot") from None
    if record["snapshot_id"] != ident:
        raise BridgeError("invalid_snapshot")
    return record


def show(state, ident):
    with locked(state, "snapshots.lock", shared=True):
        return _load_record(state, ident)


def _private_trash(state):
    folder = state / "snapshots/trash"
    require_private(folder.parent, stat.S_ISDIR, 0o700)
    require_private(folder, stat.S_ISDIR, 0o700)
    return folder


def _expire_trash(state, slots):
    """GC only committed private slots, never a workspace path or a system Trash item."""
    if not slots:
        return 0
    removed = 0
    with suppress(OSError, BridgeError):
        folder = _private_trash(state)
        fd = open_dir_nofollow(state, "snapshots/trash")
        try:
            for ident in slots:
                if not SNAP_ID.fullmatch(ident):
                    continue
                with suppress(OSError, BridgeError):
                    require_private(folder / ident, stat.S_ISDIR, 0o700)
                    verify_dir_fd_unchanged(state, "snapshots/trash", fd)
                    shutil.rmtree(ident, dir_fd=fd)
                    removed += 1
        finally:
            os.close(fd)
    return removed


def _publish(state, rows, *, sweep=False):
    refs = {}
    keep = []
    expired_trash = set()
    cutoff = time.time() - TRASH_MAX_AGE
    size = 0
    for row in rows:
        if "trash_bytes" in row and row["created_at"] < cutoff:
            expired_trash.add(row["snapshot_id"])
            row = row.copy()
            row.pop("trash_bytes")
        added = {key: n for key, n in row["_refs"].items() if key not in refs}
        cost = sum(added.values()) + row.get("trash_bytes", 0)
        if len(keep) >= MAX_RECORDS or size + cost > MAX_BLOB_BYTES:
            break
        keep.append(row)
        refs.update(added)
        size += cost
    if rows and not keep:
        raise BridgeError("snapshot_quota_exceeded")
    expired = rows[len(keep):]
    expired_trash.update(row["snapshot_id"] for row in expired if "trash_bytes" in row)
    dead = {key for r in expired for key in r["_refs"] if key not in refs}
    if sweep:
        dead.update(p.name for p in (state / "snapshots/blobs").glob("*/*")
                    if HASH.fullmatch(p.name) and p.name not in refs)
        # Retry interrupted cleanup without touching pending recovery journals.
        retained = {r["snapshot_id"]: r for r in keep}
        for slot in _private_trash(state).iterdir():
            if not SNAP_ID.fullmatch(slot.name):
                continue
            if slot.name in retained:
                if retained[slot.name]["created_at"] < cutoff:
                    expired_trash.add(slot.name)
            elif slot.lstat().st_mtime < cutoff and not _record_path(state, slot.name).exists():
                expired_trash.add(slot.name)
    storage.save(state / "snapshots/index.json", keep)
    # The new index is authoritative. Removal of old private data is retryable by gc.
    for row in expired:
        with suppress(OSError):
            _record_path(state, row["snapshot_id"]).unlink(missing_ok=True)
    for key in dead:
        with suppress(OSError):
            _blob_path(state, key).unlink(missing_ok=True)
    return dict(quota=_usage(keep), expired=len(expired), removed_blobs=len(dead),
                removed_trash=_expire_trash(state, expired_trash))


def gc(state):
    with locked(state, "snapshots.lock"):
        return _publish(state, _index(state), sweep=True)


def _side(data, mode, *, size=None, digest=None, directory=False):
    exists = mode is not None
    if data is not None:
        size, digest = len(data), sha256(data).hexdigest()
    stored = exists and not directory and size <= MAX_FILE_BYTES
    return dict(exists=exists, sha256=digest, size=size or 0, mode=mode, blob_stored=stored,
                blob_reason="exceeds_max_file_size" if exists and not directory and not stored else None)


def _current(resolved, *, capture=False):
    path = resolved.path
    try:
        st = path.lstat()
    except FileNotFoundError:
        return _side(None, None), None
    mode = stat.S_IMODE(st.st_mode) & 0o777
    if stat.S_ISDIR(st.st_mode):
        return _side(None, mode, directory=True), None
    with open_project_file_read(resolved.root, resolved.rel_path) as (stream, _, info):
        if info.st_nlink != 1 or (st.st_dev, st.st_ino) != (info.st_dev, info.st_ino):
            raise BridgeError("file_changed")
        if capture and info.st_size <= MAX_FILE_BYTES:
            data = stream.read(MAX_FILE_BYTES + 1)
            if len(data) != info.st_size:
                raise BridgeError("file_changed")
            return _side(data, mode), data
        digest = sha256()
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
        return _side(None, mode, size=info.st_size, digest=digest.hexdigest()), None


def _fresh(state, resolved, *, missing=True):
    new = resolve_workspace_path(state, resolved.path, workspace=resolved.workspace,
                                 need_write=True, allow_missing=missing)
    if new != resolved:
        raise BridgeError("workspace_changed")
    return new


def _check_move(state, src, target, *, virtual=None, planned=None, checking_history=False):
    same = checking_history and target.path == src.path
    if not same and target.path.is_relative_to(src.path):
        raise BridgeError("invalid_move_destination")
    if any(Path(r["root"]).is_relative_to(src.path) for r in registry(state)["workspaces"].values()):
        raise BridgeError("protected_workspace_root")
    parent = target.path.parent
    while not parent.exists():
        parent = parent.parent
    if src.path.stat().st_dev != parent.stat().st_dev:
        raise BridgeError("cross_device_move")
    def fail(exc):
        raise exc
    members = {}
    for base, folders, files in os.walk(src.path, onerror=fail):
        folders.sort()
        for name in folders + sorted(files):
            child = Path(base)/name
            if child.is_symlink():
                raise BridgeError("unsafe_symlink")
            item = resolve_workspace_path(state, child, workspace=src.workspace, need_write=True)
            st = child.lstat()
            members[str(child.relative_to(src.path))] = (stat.S_IMODE(st.st_mode) & 0o777,
                                                          _current(item)[0]["sha256"])
            resolve_workspace_path(state, target.path/child.relative_to(src.path),
                                   workspace=target.workspace, need_write=True, allow_missing=True)
    # During a range preview, project later journaled edits back onto the
    # directory before comparing its fingerprint at the time of the rename.
    for path, entry in (virtual or {}).items():
        child = Path(path)
        if child == src.path or not child.is_relative_to(src.path):
            continue
        rel = str(child.relative_to(src.path))
        if entry["before_exists"]:
            members[rel] = (entry["before_mode"],entry["before_sha256"])
        else:
            members.pop(rel,None)
    st = src.path.lstat()
    def fingerprint():
        digest = sha256(json.dumps(members,sort_keys=True).encode()).hexdigest()
        return [*storage.path_identity(src.path, st), stat.S_IMODE(st.st_mode), digest]
    if planned is None:
        return fingerprint()
    initial = fingerprint()
    # Compute the exact tree that should exist at the point of rename. This
    # permits earlier child edits in the same transaction but no outside edits.
    for entry in planned:
        child = Path(entry["path"])
        if child == src.path or not child.is_relative_to(src.path):
            continue
        rel = str(child.relative_to(src.path))
        if entry["after_exists"]:
            members[rel] = (entry["after_mode"],entry["after_sha256"])
        else:
            members.pop(rel,None)
    return initial, fingerprint()


def _prepare(state, changes):
    entries, blobs, seen, warnings = [], {}, set(), set()
    roots = [Path(row["root"]) for row in registry(state)["workspaces"].values()]
    for change in changes:
        target = _fresh(state, change.target)
        src = change.move_from or change.copy_from
        if src:
            _fresh(state, src, missing=False)
            if target.path.exists():
                raise BridgeError("destination_exists")
        for item in (target, change.move_from):
            if not item:
                continue
            key = str(item.path).casefold()
            if key in seen:
                raise BridgeError("duplicate_change", path=item.rel_path)
            if item.path == item.root or (change.directory == "delete" and
                    any(root.is_relative_to(item.path) for root in roots)):
                raise BridgeError("protected_workspace_root")
            seen.add(key)
        old = change.move_from or target
        if old.path.exists() and old.path.is_dir() != bool(change.directory):
            raise BridgeError("file_type_changed")
        before, raw = _current(old, capture=True)
        if change.expected is not ... and change.expected != before["sha256"]:
            raise BridgeError("sha256_mismatch", path=old.rel_path, current_sha256=before["sha256"], size_bytes=before["size"])
        if before["blob_stored"]:
            blobs[before["sha256"]] = raw
        mode = change.mode if change.mode is not None else before["mode"]
        if change.directory == "move":
            initial, fingerprint = _check_move(state,old,target,planned=entries)
            if change.expected_tree and initial != change.expected_tree:
                raise BridgeError("rollback_conflict", conflicts=[str(old.path)])
            after = before.copy()
        elif change.directory:
            after = _side(None, (mode if mode is not None else 0o700)
                          if change.directory == "create" else None, directory=True)
        elif change.data is not None:
            after = _side(change.data, mode if mode is not None else 0o600)
            if after["blob_stored"]:
                blobs[after["sha256"]] = change.data
        elif change.move_from:
            after = before.copy()
        elif change.copy_from:
            after, data = _current(src, capture=True)
            if after["blob_stored"]:
                blobs[after["sha256"]] = data
                change.data, change.mode = data, after["mode"]
        else:
            after = _side(None, None)
        if change.metadata_only:
            warnings.add("directory_metadata_only")
        for side in (before, after):
            if side["blob_reason"]:
                warnings.add(side["blob_reason"])
        action = ("moved" if change.move_from else "deleted" if not after["exists"] else
                  "modified" if before["exists"] else "created")
        entry = dict(action=action, path=str(target.path), rel_path=target.rel_path,
                     workspace=target.workspace, generation=target.generation, root_identity=target.root_identity,
                     directory=bool(change.directory), metadata_only=change.metadata_only,
                     moved_from=str(old.path) if change.move_from else None)
        if change.directory == "move":
            entry["tree_fingerprint"] = fingerprint
        if change.move_from:
            entry.update(source_workspace=old.workspace, source_generation=old.generation,
                         source_root_identity=old.root_identity)
        for label, side in (("before", before), ("after", after)):
            entry.update({f"{label}_{k}": v for k, v in side.items()})
        entries.append(entry)
    if sum(map(len, blobs.values())) > MAX_BLOB_BYTES:
        raise BridgeError("snapshot_quota_exceeded")
    return entries, blobs, sorted(warnings)


def _mkdirs(resolved, extra, created):
    """Create only the missing components below a pinned, non-symlink parent."""
    fd = open_dir_nofollow(resolved.root)
    current = resolved.root
    try:
        for part in extra.relative_to(resolved.root).parts:
            current /= part
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
                created.append(current)
            except FileExistsError:
                pass
            sub = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = sub
    finally:
        os.close(fd)


def _system_trash(path):
    home = Path.home()
    trash = home / ".Trash"
    if home.stat().st_dev != path.stat().st_dev:
        volume = path.parent
        while volume.parent != volume and volume.parent.stat().st_dev == volume.stat().st_dev:
            volume = volume.parent
        trash = volume / ".Trashes" / str(os.getuid())
        try:
            parent = trash.parent.lstat()
        except FileNotFoundError:
            raise OSError(errno.EXDEV, "No volume Trash") from None
        if not stat.S_ISDIR(parent.st_mode):
            raise BridgeError("trash_unavailable")
    if trash.is_relative_to(path):
        raise BridgeError("trash_unavailable")
    trash.mkdir(mode=0o700, exist_ok=True)
    info = trash.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise BridgeError("trash_unavailable")
    return trash


def _trash(state, resolved, ident):
    """Move by rename only. If neither destination works the source remains intact."""
    path = resolved.path
    parent = path.parent.relative_to(resolved.root)
    fd = open_dir_nofollow(resolved.root, parent)
    try:
        verify_dir_fd_unchanged(resolved.root, parent, fd)
        name = secrets.token_hex(12) + "-" + path.name.encode()[:210].decode(errors="ignore")
        try:
            dest = _system_trash(path) / name
            if os.path.lexists(dest):
                raise BridgeError("trash_collision")
            os.rename(path.name, dest, src_dir_fd=fd)
            return dict(trashed_path=str(dest))
        except OSError as exc:
            if not isinstance(exc, PermissionError) and exc.errno not in (errno.EPERM, errno.EACCES, errno.EXDEV):
                raise
        # LaunchAgents may have no TCC access to ~/.Trash, even to stat it.
        # The original file's permissions, extended attributes and inode survive.
        slot = _private_trash(state) / ident
        slot.mkdir(mode=0o700, exist_ok=True)
        require_private(slot, stat.S_ISDIR, 0o700)
        out = open_dir_nofollow(state, slot.relative_to(state))
        try:
            if os.path.lexists(slot / name):
                raise BridgeError("trash_collision")
            verify_dir_fd_unchanged(resolved.root, parent, fd)
            verify_dir_fd_unchanged(state, slot.relative_to(state), out)
            try:
                os.rename(path.name, name, src_dir_fd=fd, dst_dir_fd=out)
            except OSError as exc:
                # A second EXDEV cannot be solved by copy-and-unlink safely.
                raise BridgeError("trash_unavailable", errno=exc.errno) from exc
        finally:
            os.close(out)
        return dict(trashed_path=str(slot / name), trash_fallback="bridge_trash")
    finally:
        os.close(fd)


def _write(target, data, mode, expected):
    write_project_bytes_atomic(target.root, target.rel_path, data, mode=mode,
                               overwrite=expected is not None, expected_sha256=expected)


def _check_empty(path, change):
    """Only remove the same directory, after all planned children have left."""
    if change.expected_empty is None:
        return
    try:
        info = path.lstat()
        if (stat.S_ISDIR(info.st_mode) and (info.st_dev,info.st_ino) == change.expected_empty
                and not any(path.iterdir())):
            return
    except OSError:
        pass
    raise BridgeError("rollback_conflict",conflicts=[str(change.target.path)])


def _execute(state, change, entry, created, ident):
    target = _fresh(state, change.target)
    src = change.move_from or target
    if change.member:
        return
    _fresh(state, src)
    if change.directory == "create":
        _mkdirs(target, target.path, created)
        if change.mode is not None:
            target.path.chmod(change.mode)
        return
    if not entry["after_exists"]:
        if entry["before_exists"]:
            if _current(target)[0]["sha256"] != entry["before_sha256"]:
                raise BridgeError("file_changed")
            _check_empty(target.path,change)
            entry.update(_trash(state, target, ident))
        return
    _mkdirs(target, target.path.parent, created)
    if change.move_from and change.data is None:
        if change.directory == "move":
            # Earlier changes in this transaction may have restored descendants.
            if entry["tree_fingerprint"] != _check_move(state,src,target):
                raise BridgeError("rollback_conflict",conflicts=[str(src.path)])
        if _current(src)[0]["sha256"] != entry["before_sha256"] or os.path.lexists(target.path):
            raise BridgeError("file_changed")
        try:
            os.rename(src.path, target.path)
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                raise BridgeError("cross_device_move") from None
            raise
    elif change.copy_from and change.data is None:
        # A large copy is streamed to a fresh sibling. It never enters the blob store.
        tmp = target.path.with_name(".gb-copy-" + secrets.token_hex(12))
        try:
            with open_project_file_read(change.copy_from.root, change.copy_from.rel_path) as (source, _, _):
                with tmp.open("xb") as stream:
                    shutil.copyfileobj(source, stream, 1 << 20)
            tmp.chmod(entry["after_mode"])
            with tmp.open("rb") as stream:
                import hashlib
                if hashlib.file_digest(stream, "sha256").hexdigest() != entry["after_sha256"]:
                    raise BridgeError("file_changed")
            os.link(tmp, target.path)
        finally:
            tmp.unlink(missing_ok=True)
    else:
        _write(target, change.data, entry["after_mode"], None if change.move_from else entry["before_sha256"])
        if change.move_from:
            try:
                if _current(src)[0]["sha256"] != entry["before_sha256"]:
                    raise BridgeError("file_changed")
                entry.update(_trash(state, src, ident))
            except BaseException:
                _trash(state, target, ident)
                raise


def _compensate(state, change, entry, blobs, ident):
    target = change.target
    if change.member or change.directory == "create":
        return
    if entry.get("trashed_path"):
        # This is compensation for an already applied change, not a new
        # authorization. Check identity even if TTL expired during commit.
        original = change.move_from or target
        current = resolve_workspace_path(state, original.path, workspace=original.workspace,
                                         allow_missing=True)
        if (current.generation != original.generation or current.root_identity != original.root_identity
                or current.path != original.path or current.root != original.root):
            raise BridgeError("workspace_changed")
        if os.path.lexists(original.path):
            raise BridgeError("file_changed")
        source = Path(entry["trashed_path"])
        parent = original.path.parent.relative_to(original.root)
        fd = open_dir_nofollow(original.root, parent)
        try:
            verify_dir_fd_unchanged(original.root, parent, fd)
            if entry.get("trash_fallback") == "bridge_trash":
                if source.parent != _private_trash(state) / ident:
                    raise BridgeError("invalid_trash_slot")
                require_private(source.parent, stat.S_ISDIR, 0o700)
                slot = open_dir_nofollow(state, source.parent.relative_to(state))
                try:
                    os.rename(source.name, original.path.name, src_dir_fd=slot, dst_dir_fd=fd)
                finally:
                    os.close(slot)
            else:
                os.rename(source, original.path.name, dst_dir_fd=fd)
        finally:
            os.close(fd)
        if not change.move_from:
            return
    if _current(target)[0]["sha256"] != entry["after_sha256"]:
        raise BridgeError("file_changed")
    if change.move_from and change.data is None:
        if change.move_from.path.exists():
            raise BridgeError("file_changed")
        os.rename(target.path, change.move_from.path)
    elif change.move_from or not entry["before_exists"]:
        _trash(state, target, ident)
    else:
        _write(target, blobs[entry["before_sha256"]], entry["before_mode"], entry["after_sha256"])


@contextmanager
def transaction(state):
    """Serialize read/modify/write with owner access changes and snapshot publication."""
    require_active(state)
    with locked(state, "workspaces.lock", shared=True), locked(state, "snapshots.lock"):
        require_active(state)
        yield


def commit(state, tool, changes, *, rollback_of=None, rolled_back_snapshots=None):
    """Caller holds transaction(). Memory validation finishes before journal publication."""
    if not changes:
        raise BridgeError("empty_change")
    entries, blobs, warnings = _prepare(state, changes)
    rows = _index(state)
    ident = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(6)
    workspaces = list(dict.fromkeys(name for e in entries
                                    for name in (e["workspace"], e.get("source_workspace")) if name))
    undoable = not any(e["metadata_only"] or (e["before_blob_reason"] and e["action"] != "moved")
                       for e in entries)
    record = dict(snapshot_id=ident, created_at=time.time(), tool=tool, workspace=workspaces[0],
                  workspaces=workspaces, summary=f"{tool} · {len(entries)} · " + entries[0]["rel_path"],
                  total_blob_bytes=sum(map(len, blobs.values())), rollback_of=rollback_of,
                  client_session_id=client_session.get(), rolled_back_snapshots=rolled_back_snapshots,
                  undoable=undoable, snapshot_warning=", ".join(warnings) or None)
    row = dict(record, paths=[e["rel_path"] for e in entries], _refs={k: len(v) for k, v in blobs.items()})
    record.update(entries=entries)
    path = _record_path(state, ident)
    completed, created = [], []
    try:
        for digest, raw in blobs.items():
            _put_blob(state, digest, raw)
        storage.save(path, dict(record, pending=True))
        for change, entry in zip(changes, entries):
            existing_count = len(created)
            _execute(state, change, entry, created, ident)
            completed.append((change, entry))
            # Also close the gap between the last check and rename. Compensation
            # returns the original directory (including a concurrent new file).
            if change.expected_empty is not None:
                _check_empty(Path(entry["trashed_path"]),change)
            parents = []
            for folder in created[existing_count:]:
                if folder == change.target.path:
                    continue
                info = folder.lstat()
                parents.append(dict(path=str(folder),mode=stat.S_IMODE(info.st_mode),
                                    identity=storage.path_identity(folder, info)))
            if parents:
                entry["created_parents"] = parents
            if entry.get("trash_fallback") == "bridge_trash":
                size = change.directory_bytes if change.directory else entry["before_size"]
                row["trash_bytes"] = row.get("trash_bytes", 0) + size
        # Changes are applied at the current location before a parent moves.
        # Journal their final names so the aggregate inverse is reversible too.
        for move in changes:
            if move.directory != "move":
                continue
            for entry in entries:
                child = Path(entry["path"])
                if child != move.move_from.path and child.is_relative_to(move.move_from.path):
                    final = move.target.path / child.relative_to(move.move_from.path)
                    entry.update(path=str(final),rel_path=str(final.relative_to(move.target.root)))
                    for parent in entry.get("created_parents",[]):
                        folder = Path(parent["path"])
                        if folder.is_relative_to(move.move_from.path):
                            parent["path"] = str(move.target.path/folder.relative_to(move.move_from.path))
        row["paths"] = [entry["rel_path"] for entry in entries]
        storage.save(path, record)
        _publish(state, [row, *rows])
    except BaseException as error:
        try:
            for change, entry in reversed(completed):
                _compensate(state, change, entry, blobs, ident)
            with suppress(OSError, BridgeError):
                (_private_trash(state) / ident).rmdir()
            for folder in reversed(created):
                with suppress(OSError):
                    folder.rmdir()
            path.unlink(missing_ok=True)
            active = {key for r in rows for key in r["_refs"]}
            for digest in blobs.keys() - active:
                _blob_path(state, digest).unlink(missing_ok=True)
        except Exception:
            raise BridgeError("transaction_recovery_required", snapshot_id=ident) from error
        raise
    result = {"workspaces": workspaces,"workspace": workspaces[0],"snapshot_id": ident, "snapshot_warning": record["snapshot_warning"], "undoable": undoable}
    trashed = [e for e in entries if e.get("trashed_path")]
    if trashed:
        first = next((e for e in trashed if e.get("trash_fallback")), trashed[0])
        result["trashed_path"] = first["trashed_path"]
        if first.get("trash_fallback"):
            result["trash_fallback"] = first["trash_fallback"]
    return result


def _selected(entries, paths):
    if paths is None:
        return entries
    wanted = {str(Path(x)) for x in paths}
    found, chosen = set(), []
    for item in entries:
        hits = wanted.intersection({item["path"], item["rel_path"]})
        if hits:
            found.update(hits)
            chosen.append(item)
    if not chosen or wanted-found:
        raise BridgeError("path_not_in_snapshot", missing=sorted(wanted-found))
    return chosen


def snapshot_diff(state, ident, rel_path=None, max_bytes=65536):
    with locked(state, "snapshots.lock", shared=True):
        record = _load_record(state,ident)
        rows, remaining, truncated = [], max(0,min(max_bytes,65536)), False
        for e in _selected(record["entries"], [rel_path] if rel_path else None):
            row = {k:e[k] for k in ("path","rel_path","before_size","after_size","before_sha256","after_sha256")}
            row.update(kind="metadata_only", truncated=False)
            rows.append(row)
            if e["directory"] or e["before_blob_reason"] or e["after_blob_reason"]:
                continue
            raw = [_read_blob(state,e[side+"_sha256"]) if e[side+"_exists"] else b""
                   for side in ("before","after")]
            try:
                if any(b"\0" in data for data in raw):
                    row["kind"]="binary"
                    continue
                a,b = (data.decode("utf-8") for data in raw)
            except UnicodeDecodeError:
                row["kind"]="binary"
                continue
            row.update(kind="text", diff="")
            # Limit the diff workload independently from blob retention.
            budget = 1 << 20
            if len(a)>budget or len(b)>budget:
                truncated = row["truncated"] = True
            lines = difflib.unified_diff(a[:budget].splitlines(keepends=True), b[:budget].splitlines(keepends=True),
                        "a/"+e["rel_path"] if e["before_exists"] else "/dev/null",
                        "b/"+e["rel_path"] if e["after_exists"] else "/dev/null")
            buf = bytearray()
            for line in lines:
                if not line.endswith("\n"):
                    line+="\n\\ No newline at end of file\n"
                data = line.encode()
                buf.extend(data[:remaining])
                if len(data)>remaining:
                    truncated = row["truncated"] = True
                    remaining = 0
                    break
                remaining -= len(data)
            row["diff"] = buf.decode(errors="ignore")
        return dict(snapshot_id=ident,entries=rows,truncated=truncated)


def _window(state,rows,ident,workspace):
    doc = registry(state)
    names = doc["workspaces"]
    if workspace is not None and workspace not in names:
        raise BridgeError("unknown_workspace")
    if not ident:
        workspace = workspace or doc["default"] or (next(iter(names)) if len(names)==1 else None)
        if not workspace:
            raise BridgeError("workspace_required",registered=list(names))
        row = next((r for r in rows if workspace in r["workspaces"] and r["undoable"]),None)
        if not row:
            raise BridgeError("no_undoable_snapshot")
        return [row]
    result=[]
    anchor = next((r for r in rows if r["snapshot_id"]==ident),None)
    if not anchor:
        raise BridgeError("unknown_snapshot")
    workspace = workspace or anchor["workspace"]
    if workspace not in anchor["workspaces"]:
        raise BridgeError("snapshot_workspace_mismatch")
    for r in rows:
        if workspace in r["workspaces"]:
            if len(r["workspaces"]) != 1:
                raise BridgeError("cross_workspace_range",blocking=r["snapshot_id"])
            result.append(r)
        if r == anchor:
            break
    return result


def _summary(state,window):
    oldest = window[-1]
    count = 0
    for path in (state/"sessions").glob("*/meta.json"):
        try:
            require_private(path.parent, stat.S_ISDIR, 0o700)
            session = storage.read(path)
            if (session["workspace"] == oldest["workspace"] and
                    session["started_at"] >= oldest["created_at"]):
                count += 1
        except FileNotFoundError:
            continue
    return dict(rolled_back_snapshots=[r["snapshot_id"] for r in window],
                snapshot_count=len(window), commands_in_window=count,
                hint="请用 Git 检查命令产生的额外改动。" if count else None)


def preview_range(state, ident, workspace=None):
    with locked(state, "workspaces.lock", shared=True), locked(state, "snapshots.lock", shared=True):
        window = _window(state,_index(state),ident,workspace)
        return dict(_summary(state,window),blocking=[r["snapshot_id"] for r in window if not r["undoable"]])


def _aggregate(state, window, force):
    # Keep the newest expected state on disk, then fold backwards to the oldest
    # before-image. Broken links in the history indicate changes outside the bridge.
    combined, conflicts, aliases = {}, set(), []
    empty = _side(None,None)
    def latest(path):
        for old, new in reversed(aliases):
            if path.is_relative_to(old):
                return new / path.relative_to(old)
        return path
    root = Path(registry(state)["workspaces"][window[0]["workspace"]]["root"])
    for row in window:
        items = _load_record(state,row["snapshot_id"])["entries"]
        # Only include ancestors the bridge actually created. Never infer
        # ownership of an existing empty directory from a file path.
        implicit = []
        for item in items:
            for parent in item.get("created_parents",[]):
                folder = Path(parent["path"])
                entry = dict(path=str(folder),rel_path=str(folder.relative_to(root)),directory=True,
                             action="created", moved_from=None, workspace=item["workspace"],
                             generation=item["generation"],root_identity=item["root_identity"],
                             parent_identity=parent["identity"])
                entry.update({"before_"+k:v for k,v in empty.items()})
                entry.update({"after_"+k:v for k,v in _side(None,parent["mode"],directory=True).items()})
                implicit.append(entry)
        for e in sorted(items+implicit,key=lambda v:not (v["directory"] and v["moved_from"])):
            path = latest(Path(e["path"]))
            if str(path)!=e["path"]:
                e = dict(e,path=str(path),rel_path=str(path.relative_to(root)))
            if e["moved_from"]:
                old = latest(Path(e["moved_from"]))
                e = dict(e,moved_from=str(old))
            if e["directory"] and e["moved_from"]:
                # Collapse A -> B -> C into a single C -> A rename, preserving
                # identity and checking independent changes at every boundary.
                current = resolve_workspace_path(state,path,workspace=e["workspace"],need_write=True)
                source = resolve_workspace_path(state,old,workspace=e["workspace"],need_write=True,allow_missing=True)
                if current.root_identity!=e["root_identity"] or current.generation!=e["generation"]:
                    raise BridgeError("workspace_changed")
                if old!=path and old.exists():
                    raise BridgeError("rollback_conflict",conflicts=[str(old)])
                if e.get("tree_fingerprint") and not force:
                    if _check_move(state,current,source,virtual=combined,checking_history=True)!=e["tree_fingerprint"]:
                        raise BridgeError("rollback_conflict",conflicts=[str(path)])
                aliases.append((old,path))
                if str(path) in combined and not combined[str(path)].get("moved_from"):
                    raise BridgeError("rollback_conflict",conflicts=[str(path)])
                if path == old:
                    combined.pop(str(path),None)
                else:
                    combined[str(path)] = dict(e,tree_fingerprint=_check_move(state,current,source))
                continue
            parts = [e]
            if e["moved_from"] and not e["directory"] and e["before_blob_stored"]:
                source = dict(e, path=e["moved_from"], moved_from=None,
                              rel_path=str(Path(e["moved_from"]).relative_to(
                                  registry(state)["workspaces"][e["workspace"]]["root"])))
                source.update({"after_"+k:v for k,v in empty.items()})
                target = dict(e,moved_from=None)
                target.update({"before_"+k:v for k,v in empty.items()})
                parts = [source,target]
            for item in parts:
                key=item["path"]
                if key not in combined:
                    combined[key]=item.copy()
                    continue
                newest=combined[key]
                if any(newest[k]!=item[k] for k in ("generation","workspace","root_identity","directory")):
                    raise BridgeError("workspace_changed")
                if newest["moved_from"] or item["moved_from"]:
                    raise BridgeError("rollback_conflict",conflicts=[key])
                if any(newest["before_"+k]!=item["after_"+k] for k in ("exists","sha256")):
                    conflicts.add(key)
                newest.update({k:v for k,v in item.items() if k.startswith("before_")})
    if conflicts and not force:
        raise BridgeError("rollback_conflict",conflicts=sorted(conflicts))
    return list(combined.values())


def rollback(state, snapshot_id=None, force=False, *, workspace=None, paths=None, to_snapshot_id=None, expected_head=None):
    if to_snapshot_id and (snapshot_id or paths is not None):
        raise BridgeError("invalid_arguments")
    with transaction(state):
        rows = _index(state)
        if snapshot_id:
            row = next((r for r in rows if r["snapshot_id"]==snapshot_id),None)
            if not row:
                raise BridgeError("unknown_snapshot")
            if workspace and workspace not in row["workspaces"]:
                raise BridgeError("snapshot_workspace_mismatch")
            window = [row]
        else:
            window = _window(state,rows,to_snapshot_id,workspace)
        if expected_head and (not to_snapshot_id or window[0]["snapshot_id"] != expected_head):
            raise BridgeError("snapshot_window_changed")
        blocked = [r["snapshot_id"] for r in window if not r["undoable"]]
        if blocked:
            raise BridgeError("snapshot_metadata_only", blocking=blocked)
        record = _load_record(state,window[-1]["snapshot_id"])
        summary = _summary(state,window) if to_snapshot_id else {}
        entries = _aggregate(state,window,force) if len(window)>1 else record["entries"]
        if not to_snapshot_id:
            # Only an explicit ID without a narrower scope may undo a complete
            # cross-workspace move. A mixed patch can be undone one side at a time.
            scope = workspace
            if not snapshot_id and not scope:
                doc = registry(state)
                scope = doc["default"] or next(iter(doc["workspaces"]))
            if scope:
                resolve_workspace_path(state,".",workspace=scope,need_write=True)
                if any(e.get("source_workspace",e["workspace"]) != e["workspace"] and
                       scope in (e["workspace"],e.get("source_workspace")) for e in entries):
                    raise BridgeError("cross_workspace_move",snapshot_id=record["snapshot_id"])
                entries = [e for e in entries if e["workspace"] == scope]
            entries = _selected(entries,paths)
            if paths is not None and not scope:
                for name in paths:
                    if sum(e["rel_path"] == str(Path(name)) for e in entries)>1:
                        raise BridgeError("workspace_required",registered=record["workspaces"])
        changes, conflicts, restored = [], [], []
        # Validate children before checking whether a parent will be empty.
        for e in sorted(entries,key=lambda item:len(Path(item["path"]).parts),reverse=True):
            target = resolve_workspace_path(state, e["path"], workspace=e["workspace"],
                                            need_write=True, allow_missing=True)
            if (target.generation != e["generation"] or target.root_identity != e["root_identity"]
                    or str(target.path) != e["path"]):
                raise BridgeError("workspace_changed")
            now, _ = _current(target)
            if e.get("parent_identity") and now["exists"]:
                info = target.path.lstat()
                if not storage.same_identity(e["parent_identity"], target.path, info):
                    raise BridgeError("rollback_conflict",conflicts=[e["path"]])
            if (now["exists"] != e["after_exists"] or now["sha256"] != e["after_sha256"]
                    or (now["exists"] and target.path.is_dir() != e["directory"])):
                conflicts.append(e["path"])
            restored.append(e["path"])
            if e["directory"] and not e["moved_from"]:
                if e["before_exists"]:
                    changes.append(Change(target, mode=e["before_mode"], directory="create"))
                elif now["exists"]:
                    # Never trash unrelated files added by the owner, even with force.
                    covered = {str(c.target.path) for c in changes if c.data is None}
                    if any(str(p) not in covered for p in target.path.iterdir()):
                        raise BridgeError("rollback_conflict", conflicts=[e["path"]])
                    info=target.path.lstat()
                    changes.append(Change(target, directory="delete",expected_empty=(info.st_dev,info.st_ino)))
                continue
            if e["moved_from"]:
                source = resolve_workspace_path(state, e["moved_from"],
                                                workspace=e.get("source_workspace", e["workspace"]),
                                                need_write=True, allow_missing=True)
                if (source.generation != e.get("source_generation", e["generation"])
                        or source.root_identity != e.get("source_root_identity", e["root_identity"])
                        or str(source.path) != e["moved_from"]):
                    raise BridgeError("workspace_changed")
                if source.path.exists():
                    conflicts.append(e["moved_from"])
                restored.append(e["moved_from"])
                if now["exists"] and not source.path.exists() and now["sha256"] == e["before_sha256"]:
                    changes.append(Change(source, move_from=target, directory="move" if e["directory"] else None,
                                          expected_tree=None if force else e.get("tree_fingerprint")))
                    continue
                if not e["before_blob_stored"]:
                    if conflicts:
                        raise BridgeError("rollback_conflict",conflicts=conflicts)
                    raise BridgeError("snapshot_metadata_only")
                changes.append(Change(source, _read_blob(state, e["before_sha256"]), e["before_mode"]))
                if now["exists"]:
                    changes.append(Change(target))
            elif e["before_exists"]:
                changes.append(Change(target, _read_blob(state, e["before_sha256"]), e["before_mode"]))
            elif now["exists"]:
                changes.append(Change(target))
        if conflicts and not force:
            raise BridgeError("rollback_conflict", conflicts=conflicts)
        if not changes:
            raise BridgeError("already_restored")
        # Restore parent directories before their files. Remove empty directories last.
        changes.sort(key=lambda c: ({"create":0, "delete":2, "move":3}.get(c.directory,1),
                                   len(c.target.path.parts) * (-1 if c.directory in ("delete","move") else 1)))
        result = commit(state, "rollback_change", changes, rollback_of=record["snapshot_id"],
                        rolled_back_snapshots=summary.get("rolled_back_snapshots"))
        result.update(summary)
        return dict(result, restored=restored, rollback_of=record["snapshot_id"])


def commit_staged_file(state, tool: str, target: ResolvedPath, staging_path: Path,
                       *, expected=..., overwrite: bool = True) -> dict:
    """Commit a downloaded/received staging file into a workspace with snapshot tracking.

    Files <= MAX_FILE_BYTES reuse commit() with full content-addressed blobs.
    Larger files stream atomically via dir_fd + os.replace without entering the blob store,
    while still storing a small overwritten 'before' blob when available.
    """
    st = staging_path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise BridgeError("invalid_staging_file")
    with transaction(state):
        fresh = _fresh(state, target)
        exists = fresh.path.exists()
        if exists and not overwrite:
            raise BridgeError("destination_exists")
        if st.st_size <= MAX_FILE_BYTES:
            data = staging_path.read_bytes()
            if len(data) != st.st_size:
                raise BridgeError("file_changed")
            eff_expected = None if (not overwrite and expected is ...) else expected
            res = commit(state, tool, [Change(fresh, data, expected=eff_expected)])
            return dict(res, path=str(fresh.path), sha256=sha256(data).hexdigest(),
                        bytes=len(data), action="modified" if exists else "created")
        # Streaming path for files larger than MAX_FILE_BYTES (20 MiB):
        # open staging_path once with O_NOFOLLOW and verify identity before/after copying.
        before, before_raw = _current(fresh, capture=True)
        if expected is not ... and expected != before["sha256"]:
            raise BridgeError("sha256_mismatch", path=fresh.rel_path,
                              current_sha256=before["sha256"], size_bytes=before["size"])
        blobs = {}
        warnings = ["exceeds_max_file_size"]
        if before["blob_stored"]:
            blobs[before["sha256"]] = before_raw
        elif before["blob_reason"]:
            warnings.append(before["blob_reason"])
        ident = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(6)
        mode = before["mode"] if before["mode"] is not None else 0o600
        rows = _index(state)
        rec_path = _record_path(state, ident)
        created: list[Path] = []
        tmp_name = ".gb-stage-" + secrets.token_hex(12)
        parent_rel = fresh.path.parent.relative_to(fresh.root)
        fd = None
        replaced = False
        try:
            for d_hex, raw in blobs.items():
                _put_blob(state, d_hex, raw)
            _mkdirs(fresh, fresh.path.parent, created)
            fd = open_dir_nofollow(fresh.root, parent_rel)
            verify_dir_fd_unchanged(fresh.root, parent_rel, fd)
            src_fd = os.open(staging_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                src_st = os.fstat(src_fd)
                if (not stat.S_ISREG(src_st.st_mode) or src_st.st_nlink != 1
                        or (src_st.st_dev, src_st.st_ino) != (st.st_dev, st.st_ino)):
                    raise BridgeError("invalid_staging_file")
                out_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=fd)
                digest = sha256()
                written = 0
                with os.fdopen(src_fd, "rb", closefd=False) as in_f, os.fdopen(out_fd, "wb") as out_f:
                    while chunk := in_f.read(1 << 20):
                        out_f.write(chunk)
                        digest.update(chunk)
                        written += len(chunk)
                    out_f.flush()
                    os.fsync(out_f.fileno())
                if written != src_st.st_size:
                    raise BridgeError("file_changed")
                after_sha = digest.hexdigest()
            finally:
                os.close(src_fd)
            after = _side(None, mode, size=written, digest=after_sha)
            entry = dict(
                action="modified" if before["exists"] else "created",
                path=str(fresh.path),
                rel_path=fresh.rel_path,
                workspace=fresh.workspace,
                generation=fresh.generation,
                root_identity=fresh.root_identity,
                directory=False,
                metadata_only=False,
                moved_from=None,
            )
            for label, side in (("before", before), ("after", after)):
                entry.update({f"{label}_{k}": v for k, v in side.items()})
            undoable = not before["blob_reason"]
            record = dict(
                snapshot_id=ident,
                created_at=time.time(),
                tool=tool,
                workspace=fresh.workspace,
                workspaces=[fresh.workspace],
                summary=f"{tool} · 1 · {fresh.rel_path}",
                total_blob_bytes=sum(map(len, blobs.values())),
                rollback_of=None,
                client_session_id=client_session.get(),
                rolled_back_snapshots=None,
                undoable=undoable,
                snapshot_warning=", ".join(sorted(set(warnings))),
            )
            row = dict(record, paths=[fresh.rel_path], _refs={k: len(v) for k, v in blobs.items()})
            record["entries"] = [entry]
            storage.save(rec_path, dict(record, pending=True))
            verify_dir_fd_unchanged(fresh.root, parent_rel, fd)
            if not overwrite:
                os.link(tmp_name, fresh.path.name, src_dir_fd=fd, dst_dir_fd=fd)
                os.unlink(tmp_name, dir_fd=fd)
            else:
                os.replace(tmp_name, fresh.path.name, src_dir_fd=fd, dst_dir_fd=fd)
            replaced = True
            storage.save(rec_path, record)
            _publish(state, [row, *rows])
        except BaseException:
            if fd is not None:
                with suppress(OSError):
                    os.unlink(tmp_name, dir_fd=fd)
                if replaced:
                    with suppress(OSError, BridgeError):
                        if before["exists"] and before["blob_stored"]:
                            _write(fresh, blobs[before["sha256"]], before["mode"], None)
                        elif not before["exists"]:
                            os.unlink(fresh.path.name, dir_fd=fd)
            with suppress(OSError):
                rec_path.unlink(missing_ok=True)
            for folder in reversed(created):
                with suppress(OSError):
                    folder.rmdir()
            raise
        finally:
            if fd is not None:
                os.close(fd)
        return dict(
            snapshot_id=ident,
            snapshot_warning=record["snapshot_warning"],
            undoable=undoable,
            path=str(fresh.path),
            sha256=after_sha,
            bytes=written,
            action=entry["action"],
        )

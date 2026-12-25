"""Bounded inspection for the owner-installed Local stdio profile only."""
from __future__ import annotations

import asyncio
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from itertools import islice
import json
import logging
import os
from pathlib import Path
import re
import stat
from threading import Event
from time import monotonic
from typing import Annotated, Any, Literal
from unicodedata import normalize

from mcp.types import CallToolRequest, CallToolResult, ServerResult, TextContent, ToolAnnotations
from pathspec import GitIgnoreSpec
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .platform_files import open_dir_nofollow
from .sensitive_files import (
    PROTECTED_STATE_FILENAMES,
    SENSITIVE_RELATIVE_SUBPATHS,
    is_sensitive_component,
    is_sensitive_relpath,
)

MAX_FILE_BYTES = 256 * 1024
MAX_READ_BYTES = 1024 * 1024
MAX_SEARCH_BYTES = 4 * 1024 * 1024
# Bound the serialized tool data, not just source string lengths. The pinned
# SDK returns both text and structured blocks; the wire test covers both.
MAX_RESULT_BYTES = 16 * 1024
MAX_LINE_BYTES = 4096
MAX_DIR_ENTRIES = 2048
MAX_SCAN_ENTRIES = 4096
MAX_SCAN_DEPTH = 12
MAX_IGNORE_BYTES = 16 * 1024
MAX_FILES = 256
MAX_PATH_BYTES = 512
MAX_PATH_DEPTH = 32
SCAN_SECONDS = 3.0
PRUNE = frozenset({"node_modules", "__pycache__", "dist", "build", "vendor", "target"})
MANIFESTS = frozenset({"package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod",
                       "Makefile", "CMakeLists.txt", "AGENTS.md", "README.md", "CLAUDE.md"})
DIRECTORY = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
REGULAR = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)


class Boundary(Exception):
    """Fixed allowlisted reason code; never includes the request or raw OS errors."""


def _id(info):
    return info.st_dev, info.st_ino


def _file_state(info):
    return _id(info), info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _parts(raw, directory=False):
    try:
        invalid = (not raw or raw.startswith(("/", "~")) or chr(92) in raw or
                   any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in raw) or
                   len(raw.encode("utf8")) > MAX_PATH_BYTES)
    except UnicodeError:
        invalid = True
    if invalid:
        raise Boundary("path_not_allowed")
    if raw == ".":
        parts = ()
    elif "//" not in raw and "/./" not in raw and not raw.startswith("./") and not raw.endswith("/.") and not raw.endswith("/"):
        parts = tuple(raw.split("/"))
    else:
        parts = Path(raw).parts
    if (not parts and not directory) or len(parts) > MAX_PATH_DEPTH or ".." in parts:
        raise Boundary("path_not_allowed")
    return parts


def _posix(parts):
    return "/".join(parts) or "."


def _protected(parts):
    # Apply leaf patterns to every ancestor too; directory names should not
    # become readable by appending an otherwise ordinary filename.
    has_docker = False
    for part in parts:
        low = part.casefold()
        if low in PROTECTED_STATE_FILENAMES or is_sensitive_component(low):
            return True
        if low == ".docker":
            has_docker = True
    if has_docker:
        joined = "/".join(p.casefold() for p in parts)
        for subpath in SENSITIVE_RELATIVE_SUBPATHS:
            if joined == subpath or joined.endswith("/" + subpath) or f"/{subpath}/" in f"/{joined}/":
                return True
    return False


@contextmanager
def _dir_from(start, parts):
    """Walk relative to an already-verified dirfd, never via a followed path."""
    fd = os.dup(start)
    try:
        for part in parts:
            nextfd = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nextfd
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_root(path):
    # Match the existing Local read boundary: the host may permit the selected
    # checkout while refusing O_RDONLY on a containing directory (e.g. /Users).
    fd = open_dir_nofollow(path)
    try:
        if path.resolve(strict=True) != path:
            raise Boundary("workspace_changed")
        yield fd
    finally:
        os.close(fd)


@dataclass
class Budget:
    remaining: int


class Inspection:
    def __init__(self, name, checkout, fd, protected):
        self.name = name
        self.checkout = checkout
        self.fd = fd
        self.root_id = _id(os.fstat(fd))
        # Current Local registry already rejects protected checkout roots.
        # The per-entry check also catches a protected tree nested in a project.
        self.denied = tuple(Path(str(path).casefold()) for path in protected)
        self._checkout_cf = str(checkout).casefold().rstrip("/")
        self._denied_exact = frozenset(str(path).casefold().rstrip("/") for path in protected)
        self._denied_prefixes = tuple(f"{p}/" for p in self._denied_exact)

    def _is_denied(self, parts):
        if not self._denied_exact:
            return False
        full = f"{self._checkout_cf}/{'/'.join(parts).casefold()}" if parts else self._checkout_cf
        return full in self._denied_exact or full.startswith(self._denied_prefixes)

    def check_path(self, raw, directory=False):
        parts = _parts(raw, directory)
        if _protected(parts) or self._is_denied(parts):
            raise Boundary("path_not_allowed")
        return parts

    def check_child(self, parent_parts, name):
        """Fast path check for a single direct child of an already-checked directory."""
        if (not name or "/" in name or "\\" in name or name in (".", "..")
                or (not parent_parts and name.startswith("~"))
                or any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in name)):
            raise Boundary("path_not_allowed")
        low = name.casefold()
        if low in PROTECTED_STATE_FILENAMES or is_sensitive_component(low):
            raise Boundary("path_not_allowed")
        rel = parent_parts + (name,)
        if any(p.casefold() == ".docker" for p in parent_parts):
            joined = "/".join(p.casefold() for p in rel)
            for subpath in SENSITIVE_RELATIVE_SUBPATHS:
                if joined == subpath or joined.endswith("/" + subpath):
                    raise Boundary("path_not_allowed")
        if len(rel) > MAX_PATH_DEPTH or self._is_denied(rel):
            raise Boundary("path_not_allowed")
        return rel

    def unchanged(self):
        with _open_root(self.checkout) as new:
            if self.root_id != _id(os.fstat(new)):
                raise Boundary("workspace_changed")

    @contextmanager
    def directory(self, parts):
        with _dir_from(self.fd, parts) as fd:
            yield fd
            with _dir_from(self.fd, parts) as check:
                if _id(os.fstat(fd)) != _id(os.fstat(check)):
                    raise Boundary("workspace_changed")

    def read(self, parts, budget, max_size=MAX_FILE_BYTES):
        return self.read_checked(parts, budget, max_size)[0]

    def read_checked(self, parts, budget, max_size):
        """Return bytes and the checked filesystem identity for duplicate detection."""
        with self.directory(parts[:-1]) as parent:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise Boundary("not_regular_file")
            fd = os.open(parts[-1], REGULAR, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if _file_state(info) != _file_state(opened):
                    raise Boundary("file_changed")
                if opened.st_size > max_size:
                    raise Boundary("file_too_large")
                if opened.st_size > budget.remaining:
                    raise Boundary("input_budget")
                # Reserve before reading so interruptions cannot refund bytes.
                budget.remaining -= opened.st_size
                data = stream.read(opened.st_size)
                if (len(data) != opened.st_size or _file_state(opened) != _file_state(os.fstat(stream.fileno()))
                        or _file_state(opened) != _file_state(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False))):
                    raise Boundary("file_changed")
        return data, _id(opened)

    def text(self, parts, budget):
        raw = self.read(parts, budget)
        return raw, _text_lines(raw)


def _text_lines(raw):
    if b"\0" in raw:
        raise Boundary("not_utf8_text")
    try:
        # Use LF boundaries and trim each CR in CRLF. Preserve all other
        # characters (including Unicode line separators) as source text.
        data = raw.decode("utf-8")
    except UnicodeError:
        raise Boundary("not_utf8_text") from None
    lines = data.split("\n") if data else []
    if data.endswith("\n"):
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


@contextmanager
def _inspection(projects, project):
    if os.name != "posix":
        raise Boundary("platform_unsupported")
    # One registration snapshot and one root handle for the whole call. Reuse
    # Local select rather than evaluating file-supplied workspace instructions.
    try:
        name, _, checkout = projects.select(project, None)
        with _open_root(checkout) as fd:
            selected = Inspection(name, checkout, fd, projects.protected)
            expected_fn = getattr(projects, "expected_inspection_root_id", None)
            if expected_fn is None:
                expected = None
            else:
                try:
                    expected = expected_fn(name)
                except TypeError:
                    expected = expected_fn()
            if expected is not None and selected.root_id != expected:
                # Pre/post path checks alone do not prove the identity of the
                # descriptor used by the read. Never expose an unbound fd.
                raise Boundary("workspace_changed")
            yield selected
            selected.unchanged()
    except (OSError, RuntimeError, ValueError):
        raise Boundary("workspace_unavailable") from None


def _json_bytes(result):
    # Conservative: ASCII escapes are counted exactly, including the most
    # expensive JSON serialization of control and supplementary characters.
    return len(json.dumps(result, ensure_ascii=True, indent=2).encode("ascii"))


def _fits(result):
    return _json_bytes(result) + 256 <= MAX_RESULT_BYTES


def _reason(exc):
    if isinstance(exc, Boundary):
        return str(exc)
    if isinstance(exc, FileNotFoundError):
        return "not_found"
    return "file_unavailable"


class ReadItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    path: str
    start_line: int = Field(default=1, ge=1, le=10_000_000)
    max_lines: int = Field(default=80, ge=1, le=200)
    expected_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def _set_page(row, lines, start, total):
    row["lines"] = lines
    row["next_line"] = start + len(lines) if start + len(lines) <= total else None


def _read_files(projects, project, items, trial_only=False):
    with _inspection(projects, project) as p:
        walk = DiscoveryWalk(p) if trial_only else None
        # Reserve all rows up front, including potential fallback errors. A
        # large entry cannot erase a later item's success/failure position.
        result = {"project": p.name, "items": [
            {"index": i, "ok": False, "error": "result_budget"} for i in range(len(items))
        ], "truncated": False}
        budget = Budget(MAX_READ_BYTES)
        for index, request in enumerate(items):
            try:
                if walk is None:
                    parts = p.check_path(request.path)
                    raw, lines = p.text(parts, budget)
                else:
                    parts, raw = walk.read_source(request.path, budget, MAX_FILE_BYTES)
                    lines = _text_lines(raw)
                digest = sha256(raw).hexdigest()
                if request.expected_sha256 is not None and digest != request.expected_sha256:
                    raise Boundary("digest_mismatch")
                start = request.start_line
                if start > len(lines) + 1:
                    raise Boundary("line_out_of_range")
            except (Boundary, OSError) as exc:
                result["items"][index]["error"] = _reason(exc)
                result["truncated"] |= _reason(exc) == "input_budget"
                continue
            row = {"index": index, "ok": True, "path": _posix(parts), "sha256": digest,
                   "file_bytes": len(raw), "total_lines": len(lines), "start_line": start,
                   "lines": [], "next_line": None}
            result["items"][index] = row
            _set_page(row, [], start, len(lines))
            if not _fits(result):
                result["items"][index] = {"index": index, "ok": False, "error": "result_budget"}
                result["truncated"] = True
                continue
            for line in islice(lines, start - 1, start - 1 + request.max_lines):
                if len(line.encode("utf8")) > MAX_LINE_BYTES:
                    row["reason"] = "line_too_long"
                    if not _fits(result):
                        row.pop("reason")
                    break
                row["lines"].append(line)
                _set_page(row, row["lines"], start, len(lines))
                if not _fits(result):
                    row["lines"].pop()
                    _set_page(row, row["lines"], start, len(lines))
                    break
            if row["next_line"] is not None:
                if not row["lines"]:
                    # No successful cursor that repeats an empty page forever.
                    error = row.get("reason", "result_budget")
                    result["items"][index] = {"index": index, "ok": False, "error": error}
                result["truncated"] = True
        return result


class Walk:
    def __init__(self, p):
        self.p = p
        self.entries = 0
        self.limitations = set()
        self.skipped = 0
        self.budget = Budget(MAX_SEARCH_BYTES)
        self.deadline = monotonic() + SCAN_SECONDS

    def tick(self):
        if monotonic() >= self.deadline:
            raise Boundary("deadline")

    @staticmethod
    def hidden(part):
        return part.startswith(".") or part.casefold() in PRUNE

    def add_rules(self, origin, ignore_path, inherited):
        try:
            raw = self.p.read(ignore_path, self.budget, MAX_IGNORE_BYTES)
        except FileNotFoundError:
            return inherited
        except (Boundary, OSError) as exc:
            if _reason(exc) == "input_budget":
                raise Boundary("input_budget") from None
            raise Boundary("ignore_unavailable") from None
        return (*inherited, (origin, self.parse_rules(raw)))

    @staticmethod
    def parse_rules(raw):
        # Malformed/unreadable rules do not silently widen this scanner.
        try:
            lines = raw.decode("utf-8-sig").split("\n")
            if b"\0" in raw or len(lines) > 200 or any(len(line) > 512 for line in lines):
                raise ValueError
            return GitIgnoreSpec.from_lines(lines)
        except (ValueError, RuntimeError, re.error):
            raise Boundary("ignore_unavailable") from None

    def rules_at(self, parts, inherited):
        return self.add_rules(parts, parts + (".gitignore",), inherited)

    @staticmethod
    def ignored(parts, is_dir, rules):
        for origin, spec in reversed(rules):
            name = _posix(parts[len(origin):]) + ("/" if is_dir else "")
            match = spec.check_file(name).include
            if match is not None:
                return bool(match)
        return False

    def _check_scope_component(self, parent, name):
        return None

    def scope(self, raw):
        parts = self.p.check_path(raw, directory=True)
        # This constant internal metadata path is never listed or model-readable.
        # No global config lookup, Git process, or linked metadata resolution.
        inherited = self.add_rules((), (".git", "info", "exclude"), ())
        for i, part in enumerate(parts):
            inherited = self.rules_at(parts[:i], inherited)
            if self.hidden(part) or self.ignored(parts[:i + 1], True, inherited):
                raise Boundary("scope_not_available")
            self._check_scope_component(parts[:i], part)
        # Explicit nonexistent scope is an error, not successful no matches.
        with self.p.directory(parts):
            pass
        return parts, inherited

    stop_codes = frozenset({"deadline", "entry_budget", "input_budget"})

    def _track_directory(self, parts, fd):
        return None

    def _track_child(self, parts, info):
        return None

    def _entry_allowed(self, rel):
        try:
            self.p.check_path(_posix(rel))
        except Boundary:
            return False
        return True

    @staticmethod
    def _visible_regular(info):
        return stat.S_ISREG(info.st_mode)

    def _count_entry(self):
        self.entries += 1
        if self.entries > MAX_SCAN_ENTRIES:
            raise Boundary("entry_budget")

    def _entry_names(self, parts, fd):
        children = []
        with os.scandir(fd) as iterator:
            for entry in iterator:
                self.tick()
                self._count_entry()
                if len(children) >= MAX_DIR_ENTRIES:
                    raise Boundary("directory_budget")
                children.append(entry.name)
        return children

    def children(self, parts, inherited):
        self.tick()
        try:
            rules = self.rules_at(parts, inherited)
            # Verify the directory remained at the path before exposing names.
            with self.p.directory(parts) as fd:
                self._track_directory(parts, fd)
                visible = []
                for name in sorted(self._entry_names(parts, fd)):
                    self.tick()
                    if self.hidden(name):
                        continue
                    rel = parts + (name,)
                    if not self._entry_allowed(rel):
                        continue
                    try:
                        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except OSError:
                        self.limitations.add("entry_unavailable")
                        self.skipped += 1
                        continue
                    is_dir = stat.S_ISDIR(info.st_mode)
                    if ((is_dir or self._visible_regular(info)) and not self.ignored(rel, is_dir, rules)):
                        if is_dir:
                            self._track_child(rel, info)
                        visible.append((rel, is_dir))
        except (OSError, Boundary) as exc:
            code = _reason(exc)
            if code in self.stop_codes:
                raise Boundary(code) from None
            self.limitations.add(code)
            self.skipped += 1
            return None, inherited
        return visible, rules

    def walk(self, parts, inherited, depth):
        visible, rules = self.children(parts, inherited)
        for rel, is_dir in visible or ():
            self.tick()
            yield rel, is_dir
            if is_dir and depth > 1:
                yield from self.walk(rel, rules, depth - 1)
            elif is_dir:
                self.limitations.add("depth_limit")

    def limited_names(self):
        # Metadata is included in the output budget even during incremental
        # result assembly. Its possible vocabulary is fixed and small.
        return sorted(self.limitations)



# Project-context documents are excluded from the new source/data tools.
# Listing their relative filenames in the navigation overview is permitted.
CONTEXT_DOCUMENTS = frozenset({"agents.md", "readme.md", "claude.md"})
_DRIVE_PREFIX = re.compile(r"^[a-zA-Z]:")


class DiscoveryWalk(Walk):
    """Request-local discovery, sharing the legacy ignore parser and dirfd walk."""

    stop_codes = Walk.stop_codes | {"cancelled", "workspace_changed"}

    def __init__(self, p, *, stop=None, clock=None):
        super().__init__(p)
        self.stop = stop
        self.clock = monotonic if clock is None else clock
        self.deadline = self.clock() + SCAN_SECONDS
        self._directories = {}
        self._names = {}
        self._rules = {}

    def tick(self):
        if self.stop is not None and self.stop.is_set():
            raise Boundary("cancelled")
        if self.clock() >= self.deadline:
            raise Boundary("deadline")

    def _track_directory(self, parts, fd):
        self._track_child(parts, os.fstat(fd))

    def _track_child(self, parts, info):
        identity = _id(info)
        if self._directories.setdefault(parts, identity) != identity:
            raise Boundary("workspace_changed")

    def _entry_names(self, parts, fd):
        # Verification is not a second directory traversal: one bounded name
        # set per directory, with namespace state checked on every reuse.
        self.tick()
        before = _file_state(os.fstat(fd))
        if parts not in self._names:
            names = frozenset(super()._entry_names(parts, fd))
            if _file_state(os.fstat(fd)) != before:
                raise Boundary("workspace_changed")
            self._names[parts] = (before, names)
        observed, names = self._names[parts]
        if observed != before:
            raise Boundary("workspace_changed")
        return names

    def _exact_child(self, parent, name):
        with self.p.directory(parent) as fd:
            self._track_directory(parent, fd)
            # Exact entry spelling matters on case/normalization-insensitive
            # filesystems. Ignore/protected checks cannot use an alias spelling.
            if name not in self._entry_names(parent, fd):
                raise Boundary("scope_not_available")
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                raise Boundary("workspace_changed") from None
            self._entry_names(parent, fd)  # Namespace unchanged since name proof.
            return info

    @staticmethod
    def ignored(parts, is_dir, rules):
        if Walk.ignored(parts, is_dir, rules):
            return True
        if rules and not all(part.isascii() for part in parts):
            # On some macOS volumes enumeration itself provides a normalized
            # spelling. Check canonical variants of the observed name only;
            # variants can add an exclusion, never override one.
            for form in ("NFC", "NFD"):
                variant = tuple(normalize(form, part) for part in parts)
                if variant != parts and Walk.ignored(variant, is_dir, rules):
                    return True
        return False

    def _check_scope_component(self, parent, name):
        info = self._exact_child(parent, name)
        if not stat.S_ISDIR(info.st_mode):
            raise Boundary("scope_not_available")
        self._track_child(parent + (name,), info)

    def children(self, parts, inherited):
        # Revalidate current ancestors/ignore state before and after consuming
        # a listing. add_rules reuses parsed bytes, not raw rule reads.
        try:
            _, fresh = self.scope(_posix(parts))
            visible, rules = super().children(parts, fresh)
            if visible is not None:
                _, current = self.scope(_posix(parts))
                self.rules_at(parts, current)
                with self.p.directory(parts) as fd:
                    self._track_directory(parts, fd)
                    self._entry_names(parts, fd)
            return visible, rules
        except (Boundary, OSError) as exc:
            code = _reason(exc)
            if code in self.stop_codes:
                raise Boundary(code) from None
            self.limitations.add(code)
            self.skipped += 1
            return None, inherited

    def _count_entry(self):
        if self.entries >= MAX_SCAN_ENTRIES:
            raise Boundary("entry_budget")
        self.entries += 1

    def _entry_allowed(self, rel):
        try:
            too_long = len(rel) > MAX_PATH_DEPTH or len(_posix(rel).encode("utf8")) > MAX_PATH_BYTES
        except UnicodeError:
            self.limitations.add("path_not_text")
            self.skipped += 1
            return False
        if too_long:
            self.limitations.add("path_budget")
            self.skipped += 1
            return False
        if _DRIVE_PREFIX.match(rel[0]):
            return False
        return super()._entry_allowed(rel)

    @staticmethod
    def _visible_regular(info):
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1

    def _rule_state(self, path):
        if path == (".git", "info", "exclude"):
            try:
                with self.p.directory(path[:-1]) as fd:
                    self._track_directory(path[:-1], fd)
                    return _file_state(os.stat(path[-1], dir_fd=fd, follow_symlinks=False))
            except FileNotFoundError:
                return None
        with self.p.directory(path[:-1]) as fd:
            self._track_directory(path[:-1], fd)
            try:
                return _file_state(os.stat(path[-1], dir_fd=fd, follow_symlinks=False))
            except FileNotFoundError:
                return None

    def add_rules(self, origin, ignore_path, inherited):
        self.tick()
        # Revalidate the rule identity/absence and containing directory before
        # reusing its parsed content. Never reopen unchanged rule bytes.
        try:
            before = self._rule_state(ignore_path)
            if ignore_path in self._rules:
                observed, rule = self._rules[ignore_path]
                if before != observed:
                    raise Boundary("workspace_changed")
            else:
                if before is None:
                    rule = None
                else:
                    raw, opened = self.p.read_checked(ignore_path, self.budget, MAX_IGNORE_BYTES)
                    if opened != before[0]:
                        raise Boundary("workspace_changed")
                    rule = (origin, self.parse_rules(raw))
                if self._rule_state(ignore_path) != before:
                    raise Boundary("workspace_changed")
                self._rules[ignore_path] = (before, rule)
        except (Boundary, OSError) as exc:
            code = _reason(exc)
            if code in self.stop_codes:
                raise Boundary(code) from None
            if isinstance(exc, FileNotFoundError):
                # A rule present at initial stat disappeared during the read.
                raise Boundary("workspace_changed") from None
            raise Boundary("ignore_unavailable") from None
        return inherited if rule is None else (*inherited, rule)

    def scope(self, raw):
        self.tick()
        parts = self.p.check_path(raw, directory=True)
        if parts and _DRIVE_PREFIX.match(parts[0]):
            raise Boundary("path_not_allowed")
        parts, inherited = super().scope(raw)
        with self.p.directory(parts) as fd:
            self._track_directory(parts, fd)
        return parts, inherited

    @staticmethod
    def source_data(parts):
        return parts[-1].casefold() not in CONTEXT_DOCUMENTS

    def _file_scope(self, raw):
        self.tick()
        parts = self.p.check_path(raw)
        if _DRIVE_PREFIX.match(parts[0]):
            raise Boundary("path_not_allowed")
        if self.hidden(parts[-1]) or not self.source_data(parts):
            raise Boundary("scope_not_available")
        parent, inherited = self.scope(_posix(parts[:-1]))
        if self.ignored(parts, False, self.rules_at(parent, inherited)):
            raise Boundary("scope_not_available")
        info = self._exact_child(parent, parts[-1])
        if not self._visible_regular(info):
            raise Boundary("not_regular_file")
        return parts, _file_state(info)

    def check_file(self, raw):
        """Check a source/data path's exact spelling and admission, without its body."""
        return self._file_scope(raw)[0]

    def read_source(self, raw, budget, max_size):
        """Consume source bytes only between matching directory/rule/file proofs."""
        parts, before = self._file_scope(raw)
        data, opened = self.p.read_checked(parts, budget, max_size)
        _, after = self._file_scope(raw)
        if before != after or opened != before[0]:
            raise Boundary("file_changed")
        return parts, data

    def _read_fd_checked(self, parent_fd, name, budget, max_size, expected_info=None):
        """Read a direct regular file child of an already-verified parent dirfd."""
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False) if expected_info is None else expected_info
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Boundary("not_regular_file")
        fd = os.open(name, REGULAR, dir_fd=parent_fd)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if _file_state(info) != _file_state(opened):
                raise Boundary("file_changed")
            if opened.st_size > max_size:
                raise Boundary("file_too_large")
            if opened.st_size > budget.remaining:
                raise Boundary("input_budget")
            budget.remaining -= opened.st_size
            data = stream.read(opened.st_size)
            if (len(data) != opened.st_size
                    or _file_state(opened) != _file_state(os.fstat(stream.fileno()))
                    or _file_state(opened) != _file_state(os.stat(name, dir_fd=parent_fd, follow_symlinks=False))):
                raise Boundary("file_changed")
        return data, _id(opened)

    def _add_rules_in_dir(self, parts, dir_fd, inherited):
        self.tick()
        ignore_path = parts + (".gitignore",)
        try:
            try:
                before = _file_state(os.stat(".gitignore", dir_fd=dir_fd, follow_symlinks=False))
            except FileNotFoundError:
                before = None
            if ignore_path in self._rules:
                observed, rule = self._rules[ignore_path]
                if before != observed:
                    raise Boundary("workspace_changed")
            else:
                if before is None:
                    rule = None
                else:
                    raw, opened = self._read_fd_checked(dir_fd, ".gitignore", self.budget, MAX_IGNORE_BYTES)
                    if opened != before[0]:
                        raise Boundary("workspace_changed")
                    rule = (parts, self.parse_rules(raw))
                try:
                    after = _file_state(os.stat(".gitignore", dir_fd=dir_fd, follow_symlinks=False))
                except FileNotFoundError:
                    after = None
                if after != before:
                    raise Boundary("workspace_changed")
                self._rules[ignore_path] = (before, rule)
        except (Boundary, OSError) as exc:
            code = _reason(exc)
            if code in self.stop_codes:
                raise Boundary(code) from None
            if isinstance(exc, FileNotFoundError):
                raise Boundary("workspace_changed") from None
            raise Boundary("ignore_unavailable") from None
        return inherited if rule is None else (*inherited, rule)

    def _child_allowed(self, parent_parts, name):
        rel = parent_parts + (name,)
        try:
            too_long = len(rel) > MAX_PATH_DEPTH or len(_posix(rel).encode("utf8")) > MAX_PATH_BYTES
        except UnicodeError:
            self.limitations.add("path_not_text")
            self.skipped += 1
            return False
        if too_long:
            self.limitations.add("path_budget")
            self.skipped += 1
            return False
        if _DRIVE_PREFIX.match(rel[0]):
            return False
        try:
            self.p.check_child(parent_parts, name)
        except Boundary:
            return False
        return True

    def scan_source_files(self, parts, inherited, depth, max_size):
        """Single-pass dirfd-pinned source file scanner with TOCTOU & ignore checks.

        Holds each verified directory fd open while reading its direct regular files
        and descending into child directories via openat(O_NOFOLLOW|O_DIRECTORY),
        avoiding O(depth) root-to-leaf re-opens per file while preserving exact
        symlink, nlink==1, ignore, sensitive-path, and workspace_changed invariants.
        """
        def _visit(cur_parts, dir_fd, cur_inherited, rem_depth):
            self.tick()
            self._track_directory(cur_parts, dir_fd)
            try:
                rules = self._add_rules_in_dir(cur_parts, dir_fd, cur_inherited)
                dir_before = _file_state(os.fstat(dir_fd))
                names = sorted(self._entry_names(cur_parts, dir_fd))
                visible = []
                for name in names:
                    self.tick()
                    if self.hidden(name):
                        continue
                    if not self._child_allowed(cur_parts, name):
                        continue
                    rel = cur_parts + (name,)
                    try:
                        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    except OSError:
                        self.limitations.add("entry_unavailable")
                        self.skipped += 1
                        continue
                    is_dir = stat.S_ISDIR(info.st_mode)
                    if (is_dir or self._visible_regular(info)) and not self.ignored(rel, is_dir, rules):
                        if is_dir:
                            self._track_child(rel, info)
                        visible.append((rel, name, is_dir, info))
                if _file_state(os.fstat(dir_fd)) != dir_before:
                    raise Boundary("workspace_changed")
            except (Boundary, OSError) as exc:
                code = _reason(exc)
                if code in self.stop_codes:
                    raise Boundary(code) from None
                self.limitations.add(code)
                self.skipped += 1
                return

            for rel, name, is_dir, info in visible:
                self.tick()
                if is_dir:
                    if rem_depth > 1:
                        try:
                            child_fd = os.open(name, DIRECTORY, dir_fd=dir_fd)
                        except OSError as exc:
                            code = _reason(exc)
                            if code in self.stop_codes:
                                raise Boundary(code) from None
                            self.limitations.add(code)
                            self.skipped += 1
                            continue
                        try:
                            yield from _visit(rel, child_fd, rules, rem_depth - 1)
                        finally:
                            os.close(child_fd)
                    else:
                        self.limitations.add("depth_limit")
                elif self.source_data(rel):
                    yield rel, dir_fd, name, info, dir_before

            # Re-verify directory and .gitignore state after consuming children.
            if _file_state(os.fstat(dir_fd)) != dir_before:
                raise Boundary("workspace_changed")
            self._add_rules_in_dir(cur_parts, dir_fd, cur_inherited)

        with self.p.directory(parts) as start_fd:
            yield from _visit(parts, start_fd, inherited, depth)

    def read_scanned_file(self, dir_fd, name, info, dir_before, budget, max_size):
        """Read one file yielded by scan_source_files with pre/post fd & dir checks."""
        raw, _ = self._read_fd_checked(dir_fd, name, budget, max_size, expected_info=info)
        if _file_state(os.fstat(dir_fd)) != dir_before:
            raise Boundary("workspace_changed")
        return raw

    def verify_scan_unchanged(self):
        """Re-verify every observed directory identity and ignore rule file state after scanning."""
        try:
            for dir_parts, expected_id in list(self._directories.items()):
                with self.p.directory(dir_parts) as fd:
                    if _id(os.fstat(fd)) != expected_id:
                        raise Boundary("workspace_changed")
            for ignore_path, (observed, _) in list(self._rules.items()):
                if self._rule_state(ignore_path) != observed:
                    raise Boundary("workspace_changed")
        except OSError:
            raise Boundary("workspace_changed") from None

    verify_rules_unchanged = verify_scan_unchanged


class LocalReadPool:
    """At most two live workers, no unbounded waiter queue."""

    def __init__(self):
        self._running = set()

    def _finished(self, worker):
        self._running.discard(worker)
        if not worker.cancelled():
            worker.exception()  # Do not log potentially user-derived diagnostics.

    async def run(self, fn, *args):
        # No await between admission and registering the worker. The permit
        # belongs to the worker, not to the potentially cancelled request.
        if len(self._running) >= 2:
            raise Boundary("busy")
        stop = Event()
        worker = asyncio.create_task(asyncio.to_thread(fn, *args, stop=stop))
        self._running.add(worker)
        worker.add_done_callback(self._finished)
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            stop.set()
            raise


def strict_local_arguments(mcp, name, model, *, applies=None):
    """Validate uncoerced MCP arguments for one tool only (pinned SDK)."""
    tool = mcp._tool_manager.get_tool(name)
    if applies is None:
        tool.parameters["additionalProperties"] = False
    handlers = mcp._mcp_server.request_handlers
    existing = handlers[CallToolRequest]

    async def handle(request):
        args = request.params.arguments
        if request.params.name == name and (applies is None or applies(args)):
            try:
                model.model_validate(args)
            except ValidationError:
                logging.getLogger("gemini_bridge.local_protocol").warning("mcp_protocol_rejected")
                if getattr(mcp,"_forge_diagnostic",False):
                    logging.getLogger("gemini_bridge.local_protocol").info("forge_diag invalid_arguments")
                return ServerResult(CallToolResult(
                    content=[TextContent(type="text", text="Invalid MCP tool arguments.")],
                    isError=True,
                ))
        return await existing(request)

    handlers[CallToolRequest] = handle


def _base_scan(p, under, list_name):
    return {"project": p.name, "under": _posix(under), list_name: [], "complete": False,
            "limits": [], "skipped": 0, "entries_seen": 0}


def _append_result(response, field, row):
    # Reserve space for final numeric counters and bounded reason vocabulary.
    response[field].append(row)
    if _json_bytes(response) + 768 > MAX_RESULT_BYTES:
        response[field].pop()
        raise Boundary("result_budget")


def _search_code(projects, project, query, under, context, limit, case_sensitive):
    if (not query.strip() or len(query.encode("utf8")) > 160 or
            any(ch in query for ch in ("\n", "\r", "\0"))):
        raise Boundary("invalid_query")
    matcher = re.compile(re.escape(query), 0 if case_sensitive else re.IGNORECASE)
    with _inspection(projects, project) as p:
        walker = Walk(p)
        parts, inherited = walker.scope(under)
        result = _base_scan(p, parts, "matches")
        scanned = 0
        try:
            for rel, is_dir in walker.walk(parts, inherited, MAX_SCAN_DEPTH):
                if is_dir:
                    continue
                if scanned >= MAX_FILES:
                    raise Boundary("file_count")
                scanned += 1
                try:
                    raw = p.read(rel, walker.budget)
                    if b"\0" in raw:
                        raise Boundary("not_utf8_text")
                    try:
                        decoded = raw.decode("utf-8")
                    except UnicodeError:
                        raise Boundary("not_utf8_text") from None
                except (Boundary, OSError) as exc:
                    code = _reason(exc)
                    if code == "input_budget":
                        raise Boundary(code) from None
                    walker.limitations.add(code)
                    walker.skipped += 1
                    continue
                if matcher.search(decoded) is None:
                    continue
                lines = decoded.split("\n") if decoded else []
                if decoded.endswith("\n"):
                    lines.pop()
                lines = [line.removesuffix("\r") for line in lines]
                for j, line in enumerate(lines):
                    if j % 128 == 0:
                        walker.tick()
                    hit = matcher.search(line)
                    if hit is None:
                        continue
                    if len(result["matches"]) >= limit:
                        raise Boundary("match_limit")
                    lo, hi = max(j - context, 0), min(j + context + 1, len(lines))
                    for k in range(lo, hi):
                        if len(lines[k]) > 280:
                            walker.limitations.add("context_trimmed")
                    # Preserve the hit neighborhood when a matched line is long.
                    left = max(hit.start() - 100, 0)
                    snippet = lines[j][left:left + 280]
                    _append_result(result, "matches", {"path": _posix(rel), "line": j + 1,
                        "column": hit.start() + 1, "match_text": snippet, "match_text_start_column": left + 1,
                        "before": [v[:280] for v in lines[lo:j]],
                        "after": [v[:280] for v in lines[j+1:hi]]})
        except Boundary as exc:
            walker.limitations.add(str(exc))
        result.update(complete=not (walker.limitations - {"context_trimmed"}),
                      skipped=walker.skipped, limits=walker.limited_names(),
                      entries_seen=walker.entries, files_attempted=scanned)
        return result


def _project_overview(projects, project, under, depth, limit):
    with _inspection(projects, project) as p:
        walker = Walk(p)
        parts, inherited = walker.scope(under)
        result = _base_scan(p, parts, "entries")
        try:
            for rel, is_dir in walker.walk(parts, inherited, depth):
                if len(result["entries"]) >= limit:
                    raise Boundary("entry_limit")
                row = {"path": _posix(rel), "kind": "directory" if is_dir else "file"}
                if not is_dir and rel[-1] in MANIFESTS:
                    row["landmark"] = True
                _append_result(result, "entries", row)
        except Boundary as exc:
            walker.limitations.add(str(exc))
        result.update(complete=not walker.limitations, skipped=walker.skipped,
                      limits=walker.limited_names(), entries_seen=walker.entries)
        return result



_ENTRY_NAMES = frozenset({
    "__main__.py", "app.py", "main.py", "route.py", "routes.py", "wsgi.py", "asgi.py",
    "app.js", "main.js", "index.js", "page.js", "app.ts", "main.ts", "index.ts",
    "page.ts", "app.tsx", "main.tsx", "index.tsx", "page.tsx", "route.ts",
    "screen.js", "screen.jsx", "screen.ts", "screen.tsx",
})
_LANG_EXTENSIONS = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go", ".c", ".h", ".cpp", ".hpp",
    ".swift", ".java", ".json", ".toml", ".yaml", ".yml", ".txt", ".md", ".css", ".html",
})


def _module_row(path):
    return {"path": _posix(path), "direct_files": 0, "direct_dirs": 0, "direct_complete": False,
            "observed_files": 0, "observed_dirs": 0, "extensions": {}, "name_candidates": []}


def _module_observe(row, names, *, direct, directory_ok, output, tick):
    files = sum(not is_dir for _, is_dir in names)
    directories = len(names) - files
    row["observed_files"] += files
    row["observed_dirs"] += directories
    if direct:
        row["direct_files"] = files
        row["direct_dirs"] = directories
        row["direct_complete"] = directory_ok
    fits = True
    for index, (path, is_dir) in enumerate(names):
        if index % 64 == 0:
            tick()
        if is_dir:
            continue
        leaf = path[-1]
        ext = Path(leaf).suffix.lower()
        key = ext if ext in _LANG_EXTENSIONS else "other"
        row["extensions"][key] = row["extensions"].get(key, 0) + 1
        kind = "manifest" if leaf in MANIFESTS else "entry" if leaf.casefold() in _ENTRY_NAMES else None
        if kind is None or not fits or len(row["name_candidates"]) >= 4:
            continue
        row["name_candidates"].append({"path": _posix(path), "kind": kind})
        if _json_bytes(output) + 768 > MAX_RESULT_BYTES:
            row["name_candidates"].pop()
            fits = False
    return fits


def _project_modules(projects, project, under, depth, limit, *, stop=None, clock=None):
    with _inspection(projects, project) as p:
        walk = DiscoveryWalk(p, stop=stop, clock=clock)
        parts, inherited = walk.scope(under)
        result = _base_scan(p, parts, "modules")
        root = _module_row(parts)
        result.update(view="modules", depth=depth, observed_depth=0, root=root)
        pending = deque()
        try:
            before = walk.skipped
            children, rules = walk.children(parts, inherited)
            if children is not None:
                if not _module_observe(root, children, direct=True,
                                       directory_ok=walk.skipped == before, output=result, tick=walk.tick):
                    walk.limitations.add("result_budget")
                # Reserve row slots for visible immediate modules before any
                # descendant expansion; even a large first tree cannot monopolize output.
                for path, is_dir in children:
                    if not is_dir:
                        continue
                    if len(result["modules"]) >= limit:
                        walk.limitations.add("module_limit")
                        break
                    row = _module_row(path)
                    try:
                        _append_result(result, "modules", row)
                    except Boundary as exc:
                        walk.limitations.add(str(exc))
                        break
                    pending.append((path, rules, row, 1))
            while pending:
                path, inherited, row, level = pending.popleft()
                before = walk.skipped
                children, rules = walk.children(path, inherited)
                if children is None:
                    continue
                result["observed_depth"] = max(result["observed_depth"], level)
                if not _module_observe(row, children, direct=level == 1,
                                       directory_ok=walk.skipped == before, output=result, tick=walk.tick):
                    walk.limitations.add("result_budget")
                for child, is_dir in children:
                    if not is_dir:
                        continue
                    if level == depth:
                        walk.limitations.add("depth_limit")
                    else:
                        pending.append((child, rules, row, level + 1))
        except Boundary as exc:
            if str(exc) == "workspace_changed":
                raise
            walk.limitations.add(str(exc))
        # Statistics before a limit describe only entries actually observed.
        # Under suggestions name visible modules, not a synthetic pagination cursor.
        result.update(complete=not walk.limitations,
                      limits=walk.limited_names(), skipped=walk.skipped, entries_seen=walk.entries)
        if walk.limitations:
            result["suggested_under"] = [r["path"] for r in result["modules"][:4]]
        # Reserve optional examples first, and then shed bounded metadata if
        # very long escaped names or late extension counts fill the envelope.
        while not _fits(result):
            walk.limitations.add("result_budget")
            result.update(complete=False, limits=walk.limited_names())
            if result.get("suggested_under"):
                result["suggested_under"].pop()
                continue
            row = next((r for r in reversed([root, *result["modules"]]) if r["name_candidates"]), None)
            if row is not None:
                row["name_candidates"].pop()
            elif result["modules"]:
                result["modules"].pop()
            else:
                raise Boundary("result_budget")
        return result


class _ModulesArgs(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
    project: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    under: str = "."
    depth: int = Field(default=2, ge=1, le=3)
    limit: int = Field(default=40, ge=1, le=80)
    view: Literal["modules"]


def _new_overview_args(args):
    # The absent/explicit tree branch retains its legacy validation behavior.
    return isinstance(args, dict) and "view" in args and args["view"] != "tree"


def register_local_inspection(mcp, projects, pool=None, *, trial_only=False):
    pool = LocalReadPool() if pool is None else pool

    async def run(fn, *args):
        try:
            return await asyncio.to_thread(fn, projects, *args)
        except (Boundary, UnicodeError) as exc:
            reason = str(exc) if isinstance(exc, Boundary) else "invalid_text"
            raise ValueError(f"Local inspection could not complete: {reason}.") from None

    @mcp.tool(annotations=READ_ONLY, description=(
        "Read 1–8 UTF-8 file ranges from the registered edit-trial project, with full-file SHA-256. "
        "Resume nonempty partial ranges at next_line with expected_sha256."
        if trial_only else None
    ))
    async def read_files(
        items: Annotated[list[ReadItem], Field(min_length=1, max_length=8)],
        project: str | None = None,
    ) -> dict[str, Any]:
        """Read 1–8 UTF-8 file ranges from one registered project; ordered outcomes, full-file SHA-256.
        Paths are relative. Resume nonempty partial ranges at next_line, with the returned SHA-256 as
        expected_sha256. If a line is too large, try the legacy bounded byte reader instead.
        """
        return await run(_read_files, project, items, trial_only)

    if trial_only:
        @mcp.tool(name="project_overview", annotations=READ_ONLY)
        async def trial_overview(
            project: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
            under: Annotated[str, Field(min_length=1, max_length=512)] = ".",
            depth: Annotated[int, Field(ge=1, le=3)] = 2,
            limit: Annotated[int, Field(ge=1, le=80)] = 40,
            view: Literal["modules"] = "modules",
        ) -> dict[str, Any]:
            """List bounded relative module summaries for the registered edit-trial project."""
            try:
                return await pool.run(_project_modules, projects, project, under, depth, limit)
            except (Boundary, OSError) as exc:
                raise ValueError(f"Local inspection could not complete: {_reason(exc)}.") from None

        class TrialOverview(_ModulesArgs):
            view: Literal["modules"] = "modules"
            under: Annotated[str, Field(min_length=1, max_length=512)] = "."

        strict_local_arguments(mcp, "project_overview", TrialOverview)
        return

    @mcp.tool(annotations=READ_ONLY)
    async def search_code(
        query: Annotated[str, Field(min_length=1, max_length=160)],
        project: str | None = None,
        under: str = ".",
        context: Annotated[int, Field(ge=0, le=2)] = 1,
        limit: Annotated[int, Field(ge=1, le=40)] = 20,
        case_sensitive: bool = True,
    ) -> dict[str, Any]:
        """Find the first literal match per text line with context in one registered project.
        An empty incomplete result does not rule out matches; narrow under when limits are hit.
        """
        return await run(_search_code, project, query, under, context, limit, case_sensitive)

    @mcp.tool(annotations=READ_ONLY)
    async def project_overview(
        project: str | None = None,
        under: str = ".",
        depth: Annotated[int, Field(ge=1, le=3)] = 2,
        limit: Annotated[int, Field(ge=1, le=80)] = 40,
        view: Literal["tree", "modules"] = "tree",
    ) -> dict[str, Any]:
        """List a bounded relative tree, or use modules with an explicit project for directory summaries."""
        if view == "tree":
            return await run(_project_overview, project, under, depth, limit)
        try:
            return await pool.run(_project_modules, projects, project, under, depth, limit)
        except (Boundary, OSError) as exc:
            raise ValueError(f"Local inspection could not complete: {_reason(exc)}.") from None

    strict_local_arguments(mcp, "project_overview", _ModulesArgs, applies=_new_overview_args)

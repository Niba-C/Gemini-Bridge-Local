"""Exact-context Codex and unified patches, validated completely before any write."""
from __future__ import annotations

from dataclasses import dataclass, field
import re

from . import local_agent_fs as fs, local_snapshots as snapshots
from .local_agent_state import BridgeError
from .local_workspaces import resolve_workspace_path as resolve

HEADER = re.compile(r"\*\*\* (Add|Update|Delete) File: (.+)")
RANGE = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*")


@dataclass
class Hunk:
    lines: list = field(default_factory=list)
    offset: int | None = None
    anchor: str = ""
    at_end: bool = False


@dataclass
class FilePatch:
    action: str
    path: str
    destination: str | None = None
    hunks: list[Hunk] = field(default_factory=list)
    unified: bool = False


def _invalid():
    raise BridgeError("invalid_patch")


def _codex(lines):
    if lines[-1] != "*** End Patch":
        _invalid()
    i = 1
    while i < len(lines) - 1:
        match = HEADER.fullmatch(lines[i])
        if not match:
            _invalid()
        file = FilePatch(match[1].lower(), match[2])
        i += 1
        if file.action == "update" and lines[i].startswith("*** Move to: "):
            file.destination = lines[i][len("*** Move to: "):]
            if not file.destination:
                _invalid()
            i += 1
        hunk = None
        while i < len(lines)-1 and not HEADER.fullmatch(lines[i]):
            line = lines[i]
            i += 1
            if file.action == "delete":
                _invalid()
            if line.startswith("@@") and file.action == "update":
                if hunk and not hunk.lines:
                    _invalid()
                hunk = Hunk(anchor="" if RANGE.fullmatch(line) else line[2:].strip())
                file.hunks.append(hunk)
            elif line == "*** End of File" and hunk:
                hunk.at_end = True
            else:
                if not line or line[0] not in " +-" or (file.action == "add" and line[0] != "+"):
                    _invalid()
                if not hunk:
                    hunk = Hunk()
                    file.hunks.append(hunk)
                hunk.lines.append([line[0], line[1:], False])
        if ((hunk and not hunk.lines) or
                (file.action == "update" and not file.hunks and not file.destination)):
            _invalid()
        yield file


def _filename(raw, prefix):
    name = raw.split("\t", 1)[0]
    if not name or name.startswith('"'):
        _invalid()
    return None if name == "/dev/null" else name.removeprefix(prefix)


def _unified(lines):
    i = 0
    while i < len(lines):
        if lines[i].startswith(("diff --git ", "index ", "new file mode ", "deleted file mode ",
                                "similarity index ", "rename from ", "rename to ")):
            i += 1
            continue
        if i + 1 >= len(lines) or not lines[i].startswith("--- ") or not lines[i+1].startswith("+++ "):
            _invalid()
        old = _filename(lines[i][4:], "a/")
        new = _filename(lines[i+1][4:], "b/")
        if not old and not new:
            _invalid()
        file = FilePatch("add" if not old else "delete" if not new else "update",
                         old or new, new if old and new and old != new else None, unified=True)
        i += 2
        while i < len(lines) and lines[i].startswith("@@"):
            match = RANGE.fullmatch(lines[i])
            if not match:
                _invalid()
            start, before, new_start, after = map(int, (match[1], match[2] or "1", match[3], match[4] or "1"))
            if start == 0 and before or new_start == 0 and after:
                _invalid()
            hunk = Hunk(offset=start - int(before > 0))
            file.hunks.append(hunk)
            i += 1
            while before or after:
                if i >= len(lines) or not lines[i] or lines[i][0] not in " +-":
                    _invalid()
                prefix, text = lines[i][0], lines[i][1:]
                i += 1
                before -= prefix != "+"
                after -= prefix != "-"
                if before < 0 or after < 0:
                    _invalid()
                no_eol = i < len(lines) and lines[i] == "\\ No newline at end of file"
                if no_eol:
                    i += 1
                hunk.lines.append([prefix, text, no_eol])
        if not file.hunks and not file.destination:
            _invalid()
        yield file


def _apply(file, original):
    if file.action == "delete" and not file.unified:
        return ""
    eol = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines(keepends=True)
    normalized = [line.removesuffix("\n").removesuffix("\r") for line in lines]
    pos, out = 0, []
    for hunk in file.hunks:
        expected = [text for mark, text, _ in hunk.lines if mark != "+"]
        if hunk.offset is None:
            if hunk.anchor:
                anchor = next((i for i in range(pos, len(lines)) if normalized[i] == hunk.anchor), None)
                if anchor is None:
                    raise BridgeError("patch_context_mismatch", path=file.path, anchor=hunk.anchor)
                pos_before = pos
                pos = anchor + 1
                out.extend(lines[pos_before:pos])
            if not expected:
                start = len(lines) if hunk.at_end else pos
            else:
                choices = ([len(lines)-len(expected)] if hunk.at_end
                           else range(pos, len(lines)-len(expected)+1))
                start = next((i for i in choices if i >= pos and normalized[i] == expected[0]
                              and normalized[i:i+len(expected)] == expected), -1)
        else:
            start = hunk.offset
        if start < pos or start > len(lines) or normalized[start:start+len(expected)] != expected:
            raise BridgeError("patch_context_mismatch", path=file.path)
        out.extend(lines[pos:start])
        pos = start
        for mark, text, no_eol in hunk.lines:
            if mark != "+":
                if file.unified and no_eol != (not lines[pos].endswith("\n")):
                    raise BridgeError("patch_context_mismatch", path=file.path)
                if mark == " ":
                    out.append(lines[pos])
                pos += 1
            else:
                out.append(text + ("" if no_eol else eol))
    out.extend(lines[pos:])
    result = "".join(out)
    if file.action == "delete" and result:
        raise BridgeError("incomplete_delete", path=file.path)
    return result


def apply_patch(state, patch, workspace=None):
    lines = patch.replace("\r\n", "\n").split("\n")
    if lines and not lines[-1]:
        lines.pop()
    if not lines:
        _invalid()
    files = list(_codex(lines) if lines[0] == "*** Begin Patch" else _unified(lines))
    if not 1 <= len(files) <= 256:
        _invalid()
    with snapshots.transaction(state):
        plans, details, used = [], [], 0
        for file in files:
            add = file.action == "add"
            source = resolve(state, file.path, workspace=workspace, need_write=True, allow_missing=add, kind="file")
            if add and source.path.exists():
                raise BridgeError("file_already_exists", path=file.path)
            target = source
            if file.destination is not None:
                target = resolve(state, file.destination, workspace=source.workspace, need_write=True,
                                 allow_missing=True, kind="file")
                if target.path.exists():
                    raise BridgeError("destination_exists", path=file.destination)
            original, digest = ("", None) if add else fs.original(source)
            final = _apply(file, original)
            data = final.encode() if file.action != "delete" else None
            used += len(original.encode()) + len(data or b"")
            if used > 96 << 20:
                raise BridgeError("patch_too_large")
            plans.append(snapshots.Change(target, data, move_from=source if file.destination else None,
                                          expected=digest))
            counts = [line[0] for h in file.hunks for line in h.lines]
            details.append(dict(path=target.rel_path, action="move" if file.destination else file.action,
                                added=counts.count("+"), removed=(len(original.splitlines())
                                if file.action == "delete" else counts.count("-")),
                                diff=fs.diff_summary(original, final, source.rel_path, target.rel_path)[:4096]))
        result = snapshots.commit(state, "apply_patch", plans)
        return dict(result, files=details)

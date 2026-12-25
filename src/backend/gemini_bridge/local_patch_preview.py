"""Read-only, bounded preflight for Local stdio's existing one-file patch path."""
from __future__ import annotations

import asyncio
from hashlib import sha256
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from .local_inspection import Boundary, Budget, READ_ONLY, _inspection, _json_bytes, _posix, _reason
from .project_edit import Edit, make_edit, unified

MAX_FILES = 4
MAX_FILE_BYTES = 64 * 1024
MAX_SOURCE_LINES = 8_192
MAX_FILE_EDITS = 8
MAX_BATCH_EDITS = 16
MAX_FRAGMENT_BYTES = 4 * 1024
MAX_FRAGMENT_LINES = 40
MAX_EDIT_BYTES = 24 * 1024
MAX_DIFF_BYTES = 3 * 1024
MAX_PREVIEW_BYTES = 16 * 1024


class PreviewFile(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    path: str
    expected_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    edits: Annotated[list[Edit], Field(min_length=1, max_length=MAX_FILE_EDITS)]


def _validate_edits(files):
    if sum(len(row.edits) for row in files) > MAX_BATCH_EDITS:
        raise Boundary("too_many_edits")
    used = 0
    for row in files:
        for edit in row.edits:
            for fragment in (edit.old_text, edit.new_text):
                if "\0" in fragment:
                    raise Boundary("invalid_text")
                size = len(fragment.encode("utf-8"))
                if size > MAX_FRAGMENT_BYTES or fragment.count("\n") >= MAX_FRAGMENT_LINES:
                    raise Boundary("fragment_too_large")
                used += size
                if used > MAX_EDIT_BYTES:
                    raise Boundary("edit_budget")


def _file_preview(parts, raw, request):
    digest = sha256(raw).hexdigest()
    if digest != request.expected_sha256:
        raise Boundary("stale_sha256")
    try:
        if b"\0" in raw:
            raise UnicodeError
        before = raw.decode("utf-8")
    except UnicodeError:
        raise Boundary("not_utf8_text") from None
    if before.count("\n") >= MAX_SOURCE_LINES:
        raise Boundary("too_many_source_lines")
    try:
        # The exact source matcher used in patch_at: preserve legacy CRLF,
        # whitespace fallback, match counts, start_line and overlap decisions.
        # Only human-readable matching hints are disabled here.
        after = make_edit(before, request.edits, include_hints=False)
    except ValueError:
        raise Boundary("edits_not_applicable") from None
    data = after.encode("utf-8")
    if len(data) > MAX_FILE_BYTES or after.count("\n") >= MAX_SOURCE_LINES:
        raise Boundary("result_too_large")
    path = _posix(parts)
    changed = before != after
    row = {"path": path, "changed": changed, "before_sha256": digest,
           "after_sha256": sha256(data).hexdigest(), "diff": None, "diff_omitted": changed}
    return row, unified(before, after, path) if changed else ""


def _preview(projects, project, files):
    _validate_edits(files)
    with _inspection(projects, project) as p:
        result: dict[str, Any] = {
            "project": p.name,
            "preview_only": True,
            "all_applicable": True,
            "files": [],
        }
        budget = Budget(MAX_FILES * MAX_FILE_BYTES)
        paths_seen = set()
        identities_seen = set()
        diffs = []
        for index, request in enumerate(files):
            try:
                parts = p.check_path(request.path)
                if (len(parts) == 1 and parts[0].casefold() == "check.py" and
                        "python" in projects.config["projects"][p.name]["tasks"]):
                    raise Boundary("path_not_allowed")
                allow_edit = getattr(projects, "allow_edit", None)
                if allow_edit is not None:
                    try:
                        allow_edit(p.name, _posix(parts))
                    except OSError:
                        raise Boundary("path_not_allowed") from None
                if parts in paths_seen:
                    raise Boundary("duplicate_file")
                raw, identity = p.read_checked(parts, budget, MAX_FILE_BYTES)
                if identity in identities_seen:
                    raise Boundary("duplicate_file")
                paths_seen.add(parts)
                identities_seen.add(identity)
                row, diff = _file_preview(parts, raw, request)
                row.update(index=index, status="previewed")
                result["files"].append(row)
                diffs.append((row, diff))
            except (Boundary, OSError) as exc:
                result["files"].append({"index": index, "status": "rejected", "reason": _reason(exc)})
                result["all_applicable"] = False

        # Base statuses and full-file digests take priority. Include only whole
        # display diffs, never a truncated fragment that resembles a usable patch.
        for row, diff in diffs:
            if _json_bytes(diff) > MAX_DIFF_BYTES:
                continue
            row["diff"], row["diff_omitted"] = diff, False
            if _json_bytes(result) > MAX_PREVIEW_BYTES:
                row["diff"], row["diff_omitted"] = None, bool(row["changed"])
        if _json_bytes(result) > MAX_PREVIEW_BYTES:
            raise Boundary("result_budget")
        return result


def register_local_patch_preview(mcp, projects):
    @mcp.tool(annotations=READ_ONLY)
    async def preview_project_patches(
        project: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
        files: Annotated[list[PreviewFile], Field(min_length=1, max_length=MAX_FILES)],
    ) -> dict[str, Any]:
        """Preview ordered exact-SHA text edits to 1–4 existing files in one registered project.
        Never writes, approves, or creates an execution plan. Use only if all_applicable.
        Actual changes require separate apply_project_patch calls, one file at a time.
        """
        try:
            return await asyncio.to_thread(_preview, projects, project, files)
        except (Boundary, UnicodeError) as exc:
            reason = str(exc) if isinstance(exc, Boundary) else "invalid_text"
            raise ValueError(f"Local patch preview could not complete: {reason}.") from None

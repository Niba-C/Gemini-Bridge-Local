"""Single-pass literal source/data search for the owner-installed Local profile."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .local_inspection import (
    Boundary, DiscoveryWalk, LocalReadPool, MAX_FILES, MAX_FILE_BYTES, MAX_LINE_BYTES, MAX_PATH_BYTES, MAX_RESULT_BYTES,
    MAX_SCAN_DEPTH, READ_ONLY, _fits, _inspection, _json_bytes, _posix, _reason,
    strict_local_arguments,
)

_MAX_QUERIES = 8
_MAX_QUERY_BYTES = 160
_MAX_HITS = 40
_MAX_PREVIEW_CHARS = 120
_MAX_BLOCKS = 8
_BLOCK_METADATA_RESERVE = 1280
_MAX_CONTEXT = 8
_DEFAULT_CONTEXT = 3
_PROJECT = r"^[a-zA-Z0-9_-]{1,64}$"
_QueryTerm = Annotated[str, Field(min_length=1, max_length=_MAX_QUERY_BYTES)]
_SearchScope = Annotated[str, Field(min_length=1, max_length=MAX_PATH_BYTES)]
_SearchMode = Literal["hits", "blocks"]
_Context = Annotated[int, Field(ge=0, le=_MAX_CONTEXT)]


class _SearchArgs(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
    project: str = Field(pattern=_PROJECT)
    queries: list[_QueryTerm] = Field(min_length=1, max_length=_MAX_QUERIES)
    under: _SearchScope = "."
    mode: _SearchMode = "hits"
    case_sensitive: bool = True
    limit: int = Field(default=20, ge=1, le=_MAX_HITS)
    context: _Context = _DEFAULT_CONTEXT

    @model_validator(mode="after")
    def context_only_in_blocks(self):
        if self.mode == "hits" and "context" in self.model_fields_set:
            raise ValueError("context requires blocks mode")
        return self


@dataclass(frozen=True, slots=True)
class _Snapshot:
    path: str
    sha256: str
    data: bytes | None
    total_lines: int


@dataclass(frozen=True, slots=True)
class _Hit:
    source: _Snapshot
    line: int
    column: int
    preview: str
    preview_start_column: int


def _queries(values):
    """Validate UTF-8 byte bounds before compiling literals; no caller regex."""
    for value in values:
        if not 1 <= len(value) <= _MAX_QUERY_BYTES:
            raise Boundary("invalid_query")
        try:
            size = len(value.encode("utf8"))
        except UnicodeError:
            raise Boundary("invalid_query") from None
        if (not value.strip() or size > _MAX_QUERY_BYTES or
                any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in value)):
            raise Boundary("invalid_query")


def _decode_source(data):
    if b"\x00" in data:
        raise Boundary("not_utf8_text")
    try:
        return data.decode("utf8")
    except UnicodeError:
        raise Boundary("not_utf8_text") from None


def _split_lines(text):
    if not text:
        return []
    lines = text.split("\n")
    if not lines[-1]:
        return [line.removesuffix("\r") for line in lines[:-1]]
    return [*(line.removesuffix("\r") for line in lines[:-1]), lines[-1]]


def _source_lines(data):
    return _split_lines(_decode_source(data))


def _new_result(project, parts, mode, number):
    return {
        "project": project, "under": _posix(parts), "mode": mode, "scope": "source_and_data",
        "complete": False, "scan_complete": False, "matches_complete": False, "context_complete": True,
        "limits": [], "files_attempted": 0, "skipped": 0, "entries_seen": 0, "files": [],
        "queries": [{"index": i, "status": "incomplete", "matches_seen": 0, "shown": 0, "hits": []}
                    for i in range(number)],
    }


def _scan(walk, parts, inherited, patterns, any_pattern, queues, counts, limit, result):
    single = len(patterns) == 1
    for rel, dir_fd, name, info, dir_before in walk.scan_source_files(parts, inherited, MAX_SCAN_DEPTH, MAX_FILE_BYTES):
        if result["files_attempted"] >= MAX_FILES:
            raise Boundary("file_count")
        result["files_attempted"] += 1
        try:
            raw = walk.read_scanned_file(dir_fd, name, info, dir_before, walk.budget, MAX_FILE_BYTES)
            text = _decode_source(raw)
        except (Boundary, OSError) as exc:
            code = _reason(exc)
            if code in walk.stop_codes:
                raise Boundary(code) from None
            walk.limitations.add(code)
            walk.skipped += 1
            continue
        if any_pattern.search(text) is None:
            continue
        lines = _split_lines(text)
        relative = _posix(rel)
        source = None
        for j, line in enumerate(lines, 1):
            if j % 128 == 1:
                walk.tick()
            if not single and any_pattern.search(line) is None:
                continue
            for index, pattern in enumerate(patterns):
                match = pattern.search(line)
                if match is None:
                    continue
                counts[index] += 1
                if len(queues[index]) >= limit:
                    continue
                if source is None:
                    # Only the blocks view retains bytes, and the entire
                    # request's unique snapshots share the existing input cap.
                    source = _Snapshot(relative, sha256(raw).hexdigest(),
                                       raw if result["mode"] == "blocks" else None, len(lines))
                column = match.start() + 1
                start = max(0, match.start() - 30)
                snippet = line[start:start + _MAX_PREVIEW_CHARS]
                queues[index].append(_Hit(source, j, column, snippet, start + 1))


def _round_robin(lanes):
    for offset in range(max(map(len, lanes), default=0)):
        for index, lane in enumerate(lanes):
            if offset < len(lane):
                yield index, lane[offset]


def _show_hits(result, lanes, limit, walk):
    # First retain compact locations with fair round-robin allocation. Add
    # optional previews only after all retained positions and file hashes fit.
    files = {}
    retained = []
    reserve = _BLOCK_METADATA_RESERVE if result["mode"] == "blocks" else 768
    for qindex, hit in _round_robin(lanes):
        if len(retained) >= limit:
            break
        if walk.stop is not None and walk.stop.is_set():
            raise Boundary("cancelled")
        path = hit.source.path
        new_file = path not in files
        file_index = len(files) if new_file else files[path]
        if new_file:
            result["files"].append({"path": path, "sha256": hit.source.sha256})
        shown = result["queries"][qindex]["hits"]
        item = {"id": len(retained), "file": file_index, "line": hit.line, "column": hit.column}
        shown.append(item)
        if _json_bytes(result) + reserve > MAX_RESULT_BYTES:
            shown.pop()
            if new_file:
                result["files"].pop()
            walk.limitations.add("result_budget")
            continue
        if new_file:
            files[path] = file_index
        retained.append((item, hit))
    return retained


def _add_previews(result, retained, covered=frozenset()):
    for location, hit in retained:
        if location["id"] in covered:
            continue
        location["preview"] = hit.preview
        if hit.preview_start_column != 1:
            location["preview_start_column"] = hit.preview_start_column
        if not _fits(result):
            del location["preview"]
            location.pop("preview_start_column", None)


@dataclass(slots=True)
class _Window:
    file: int
    source: _Snapshot
    start: int
    end: int
    hit_ids: list[int]


def _plan_windows(retained, context):
    by_version = {}
    for loc, hit in retained:
        key = (loc["file"], hit.source.path, hit.source.sha256)
        by_version.setdefault(key, []).append((loc["id"], hit))
    merged = []
    for (file_index, _, _), locs in by_version.items():
        previous = None
        for hit_id, hit in sorted(locs, key=lambda item: (item[1].line, item[0])):
            lo = max(1, hit.line - context)
            hi = min(hit.source.total_lines, hit.line + context)
            if previous is not None and lo <= previous.end + 1:
                previous.end = max(previous.end, hi)
                previous.hit_ids.append(hit_id)
            else:
                previous = _Window(file_index, hit.source, lo, hi, [hit_id])
                merged.append(previous)
    # Retain blocks in the same priority order as the round-robin hits,
    # rather than letting the first/sort-earliest file take all blocks.
    return sorted(merged, key=lambda window: min(window.hit_ids))


def _window_contents(windows, walk):
    groups = {}
    for rank, window in enumerate(windows):
        key = (window.file, window.source.path, window.source.sha256)
        groups.setdefault(key, []).append((rank, window))
    material = {}
    for group in groups.values():
        if walk.stop is not None and walk.stop.is_set():
            raise Boundary("cancelled")
        data = group[0][1].source.data
        assert data is not None
        # Each file is decoded once for projection. Stored windows for a file
        # are disjoint and total retained source is bounded by the scan budget.
        source_lines = _source_lines(data)
        for rank, window in group:
            lines = source_lines[window.start - 1:window.end]
            if any(len(line.encode("utf8")) > MAX_LINE_BYTES for line in lines):
                material[rank] = None
            else:
                material[rank] = lines
    return material


def _add_blocks(result, retained, context, walk):
    result["blocks"] = []
    covered = set()
    reasons = {}
    continuations = []
    windows = _plan_windows(retained, context)
    material = _window_contents(windows, walk)
    for rank, window in enumerate(windows):
        if walk.stop is not None and walk.stop.is_set():
            raise Boundary("cancelled")
        lines = material[rank]
        if lines is None:
            code = "line_too_long"
        elif len(result["blocks"]) >= _MAX_BLOCKS:
            code = "block_limit"
        else:
            block = {"file": window.file, "start_line": window.start, "end_line": window.end,
                     "lines": lines, "hit_ids": sorted(window.hit_ids)}
            result["blocks"].append(block)
            # Keep room for all affected hit IDs, fixed reasons, and flags.
            if _json_bytes(result) + _BLOCK_METADATA_RESERVE <= MAX_RESULT_BYTES:
                covered.update(window.hit_ids)
                continue
            result["blocks"].pop()
            code = "result_budget"
        reasons.setdefault(code, []).extend(window.hit_ids)
        if code != "line_too_long":
            continuations.append(window)
    for code in reasons:
        walk.limitations.add(code)
    if reasons:
        result["context_reasons"] = {k: sorted(v) for k, v in sorted(reasons.items())}
    result["context_complete"] = not reasons
    return covered, continuations


def _continuation_reads(result, pending, walk):
    if not pending:
        return
    items = []
    result["next_reads"] = items
    for window in pending:
        if walk.stop is not None and walk.stop.is_set():
            raise Boundary("cancelled")
        if len(items) >= _MAX_BLOCKS:
            break
        # Do not suggest a known overlong line. The legacy reader still
        # applies its original independent per-item and response budgets.
        items.append({"path": window.source.path, "start_line": window.start,
                      "max_lines": min(window.end - window.start + 1, 200),
                      "expected_sha256": window.source.sha256})
        if not _fits(result):
            items.pop()
    if not items:
        del result["next_reads"]


def _search_many(projects, args, *, stop=None, clock=None):
    _queries(args.queries)
    # Duplicate literal requests use the same matcher and bounded hit queue;
    # their original positions remain distinct in the response.
    distinct = list(dict.fromkeys(args.queries))
    indexes = {query: index for index, query in enumerate(distinct)}
    flags = 0 if args.case_sensitive else re.IGNORECASE
    patterns = [re.compile(re.escape(query), flags) for query in distinct]
    any_pattern = patterns[0] if len(patterns) == 1 else re.compile("|".join(re.escape(q) for q in distinct), flags)
    queues = [[] for _ in distinct]
    counts = [0] * len(distinct)
    with _inspection(projects, args.project) as p:
        walk = DiscoveryWalk(p, stop=stop, clock=clock)
        parts = p.check_path(args.under, directory=True)
        result = _new_result(p.name, parts, args.mode, len(args.queries))
        scope_error = False
        try:
            parts, inherited = walk.scope(args.under)
        except (Boundary, OSError) as exc:
            code = _reason(exc)
            if code in {"path_not_allowed", "workspace_changed", "cancelled"}:
                raise Boundary(code) from None
            walk.limitations.add(code if code in walk.stop_codes or code == "ignore_unavailable"
                                 else "scope_not_available")
            scope_error = code != "deadline"
        else:
            try:
                _scan(walk, parts, inherited, patterns, any_pattern, queues, counts, args.limit, result)
                # The last matcher or read may consume the final time slice;
                # an exhausted iterator alone does not prove complete coverage.
                walk.tick()
            except Boundary as exc:
                if str(exc) in {"workspace_changed", "cancelled"}:
                    raise
                walk.limitations.add(str(exc))
            # Always re-verify observed directories and ignore rules before returning
            # even partial results (file_count, input_budget, entry_budget, deadline).
            walk.verify_scan_unchanged()
        scan_complete = not walk.limitations
        lanes = [queues[indexes[query]] for query in args.queries]
        observed = [counts[indexes[query]] for query in args.queries]
        if sum(observed) > args.limit:
            walk.limitations.add("match_limit")
        for q, count in zip(result["queries"], observed):
            q["matches_seen"] = count
            q["status"] = ("matched" if count else "no_match" if scan_complete else
                           "error" if scope_error else "incomplete")
        retained = _show_hits(result, lanes, args.limit, walk)
        for q in result["queries"]:
            q["shown"] = len(q["hits"])
        matches_complete = len(retained) == sum(observed)
        covered, pending = (frozenset(), ())
        if args.mode == "blocks":
            covered, pending = _add_blocks(result, retained, args.context, walk)
        result.update(scan_complete=scan_complete, matches_complete=matches_complete,
                      complete=scan_complete and matches_complete and result["context_complete"],
                      limits=walk.limited_names(), entries_seen=walk.entries, skipped=walk.skipped)
        _add_previews(result, retained, covered)
        _continuation_reads(result, pending, walk)
        if not _fits(result):
            raise Boundary("result_budget")
        return result


def register_local_search_many(mcp, projects, pool=None):
    pool = LocalReadPool() if pool is None else pool

    @mcp.tool(annotations=READ_ONLY)
    async def search_many(
        project: Annotated[str, Field(pattern=_PROJECT)],
        queries: Annotated[list[_QueryTerm], Field(min_length=1, max_length=_MAX_QUERIES)],
        under: _SearchScope = ".",
        mode: _SearchMode = "hits",
        case_sensitive: bool = True,
        limit: Annotated[int, Field(ge=1, le=_MAX_HITS)] = 20,
        context: _Context = _DEFAULT_CONTEXT,
    ) -> dict[str, Any]:
        """Find 1–8 literal terms. Context is only for blocks mode. Narrow under if scanning is incomplete."""
        extra = {"context": context} if mode == "blocks" else {}
        args = _SearchArgs(project=project, queries=queries, under=under, mode=mode,
                           case_sensitive=case_sensitive, limit=limit, **extra)
        try:
            return await pool.run(_search_many, projects, args)
        except (Boundary, OSError) as exc:
            raise ValueError(f"Local search could not complete: {_reason(exc)}.") from None

    strict_local_arguments(mcp, "search_many", _SearchArgs)
    # A conditional default must not be advertised as applying to hits.
    # Omitted context still means three lines in blocks mode.
    tool = mcp._tool_manager.get_tool("search_many")
    tool.parameters["properties"]["context"].pop("default", None)

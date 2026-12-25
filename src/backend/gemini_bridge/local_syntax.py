"""Parse a few explicit text formats without running project code or config."""
from __future__ import annotations

import asyncio
import ast
from codecs import BOM_UTF8
import json
import re
import sys
from threading import Lock
import tomllib
from typing import Annotated, Any, Literal
import warnings

from pydantic import BaseModel, ConfigDict, Field

from .local_inspection import Boundary, Budget, DiscoveryWalk, READ_ONLY, _inspection, _json_bytes, _posix, _reason

MAX_ITEMS = 8
MAX_FILE_BYTES = 32 * 1024
MAX_BATCH_BYTES = 128 * 1024
MAX_RESULT_BYTES = 16 * 1024
MAX_PHYSICAL_LINES = 2048
MAX_LINE_BYTES = 8192
MAX_STRUCTURE = 2048
MAX_NESTING = 64
_JSON_STRUCTURE = frozenset(b"[]{},:")
_OTHER_STRUCTURE = frozenset(b"[]{}()+-*/=,:.;\\|&^~!%<>@")
_PYTHON_DECIMAL_RUN = re.compile(rb"[0-9_]+")
_PYTHON_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)")
_PYTHON_BLANK_OR_COMMENT = re.compile(rb"^[ \t\f]*(?:[#\r]|$)")
_TOML_LOCATION = re.compile(r" \(at line ([0-9]+), column ([0-9]+)\)$")
_AST_WARNINGS = Lock()

SyntaxFormat = Literal["python", "json", "toml", "yaml", "javascript", "typescript", "jsx", "tsx"]
_EXTENDED_FORMATS = frozenset({"yaml", "javascript", "typescript", "jsx", "tsx"})


class SyntaxFile(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    path: str
    format: SyntaxFormat


class _NonstandardJSON(ValueError):
    pass


def _admit(raw, format):
    lines = raw.split(b"\n")
    logical = len(lines) - int(lines[-1] == b"")
    if logical > MAX_PHYSICAL_LINES or any(len(line) > MAX_LINE_BYTES for line in lines):
        raise Boundary("complexity_budget")
    if format in _EXTENDED_FORMATS:
        return

    # Python's decimal conversion limit can reject lexically valid long
    # literals. Avoid calling parser capacity errors language syntax errors.
    # Do NOT apply this to JSON, whose valid numeric lexemes are not converted.
    if format == "python" and any(m.end() - m.start() >= 4000 for m in _PYTHON_DECIMAL_RUN.finditer(raw)):
        raise Boundary("complexity_budget")
    punctuation = _JSON_STRUCTURE if format == "json" else _OTHER_STRUCTURE
    quoted = escaped = False
    structure = depth = 0
    for value in raw:
        if format == "json":
            if quoted:
                if escaped:
                    escaped = False
                elif value == 92:  # JSON backslash
                    escaped = True
                elif value == 34:
                    quoted = False
                continue
            if value == 34:
                quoted = True
                continue
        # For Python and TOML, a conservative byte-level budget includes
        # punctuation even in a string or comment. It is not a parser.
        if value in punctuation:
            structure += 1
            if structure > MAX_STRUCTURE:
                raise Boundary("complexity_budget")
            if value in b"[{(":
                depth += 1
                if depth > MAX_NESTING:
                    raise Boundary("complexity_budget")
            elif value in b"]})":
                depth = max(0, depth - 1)


def _location(line, column):
    location = {}
    if type(line) is int and 0 < line <= MAX_FILE_BYTES + 1:
        location["line"] = line
    if type(column) is int and 0 < column <= MAX_FILE_BYTES + 1:
        location["column"] = column
    return location


def _syntax_error(code="invalid_syntax", location=None):
    return {"status": "syntax_error", "reason": code, **(location or {})}


def _literal_error(_):
    # json.loads calls this only for an unquoted nonstandard token.
    raise _NonstandardJSON


def _check_json(source):
    duplicates = 0

    def count_duplicates(pairs):
        nonlocal duplicates
        keys = set()
        for key, _ in pairs:
            if key in keys:
                duplicates += 1
            keys.add(key)
        # Syntax-only. Do not select which value a repeated key "means".
        return None

    try:
        json.loads(source, strict=True, parse_constant=_literal_error,
                   parse_int=lambda _: None, parse_float=lambda _: None,
                   object_pairs_hook=count_duplicates)
    except _NonstandardJSON:
        return _syntax_error("nonfinite_literal")
    except json.JSONDecodeError as exc:
        return _syntax_error(location=_location(exc.lineno, exc.colno))
    return {"status": "parsed", "duplicate_key_occurrences": duplicates}


def _python_tree(source, tick=None):
    """Return an AST and optional syntax finding without importing project code."""
    try:
        # Keep both syntax and outline parser warnings out of logs and results.
        # Python 3.12 warning filters are process-wide. An expired outline also
        # avoids parsing if it spent its remaining time waiting for this lock.
        with _AST_WARNINGS, warnings.catch_warnings(action="ignore", category=SyntaxWarning):
            warnings.simplefilter("ignore", DeprecationWarning)
            if tick is not None:
                tick()
            tree = ast.parse(source, filename="<local-syntax>", mode="exec")
    except SyntaxError as exc:
        if (exc.msg.startswith("Exceeds the limit") or
                exc.msg in {"too many nested parentheses", "too many levels of indentation"}):
            raise Boundary("parser_capacity") from None
        return None, _syntax_error(location=_location(exc.lineno, exc.offset))
    except (RecursionError, ValueError, MemoryError, OverflowError, SystemError):
        raise Boundary("parser_capacity") from None
    return tree, None


def _check_python(source):
    _, error = _python_tree(source)
    return {"status": "parsed"} if error is None else error


def _check_toml(source):
    try:
        tomllib.loads(source)
    except tomllib.TOMLDecodeError as exc:
        line, column = getattr(exc, "lineno", None), getattr(exc, "colno", None)
        if line is None and column is None:
            # Python 3.12 has no structured location attributes. Parse only
            # a final numeric position; never expose its exception string.
            match = _TOML_LOCATION.search(str(exc))
            if match:
                line, column = int(match[1]), int(match[2])
        return _syntax_error(location=_location(line, column))
    return {"status": "parsed"}


def _python_encoding(raw):
    # Inspect only a Python encoding declaration in its normal header.
    # Never consult the codec registry with a name taken from project text.
    lines = raw.removeprefix(BOM_UTF8).split(b"\n", 2)
    cookie = _PYTHON_COOKIE.match(lines[0])
    if cookie is None and len(lines) > 1 and _PYTHON_BLANK_OR_COMMENT.match(lines[0]):
        cookie = _PYTHON_COOKIE.match(lines[1])
    if cookie is not None and cookie[1].lower().replace(b"_", b"-") not in {b"utf8", b"utf-8", b"utf-8-sig"}:
        raise Boundary("unsupported_encoding")
    return "utf-8-sig" if raw.startswith(BOM_UTF8) else "utf-8"


def _admitted_source(raw, format):
    if format == "python":
        encoding = _python_encoding(raw)
    elif format in _EXTENDED_FORMATS and raw.startswith(BOM_UTF8):
        encoding = "utf-8-sig"
    else:
        encoding = "utf-8"
    try:
        source = raw.decode(encoding)
    except UnicodeError:
        raise Boundary("not_utf8_text") from None
    _admit(raw, format)
    nul = source.find("\0")
    if nul >= 0:
        return None, _syntax_error("invalid_source_char", _location(
            source.count("\n", 0, nul) + 1, nul - source.rfind("\n", 0, nul)))
    return source, None


def _parse(raw, format):
    source, error = _admitted_source(raw, format)
    if error is not None:
        return error
    try:
        if format == "python":
            return _check_python(source)
        if format == "json":
            return _check_json(source)
        if format == "toml":
            return _check_toml(source)
        if format == "yaml":
            from .local_yaml import parse_yaml
            parsed = parse_yaml(source, max_depth=MAX_NESTING)
            if not parsed.ok:
                err = parsed.error or {}
                return _syntax_error(err.get("reason", "invalid_syntax"), _location(err.get("line"), err.get("column")))
            return {
                "status": "parsed",
                "duplicate_key_occurrences": len(parsed.duplicate_keys),
                "documents": len(parsed.documents),
            }
        if format in {"javascript", "typescript", "jsx", "tsx"}:
            from .local_js_ts import check_js_ts
            checked = check_js_ts(source, dialect=format, max_depth=MAX_NESTING)
            if not checked.ok:
                err = checked.error or {}
                return _syntax_error(err.get("reason", "invalid_syntax"), _location(err.get("line"), err.get("column")))
            return {"status": "parsed", "checker": "lexical_structural"}
    except (RecursionError, ValueError, MemoryError, OverflowError, SystemError):
        # Capacity and conversion guardrails are not syntax findings.
        raise Boundary("parser_capacity") from None
    raise Boundary("format_not_checked")


def _check(projects, project, files, trial_only=False):
    with _inspection(projects, project) as p:
        walk = DiscoveryWalk(p) if trial_only else None
        result: dict[str, Any] = {
            "project": p.name,
            "scope": "static_syntax_only",
            "python_grammar": f"{sys.version_info.major}.{sys.version_info.minor}",
            "json_duplicate_keys": "accepted_in_syntax_only",
            "files": [],
        }
        budget = Budget(MAX_BATCH_BYTES)
        for index, item in enumerate(files):
            row = {"index": index, "format": item.format}
            try:
                if walk is None:
                    parts = p.check_path(item.path)
                    raw = p.read(parts, budget, MAX_FILE_BYTES)
                else:
                    parts, raw = walk.read_source(item.path, budget, MAX_FILE_BYTES)
                parsed = _parse(raw, item.format)
                row.update(path=_posix(parts), **parsed)
            except (Boundary, OSError) as exc:
                row.update(status="not_checked", reason=_reason(exc))
            result["files"].append(row)
        if _json_bytes(result) > MAX_RESULT_BYTES:
            raise Boundary("result_budget")
        return result


def register_local_syntax(mcp, projects, *, trial_only=False):
    # Client cancellation cannot stop a running synchronous parser thread.
    # Hold each permit until the worker actually exits, not until the client
    # stops waiting. Keep strong references while a cancelled call drains.
    capacity = asyncio.Semaphore(2)
    running = set()

    def finished(worker):
        running.discard(worker)
        capacity.release()
        if not worker.cancelled():
            worker.exception()  # Discard detached-work failures without logging source.

    @mcp.tool(annotations=READ_ONLY)
    async def check_project_syntax(
        project: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
        files: Annotated[list[SyntaxFile], Field(min_length=1, max_length=MAX_ITEMS)],
    ) -> dict[str, Any]:
        """Check syntax of 1–8 explicit relative Python, JSON, TOML, YAML, JavaScript, TypeScript, JSX, or TSX files.
        Reads only: no execution, imports of project modules, type/schema checking, or config application.
        A parsed result confirms syntax only; inspect every file's status.
        """
        try:
            await capacity.acquire()
            try:
                worker = asyncio.create_task(asyncio.to_thread(_check, projects, project, files, trial_only))
            except BaseException:
                capacity.release()
                raise
            running.add(worker)
            worker.add_done_callback(finished)
            return await asyncio.shield(worker)
        except Boundary as exc:
            raise ValueError(f"Local syntax check could not complete: {exc}.") from None

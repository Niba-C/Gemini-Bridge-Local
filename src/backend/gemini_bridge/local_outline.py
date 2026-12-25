"""Bounded read-only Python AST navigation over explicit local files."""
from __future__ import annotations

import ast
from codecs import BOM_UTF8
from collections import defaultdict, deque
from dataclasses import dataclass, field
from hashlib import sha256
import keyword
import re
from typing import Annotated, Any
import unicodedata

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .local_inspection import (
    Boundary, Budget, DiscoveryWalk, LocalReadPool, READ_ONLY, _inspection,
    _json_bytes, _posix, _reason, strict_local_arguments,
)
from .local_syntax import (
    MAX_BATCH_BYTES, MAX_FILE_BYTES, MAX_ITEMS, MAX_RESULT_BYTES,
    _admitted_source, _python_tree,
)

ProjectName = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]{1,64}$")]
FocusName = Annotated[str, Field(min_length=1, max_length=128)]
Digest = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]
MAX_AST_NODES = 8192
CAPS = {"symbols": 64, "imports": 32, "references": 32, "uncertainties": 16}
CAP_REASON = {
    "symbols": "symbol_count", "imports": "import_count",
    "references": "reference_count", "uncertainties": "uncertainty_count",
}
_BARE_CR = re.compile(rb"\r(?!\n)")
_TAGS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_FAILURE = "Local code outline could not complete: "
# Enough to add budget markers for every row after assembling base metadata.
_RESULT_RESERVE = 768


def _focus(value: str) -> str:
    parts = value.split(".")
    if (not parts or any(not part.isidentifier() or keyword.iskeyword(part) for part in parts)
            or len(value.encode("utf-8")) > 128):
        raise ValueError("invalid_focus")
    return ".".join(unicodedata.normalize("NFKC", part) for part in parts)


class OutlineFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    path: Annotated[str, Field(min_length=1, max_length=512)]
    expected_sha256: Digest = ""  # omitted only; explicit empty/null fails preflight


class _OutlineArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    project: ProjectName
    files: Annotated[list[OutlineFile], Field(min_length=1, max_length=MAX_ITEMS)]
    focus: FocusName = ""  # omitted only; explicit empty/null fails preflight

    @field_validator("focus")
    @classmethod
    def valid_focus(cls, value):
        _focus(value)
        return value


@dataclass(eq=False)
class _Scope:
    parent: _Scope | None = None
    qualified: str = ""
    kind: str = "module"
    bindings: dict[str, list[str | None]] = field(default_factory=lambda: defaultdict(list))
    uncertain_binding: set[str] = field(default_factory=set)
    deleted: set[str] = field(default_factory=set)
    wildcard: bool = False

    def lookup(self):
        scope: _Scope | None = self
        while scope is not None:
            yield scope
            child, scope = scope, scope.parent
            # Class namespaces are not closures of their methods, nested
            # classes, and comprehensions. Python can still dispatch to the
            # class via an object; that is an explicit attribute candidate.
            if scope is not None and scope.kind == "class" and child.kind != "module":
                scope = scope.parent


def _position(node, lines, first_shift):
    start, end = node.lineno, node.end_lineno or node.lineno
    return {
        "line": start,
        "column": len(lines[start - 1][:node.col_offset].decode("utf-8")) + 1 + (first_shift if start == 1 else 0),
        "end_line": end,
        "end_column": len(lines[end - 1][:node.end_col_offset].decode("utf-8")) + 1 + (first_shift if end == 1 else 0),
    }


def _name_chain(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return tuple(reversed(parts))
    return ()


def _named_focus(focus, name):
    # Import edges retain their dots for display. A relative module is not
    # resolved to any project package.
    name = name.lstrip(".")
    return name == focus or ("." not in focus and name.rsplit(".", 1)[-1] == focus)


def _parameter_names(arguments):
    names = [p.arg for p in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)]
    return names + [p.arg for p in (arguments.vararg, arguments.kwarg) if p is not None]


def _import_edge(node, alias, scope, position, focus):
    if isinstance(node, ast.ImportFrom):
        module = node.module or ""
        level = node.level
        reference = "." * level + ((module + ".") if module else "") + alias.name
        bound = alias.asname or alias.name
    else:
        module, level, reference = alias.name, 0, alias.name
        bound = alias.asname or alias.name.split(".")[0]
    if bound == "*":
        scope.wildcard = True
    else:
        # Without "as", import a.b binds a, not a.b. The spelling potentially
        # referenced by usage a.b.f is still a.b.f, not a.b.b.f.
        binding_target = (bound if isinstance(node, ast.Import) and alias.asname is None
                          else reference)
        scope.bindings[bound].append(binding_target)
    return {
        **position(alias),
        "statement_line": node.lineno,
        "module": module,
        "level": level,
        "name": alias.name,
        "alias": alias.asname,
        "bound_as": bound,
        "scope": scope.qualified,
        "evidence": "syntax",
        **({"focus_match": any(_named_focus(focus, x) for x in (reference, bound))} if focus else {}),
    }


def _dynamic_reason(node, chain):
    if not isinstance(node, ast.Call):
        return None
    if not chain:
        return "indirect_call"
    leaf = chain[-1]
    if leaf in {"__import__", "import_module"}:
        return "dynamic_import"
    if leaf in {"getattr", "setattr", "delattr", "globals", "locals", "exec", "eval"}:
        return "dynamic_binding"
    return None


def _outline(tree, source, focus, tick, first_shift):
    # AST columns are UTF-8 byte offsets even when ast.parse received str.
    # With CRLF the CR precedes the delimiter, never a source-token column.
    lines = [line.removesuffix("\r").encode("utf-8") for line in source.split("\n")]
    def position(node):
        return _position(node, lines, first_shift)

    groups = {name: [] for name in CAPS}
    uses = []
    alias_calls = []
    stack = [(tree, _Scope(), False)]
    seen = 0
    while stack:
        node, scope, is_call = stack.pop()
        seen += 1
        if seen > MAX_AST_NODES:
            raise Boundary("complexity_budget")
        if seen % 64 == 1:
            tick()

        nested = None
        if isinstance(node, _TAGS):
            old_name = scope.qualified
            scope.bindings[node.name].append(None)
            name = f"{old_name}.{node.name}" if old_name else node.name
            kind = ("class" if isinstance(node, ast.ClassDef) else
                    "method" if scope.kind == "class" else "function")
            groups["symbols"].append({
                **position(node), "kind": kind, "name": node.name,
                "qualified": name, "parent": old_name, "evidence": "syntax",
                **({"async": True} if isinstance(node, ast.AsyncFunctionDef) else {}),
                **({"focus_match": _named_focus(focus, name)} if focus else {}),
            })
            nested = _Scope(scope, name, "class" if kind == "class" else "function")
            if kind != "class":
                for parameter in _parameter_names(node.args):
                    nested.bindings[parameter].append(None)
        elif isinstance(node, ast.Lambda):
            nested = _Scope(scope, scope.qualified, "lambda")
            for parameter in _parameter_names(node.args):
                nested.bindings[parameter].append(None)
        elif isinstance(node, _COMPREHENSIONS):
            nested = _Scope(scope, scope.qualified, "comprehension")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                groups["imports"].append(_import_edge(node, alias, scope, position, focus))
                if alias.name == "*":
                    groups["uncertainties"].append({
                        **position(alias), "reason": "star_import", "evidence": "unresolved",
                    })
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            scope.uncertain_binding.update(node.names)
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                scope.bindings[node.id].append(None)
            elif isinstance(node.ctx, ast.Del):
                scope.deleted.add(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
            name = node.rest if isinstance(node, ast.MatchMapping) else node.name
            if name:
                scope.bindings[name].append(None)

        if focus and isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            uses.append((node, scope, is_call))
        if isinstance(node, ast.Call):
            chain = _name_chain(node.func)
            reason = _dynamic_reason(node, chain)
            if chain and reason is None:
                alias_calls.append((node.func, scope, chain))
            if reason:
                groups["uncertainties"].append({
                    **position(node.func), "reason": reason, "evidence": "unresolved",
                })

        children = []
        for attribute, value in ast.iter_fields(node):
            is_body = attribute == "body" or isinstance(node, _COMPREHENSIONS)
            child_scope = nested if nested is not None and is_body else scope
            call = isinstance(node, ast.Call) and attribute == "func"
            if isinstance(value, ast.AST):
                children.append((value, child_scope, call))
            elif isinstance(value, list):
                children.extend((ch, child_scope, False) for ch in value if isinstance(ch, ast.AST))
        stack.extend(reversed(children))

    for i, (node, scope, chain) in enumerate(alias_calls):
        if i % 64 == 0:
            tick()
        if any(alias and ".".join((alias, *chain[1:])) in {
                "importlib.import_module", "builtins.__import__",
        } for parent in scope.lookup() for alias in parent.bindings.get(chain[0], ())):
            groups["uncertainties"].append({
                **position(node), "reason": "dynamic_import", "evidence": "unresolved",
            })

    for i, (node, scope, is_call) in enumerate(uses):
        if i % 64 == 0:
            tick()
        chain = _name_chain(node)
        if chain:
            text = ".".join(chain)
            aliases, other_binding, unknown = [], False, False
            wildcard, deleted = False, False
            for parent in scope.lookup():
                wildcard |= parent.wildcard
                unknown |= chain[0] in parent.uncertain_binding
                deleted |= chain[0] in parent.deleted
                for entry in parent.bindings.get(chain[0], ()):
                    if entry is None:
                        other_binding = True
                    else:
                        aliases.append(entry)
        else:
            text = node.attr
            aliases, other_binding, unknown, wildcard, deleted = [], False, False, False, False

        mapped = {".".join((alias, *chain[1:])) for alias in aliases}
        matching = sorted(x for x in mapped if _named_focus(focus, x))
        if not _named_focus(focus, text) and not matching:
            continue
        kind = "call" if is_call else "attribute" if isinstance(node, ast.Attribute) else "name"
        unresolved = []
        if kind == "attribute" or isinstance(node, ast.Attribute):
            unresolved.append("attribute_dispatch")
        if other_binding and aliases:
            unresolved.append("shadowed_binding")
        if len(mapped) > 1:
            unresolved.append("ambiguous_binding")
        if wildcard:
            unresolved.append("star_import")
        if unknown:
            unresolved.append("global_or_nonlocal_binding")
        if deleted:
            unresolved.append("deleted_binding")
        groups["references"].append({
            **position(node), "kind": kind, "name": text,
            "scope": scope.qualified, "evidence": "candidate",
            **({"import_candidate": matching[0]} if len(matching) == 1 and not unresolved else {}),
            **({"unresolved": unresolved} if unresolved else {}),
        })
    tick()
    return groups


def _sort_key(row):
    return row["line"], row["column"], row["end_line"], row["end_column"]


def _project_result(result, groups, walker):
    order = ("symbols", "imports", "references", "uncertainties")
    queues = {key: [] for key in order}
    for row, group in zip(result["files"], groups, strict=True):
        if group is None:
            continue
        for key in order:
            candidates = sorted(group[key], key=lambda r: (not r.get("focus_match", False), _sort_key(r)))
            if len(candidates) > CAPS[key]:
                row["limits"].append(CAP_REASON[key])
            row[key] = []
            queues[key].append((row, deque(candidates[:CAPS[key]])))

    def insert(row, key, candidate):
        if walker.stop is not None and walker.stop.is_set():
            raise Boundary("cancelled")
        row[key].append(candidate)
        if _json_bytes(result) + _RESULT_RESERVE <= MAX_RESULT_BYTES:
            return
        row[key].pop()
        if "result_budget" not in row["limits"]:
            row["limits"].append("result_budget")

    def append_round_robin(key, accept_head=lambda _: True):
        active = deque((row, items) for row, items in queues[key] if items)
        while active:
            row, items = active.popleft()
            if not accept_head(items[0]):
                continue
            insert(row, key, items.popleft())
            if items:
                active.append((row, items))

    # Focus evidence should survive unrelated boilerplate in earlier files.
    for key in ("symbols", "imports"):
        append_round_robin(key, lambda r: r.get("focus_match", False))
    if result.get("focus"):
        append_round_robin("references")
    append_round_robin("uncertainties")
    for key in ("symbols", "imports"):
        append_round_robin(key)

    for row in result["files"]:
        if row.get("status") == "parsed":
            for key in order:
                row[key].sort(key=_sort_key)
            if row["limits"]:
                row["status"] = "partial"
    if walker.stop is not None and walker.stop.is_set():
        raise Boundary("cancelled")
    if walker.clock() >= walker.deadline:
        result["limits"] = ["deadline"]
    result["complete"] = not result.get("limits") and all(
        row["status"] == "parsed" for row in result["files"])
    if _json_bytes(result) > MAX_RESULT_BYTES:
        raise Boundary("result_budget")
    return result


def _code_outline(projects, project, files, focus="", *, stop=None, clock=None):
    with _inspection(projects, project) as selected:
        walker = DiscoveryWalk(selected, stop=stop, clock=clock)
        result = {
            "project": selected.name, "scope": "explicit_files_only",
            "files": [], "complete": False,
            **({"focus": focus} if focus else {}),
        }
        all_groups = []
        normalized = _focus(focus) if focus else ""
        budget = Budget(MAX_BATCH_BYTES)
        stop_reason = None
        for index, item in enumerate(files):
            row = {"index": index, "status": "not_checked", "language": "unknown",
                   "method": "none", "limits": []}
            result["files"].append(row)
            groups = None
            try:
                if stop_reason:
                    raise Boundary(stop_reason)
                walker.tick()
                # Even unsupported formats pass source admission without
                # reading their bodies or disclosing hidden/ignored names.
                if not item.path.endswith(".py"):
                    parts = walker.check_file(item.path)
                    language = {".js": "javascript", ".ts": "typescript"}.get(
                        "." + parts[-1].rsplit(".", 1)[-1], "unknown")
                    row.update(path=_posix(parts), status="unsupported",
                               language=language, reason="unsupported_language")
                else:
                    parts, raw = walker.read_source(item.path, budget, MAX_FILE_BYTES)
                    digest = sha256(raw).hexdigest()
                    row.update(path=_posix(parts), sha256=digest, language="python")
                    if item.expected_sha256 and digest != item.expected_sha256:
                        raise Boundary("digest_mismatch")
                    if _BARE_CR.search(raw):
                        raise Boundary("unsupported_newlines")
                    first_shift = int(raw.startswith(BOM_UTF8))
                    source, error = _admitted_source(raw, "python")
                    if error is None:
                        tree, error = _python_tree(source, tick=walker.tick)
                    walker.tick()
                    row.update(method="python_ast")
                    if error is None:
                        groups = _outline(tree, source, normalized, walker.tick, first_shift)
                        row.update(status="parsed")
                    else:
                        if first_shift and error.get("line") == 1 and "column" in error:
                            error["column"] += first_shift
                        row.update(error)
            except (Boundary, OSError) as exc:
                code = _reason(exc)
                if code in {"cancelled", "workspace_changed"}:
                    # A mixed snapshot of applicable rules may be misleading;
                    # abandon the response rather than retaining earlier rows.
                    raise Boundary(code) from None
                if code in {"deadline", "entry_budget"}:
                    stop_reason = code
                row.update(status="not_checked", reason=code)
            all_groups.append(groups)
        if stop is not None and stop.is_set():
            raise Boundary("cancelled")
        return _project_result(result, all_groups, walker)


def register_local_outline(mcp, projects, pool: LocalReadPool):
    @mcp.tool(annotations=READ_ONLY)
    async def code_outline(
        project: ProjectName,
        files: Annotated[list[OutlineFile], Field(min_length=1, max_length=MAX_ITEMS)],
        focus: FocusName = "",
    ) -> dict[str, Any]:
        """Outline 1–8 explicit relative Python files. Optional focus links syntax to usage candidates, not proven calls."""
        try:
            return await pool.run(_code_outline, projects, project, files, focus)
        except (Boundary, OSError) as exc:
            raise ValueError(_FAILURE + _reason(exc) + ".") from None

    strict_local_arguments(mcp, "code_outline", _OutlineArgs)
    # FastMCP reflects the Python absent-value sentinel. Do not advertise it:
    # the wire contract permits either omission or valid strings, not "".
    schema = mcp._tool_manager.get_tool("code_outline").parameters
    schema["properties"]["focus"].pop("default", None)
    schema["$defs"]["OutlineFile"]["properties"]["expected_sha256"].pop("default", None)

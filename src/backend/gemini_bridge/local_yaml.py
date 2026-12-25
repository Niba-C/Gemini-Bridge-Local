"""Bounded linear-time pure-Python YAML parser for static syntax and config diagnostics.

Zero external dependencies, zero code execution, rejects unsafe tags (e.g. !!python/*),
and enforces node/depth/logical-expansion budgets to prevent YAML billion-laughs bombs.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import re
from typing import Any

from .local_inspection import Boundary

_STANDARD_TAGS = frozenset({
    "!!str", "!!int", "!!float", "!!bool", "!!null", "!!seq", "!!map", "!!set", "!!omap", "!!binary",
    "tag:yaml.org,2002:str", "tag:yaml.org,2002:int", "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:bool", "tag:yaml.org,2002:null", "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:map", "tag:yaml.org,2002:set", "tag:yaml.org,2002:omap",
    "tag:yaml.org,2002:binary",
})
_SIMPLE_ESCAPES = frozenset("0abtnvfre \"/\\N_LP")
_BLOCK_HEADER_RE = re.compile(r"^([|>])([1-9]?[+-]?|[+-]?[1-9]?)(?:[ \t]+(?:#.*)?)?$")
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_OCT_RE = re.compile(r"^0o[0-7]+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+[eE][+-]?[0-9]+|[0-9]+\.[0-9]+[eE][+-]?[0-9]+)$")
_ANCHOR_RE = re.compile(r"^([A-Za-z0-9_-]+)(?:[ \t]+(.*)|$)")
_TAG_RE = re.compile(r"^(!![^\s,\[\]{}]+|!<[^>]+>|![^\s,\[\]{}]*)(?:[ \t]+(.*)|$)")
_DOC_MARKER_RE = re.compile(r"^(---|\.\.\.)(?:[ \t]+(.*)|$)")
_MAX_KEY_LEN = 48
_MAX_ALIAS_EXPANSIONS = 512


@dataclass
class YamlParseResult:
    ok: bool
    documents: list[Any] = field(default_factory=list)
    duplicate_keys: list[dict[str, Any]] = field(default_factory=list)
    error: dict[str, Any] | None = None


class _YamlSyntaxError(Exception):
    def __init__(self, reason: str, line: int, column: int = 1):
        self.reason = reason
        self.line = line
        self.column = column


def _safe_key(key: Any) -> str:
    text = str(key)
    cleaned = "".join(ch for ch in text if 32 <= ord(ch) < 127 or ord(ch) >= 160)
    return cleaned[:_MAX_KEY_LEN]


def _key_sig(key: Any) -> tuple[type, Any]:
    return (type(key), key)


def _strip_comment(text: str) -> str:
    """Strip inline YAML comment starting at ' #' or '\t#' outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return text[:i].rstrip(" \t")
        i += 1
    return text.rstrip(" \t")


def _parse_double_quoted(text: str, start: int, line_no: int) -> tuple[str, int]:
    """Parse a double-quoted scalar starting at text[start] == '\"'."""
    i = start + 1
    n = len(text)
    out: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
            nxt = text[i + 1]
            if nxt == "x":
                if i + 4 > n or not all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 4]):
                    raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
                out.append(chr(int(text[i + 2 : i + 4], 16)))
                i += 4
                continue
            if nxt == "u":
                if i + 6 > n or not all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 6]):
                    raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
                out.append(chr(int(text[i + 2 : i + 6], 16)))
                i += 6
                continue
            if nxt == "U":
                if i + 10 > n or not all(c in "0123456789abcdefABCDEF" for c in text[i + 2 : i + 10]):
                    raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
                code = int(text[i + 2 : i + 10], 16)
                if code > 0x10FFFF:
                    raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
                out.append(chr(code))
                i += 10
                continue
            if nxt == "\n":
                i += 2
                continue
            if nxt not in _SIMPLE_ESCAPES:
                raise _YamlSyntaxError("invalid_escape", line_no, i + 1)
            esc_map = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r", "e": "\x1b"}
            out.append(esc_map.get(nxt, nxt))
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise _YamlSyntaxError("unterminated_string", line_no, start + 1)


def _parse_single_quoted(text: str, start: int, line_no: int) -> tuple[str, int]:
    """Parse a single-quoted scalar starting at text[start] == \"'\"."""
    i = start + 1
    n = len(text)
    out: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "'":
            if i + 1 < n and text[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise _YamlSyntaxError("unterminated_string", line_no, start + 1)


def _coerce_plain_scalar(text: str) -> Any:
    if text == "" or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(text):
        try:
            return int(text)
        except ValueError:
            return text
    if _HEX_RE.match(text):
        return int(text, 16)
    if _OCT_RE.match(text):
        return int(text, 8)
    if _FLOAT_RE.match(text):
        try:
            return float(text)
        except ValueError:
            return text
    return text


def _find_mapping_colon(text: str) -> int:
    """Find unquoted ': ' or trailing ':' separating mapping key from value; -1 if none."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return -1
            elif ch == ":" and depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    return i
        i += 1
    return -1


def _has_bare_colon_no_space(text: str) -> bool:
    """Detect common YAML mistake 'key:value' at block mapping level (ignoring URLs/times)."""
    if text.startswith(('"', "'", "[", "{", "http://", "https://", "file://", "ssh://", "git://")):
        return False
    colon = text.find(":")
    if colon <= 0 or colon + 1 >= len(text):
        return False
    key = text[:colon]
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*$", key):
        return False
    if text[colon + 1] in (" ", "\t", ":"):
        return False
    if text[colon : colon + 3] == "://":
        return False
    return True


def _validate_tag(found_tag: str, line_no: int, col: int) -> None:
    if found_tag.startswith("!!"):
        if found_tag not in _STANDARD_TAGS:
            raise _YamlSyntaxError("unsafe_yaml_tag", line_no, col)
    elif found_tag.startswith("!<"):
        inner = found_tag[2:-1]
        if f"!<{inner}>" not in _STANDARD_TAGS and inner not in _STANDARD_TAGS:
            raise _YamlSyntaxError("unsafe_yaml_tag", line_no, col)
    else:
        if "/" in found_tag or "object" in found_tag.casefold() or "exec" in found_tag.casefold():
            raise _YamlSyntaxError("unsafe_yaml_tag", line_no, col)


def _extract_properties(text: str, line_no: int) -> tuple[str | None, str | None, str, int]:
    """Extract optional anchor (&name) and tag (!tag / !!tag) prefixes.
    Returns (anchor, tag, remainder, col_offset).
    """
    anchor: str | None = None
    tag: str | None = None
    col = 0
    rest = text
    while rest:
        if rest[0] in (" ", "\t"):
            stripped = rest.lstrip(" \t")
            col += len(rest) - len(stripped)
            rest = stripped
            continue
        if rest[0] == "&" and anchor is None:
            m = _ANCHOR_RE.match(rest[1:])
            if not m:
                raise _YamlSyntaxError("invalid_mapping_entry", line_no, col + 1)
            anchor = m.group(1)
            new_rest = m.group(2) or ""
            col += len(rest) - len(new_rest)
            rest = new_rest
            continue
        if rest[0] == "!" and tag is None:
            m = _TAG_RE.match(rest)
            if not m:
                raise _YamlSyntaxError("unsafe_yaml_tag", line_no, col + 1)
            found_tag = m.group(1)
            _validate_tag(found_tag, line_no, col + 1)
            tag = found_tag
            new_rest = m.group(2) or ""
            col += len(rest) - len(new_rest)
            rest = new_rest
            continue
        break
    return anchor, tag, rest, col


def _estimate_weight(obj: Any, budget: int) -> int:
    """Compute bounded structural weight of a parsed YAML value (stops at budget + 1)."""
    stack = [obj]
    weight = 0
    while stack:
        cur = stack.pop()
        weight += 1
        if weight > budget:
            return weight
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return weight


class _YamlParser:
    def __init__(self, source: str, *, max_depth: int, max_nodes: int):
        self.raw_lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.n = len(self.raw_lines)
        self.pos = 0
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.nodes = 0
        self.alias_expansions = 0
        self.anchors: dict[str, Any] = {}
        self.anchor_weights: dict[str, int] = {}
        self.duplicate_keys: list[dict[str, Any]] = []

    def _bump_node(self, count: int = 1) -> None:
        self.nodes += count
        if self.nodes > self.max_nodes:
            raise Boundary("complexity_budget")

    def _store_anchor(self, name: str, val: Any) -> None:
        self.anchors[name] = val
        self.anchor_weights[name] = _estimate_weight(val, self.max_nodes)

    def _deref_alias(self, name: str, line_no: int, col: int) -> Any:
        if not name or not re.match(r"^[A-Za-z0-9_-]+$", name) or name not in self.anchors:
            raise _YamlSyntaxError("undefined_alias", line_no, col)
        self.alias_expansions += 1
        if self.alias_expansions > _MAX_ALIAS_EXPANSIONS:
            raise Boundary("complexity_budget")
        # Charge logical expanded DAG weight to defeat billion-laughs alias amplification
        self._bump_node(self.anchor_weights.get(name, 1))
        return self.anchors[name]

    def _check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise Boundary("complexity_budget")

    def _leading_indent(self, line: str, line_no: int) -> int:
        indent = 0
        for ch in line:
            if ch == " ":
                indent += 1
            elif ch == "\t":
                raise _YamlSyntaxError("tab_indentation", line_no, indent + 1)
            else:
                break
        return indent

    def _skip_blank_and_comments(self) -> None:
        while self.pos < self.n:
            raw = self.raw_lines[self.pos]
            stripped = raw.lstrip(" ")
            if not stripped or stripped.startswith("#"):
                self.pos += 1
                continue
            if stripped.startswith("\t") and stripped.lstrip(" \t") and not stripped.lstrip(" \t").startswith("#"):
                raise _YamlSyntaxError("tab_indentation", self.pos + 1, len(raw) - len(stripped) + 1)
            if not stripped.lstrip(" \t") or stripped.lstrip(" \t").startswith("#"):
                self.pos += 1
                continue
            break

    def _peek_content(self) -> tuple[int, int, str] | None:
        self._skip_blank_and_comments()
        if self.pos >= self.n:
            return None
        raw = self.raw_lines[self.pos]
        line_no = self.pos + 1
        indent = self._leading_indent(raw, line_no)
        return line_no, indent, raw[indent:]

    def parse(self) -> list[Any]:
        docs: list[Any] = []
        while True:
            peek = self._peek_content()
            if peek is None:
                break
            line_no, indent, content = peek
            if indent == 0 and content.startswith("%"):
                self.pos += 1
                continue
            if indent == 0:
                m = _DOC_MARKER_RE.match(content)
                if m:
                    marker, rest = m.group(1), (m.group(2) or "").strip()
                    self.pos += 1
                    self.anchors.clear()
                    self.anchor_weights.clear()
                    if marker == "...":
                        continue
                    if rest and not rest.startswith("#"):
                        val = self._parse_inline_or_flow(rest, line_no, 4, depth=1, in_block=True)
                        docs.append(val)
                        continue
                    next_peek = self._peek_content()
                    if next_peek is None:
                        docs.append(None)
                        break
                    _, next_indent, next_content = next_peek
                    if next_indent == 0 and _DOC_MARKER_RE.match(next_content):
                        docs.append(None)
                        continue
                    docs.append(self._parse_block(next_indent, depth=1))
                    continue
            docs.append(self._parse_block(indent, depth=1))
            tail = self._peek_content()
            if tail is not None:
                t_line, t_indent, t_content = tail
                if t_indent == 0 and _DOC_MARKER_RE.match(t_content):
                    continue
                if t_indent != 0:
                    raise _YamlSyntaxError("bad_indentation", t_line, t_indent + 1)
                raise _YamlSyntaxError("invalid_mapping_entry", t_line, t_indent + 1)
        return docs

    def _parse_block(self, min_indent: int, *, depth: int) -> Any:
        self._check_depth(depth)
        peek = self._peek_content()
        if peek is None:
            return None
        line_no, indent, content = peek
        if indent < min_indent:
            return None
        if indent == 0 and _DOC_MARKER_RE.match(content):
            return None
        if content == "-" or content.startswith("- ") or content.startswith("-\t"):
            return self._parse_block_sequence(indent, depth=depth)
        colon = _find_mapping_colon(content)
        if colon >= 0:
            return self._parse_block_mapping(indent, depth=depth)
        if _has_bare_colon_no_space(content):
            raise _YamlSyntaxError("invalid_mapping_entry", line_no, indent + 1)
        self.pos += 1
        return self._parse_inline_or_flow(content, line_no, indent + 1, depth=depth, in_block=True)

    def _parse_block_sequence(self, seq_indent: int, *, depth: int) -> list[Any]:
        self._check_depth(depth)
        items: list[Any] = []
        while True:
            peek = self._peek_content()
            if peek is None:
                break
            line_no, indent, content = peek
            if indent == 0 and _DOC_MARKER_RE.match(content):
                break
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise _YamlSyntaxError("bad_indentation", line_no, indent + 1)
            if not (content == "-" or content.startswith("- ") or content.startswith("-\t")):
                break
            self._bump_node()
            self.pos += 1
            after = content[1:]
            ws_len = len(after) - len(after.lstrip(" "))
            if after.startswith("\t") and after.strip():
                raise _YamlSyntaxError("tab_indentation", line_no, seq_indent + 2)
            rest = after.lstrip(" \t")
            rest_no_comment = _strip_comment(rest)
            if not rest_no_comment:
                nxt = self._peek_content()
                if nxt is None or nxt[1] <= seq_indent:
                    items.append(None)
                else:
                    items.append(self._parse_block(nxt[1], depth=depth + 1))
                continue
            item_col = seq_indent + 1 + ws_len
            # Nested compact sequence "- - item"
            if rest_no_comment == "-" or rest_no_comment.startswith("- "):
                orig_idx = self.pos - 1
                saved = self.raw_lines[orig_idx]
                self.raw_lines[orig_idx] = (" " * item_col) + rest
                self.pos = orig_idx
                try:
                    items.append(self._parse_block_sequence(item_col, depth=depth + 1))
                finally:
                    self.raw_lines[orig_idx] = saved
                continue
            # Validate anchor/tag on sequence item BEFORE checking for compact mapping colon
            anchor, tag, remainder, off = _extract_properties(rest, line_no)
            colon = _find_mapping_colon(remainder)
            if colon >= 0 and not anchor and not tag:
                key, val, _ = self._parse_mapping_entry_from_text(remainder, line_no, item_col + off, depth=depth + 1)
                mapping: dict[Any, Any] = {key: val}
                explicit_sigs: set[tuple[type, Any]] = {_key_sig(key)}
                self._parse_mapping_tail(mapping, explicit_sigs, item_col + off, depth=depth + 1)
                items.append(mapping)
                continue
            if colon >= 0 and (anchor or tag):
                # e.g. "- !!str key: val" or "- &a key: val"
                key, val, _ = self._parse_mapping_entry_from_text(remainder, line_no, item_col + off, depth=depth + 1)
                mapping = {key: val}
                explicit_sigs = {_key_sig(key)}
                self._parse_mapping_tail(mapping, explicit_sigs, item_col + off, depth=depth + 1)
                if anchor:
                    self._store_anchor(anchor, mapping)
                items.append(mapping)
                continue
            val = self._parse_value_after_key(remainder, line_no, seq_indent, item_col + off, depth=depth + 1)
            if anchor:
                self._store_anchor(anchor, val)
            items.append(val)
        return items

    def _parse_block_mapping(self, map_indent: int, *, depth: int) -> dict[Any, Any]:
        self._check_depth(depth)
        mapping: dict[Any, Any] = {}
        explicit_sigs: set[tuple[type, Any]] = set()
        self._parse_mapping_tail(mapping, explicit_sigs, map_indent, depth=depth)
        return mapping

    def _parse_mapping_tail(
        self,
        mapping: dict[Any, Any],
        explicit_sigs: set[tuple[type, Any]],
        map_indent: int,
        *,
        depth: int,
    ) -> None:
        while True:
            peek = self._peek_content()
            if peek is None:
                break
            line_no, indent, content = peek
            if indent == 0 and _DOC_MARKER_RE.match(content):
                break
            if indent < map_indent:
                break
            if indent > map_indent:
                raise _YamlSyntaxError("bad_indentation", line_no, indent + 1)
            if content == "-" or content.startswith("- "):
                break
            colon = _find_mapping_colon(content)
            if colon < 0:
                raise _YamlSyntaxError("invalid_mapping_entry", line_no, indent + 1)
            self._bump_node()
            self.pos += 1
            key, val, key_col = self._parse_mapping_entry_from_text(content, line_no, indent, depth=depth)
            if key == "<<":
                if isinstance(val, dict):
                    for mk, mv in val.items():
                        if mk not in mapping:
                            mapping[mk] = mv
                elif isinstance(val, list):
                    for entry in val:
                        if isinstance(entry, dict):
                            for mk, mv in entry.items():
                                if mk not in mapping:
                                    mapping[mk] = mv
                continue
            sig = _key_sig(key)
            if sig in explicit_sigs:
                self.duplicate_keys.append({
                    "key": _safe_key(key),
                    "line": line_no,
                    "column": key_col + 1,
                })
            explicit_sigs.add(sig)
            mapping[key] = val

    def _parse_mapping_entry_from_text(
        self, text: str, line_no: int, base_col: int, *, depth: int
    ) -> tuple[Any, Any, int]:
        colon = _find_mapping_colon(text)
        raw_key = text[:colon].rstrip(" \t")
        after_colon = text[colon + 1 :].lstrip(" \t")
        key = self._parse_key(raw_key, line_no, base_col + 1)
        anchor, tag, remainder, off = _extract_properties(after_colon, line_no)
        val = self._parse_value_after_key(remainder, line_no, base_col, base_col + colon + 2 + off, depth=depth)
        if anchor:
            self._store_anchor(anchor, val)
        return key, val, base_col

    def _parse_key(self, raw_key: str, line_no: int, col: int) -> Any:
        if not raw_key:
            raise _YamlSyntaxError("invalid_mapping_entry", line_no, col)
        # Validate any anchor/tag prefix on mapping keys (blocks `!!python/object key: val`)
        _, _, key_body, off = _extract_properties(raw_key, line_no)
        if not key_body:
            raise _YamlSyntaxError("invalid_mapping_entry", line_no, col + off)
        if key_body[0] == '"':
            val, end = _parse_double_quoted(key_body, 0, line_no)
            if key_body[end:].strip():
                raise _YamlSyntaxError("invalid_mapping_entry", line_no, col + off + end)
            return val
        if key_body[0] == "'":
            val, end = _parse_single_quoted(key_body, 0, line_no)
            if key_body[end:].strip():
                raise _YamlSyntaxError("invalid_mapping_entry", line_no, col + off + end)
            return val
        return _coerce_plain_scalar(key_body)

    def _consume_plain_continuations(self, parent_indent: int, first_line: str) -> str:
        """Consume indented plain scalar continuation lines (e.g. `desc: hello\\n  world`)."""
        parts = [first_line]
        while self.pos < self.n:
            raw = self.raw_lines[self.pos]
            stripped_all = raw.strip(" \t")
            if not stripped_all or stripped_all.startswith("#"):
                break
            lead = 0
            for ch in raw:
                if ch == " ":
                    lead += 1
                else:
                    break
            if lead <= parent_indent:
                break
            rest = raw[lead:]
            if rest == "-" or rest.startswith("- ") or _find_mapping_colon(rest) >= 0:
                break
            if _DOC_MARKER_RE.match(rest):
                break
            parts.append(_strip_comment(rest))
            self.pos += 1
        return " ".join(parts)

    def _collect_multiline_quoted(self, first_rest: str, quote: str, start_line: int) -> tuple[str, int]:
        """Collect lines for a possibly multiline quoted scalar."""
        buf = [first_rest]
        cur_line = start_line
        while True:
            joined = "\n".join(buf)
            try:
                if quote == '"':
                    return _parse_double_quoted(joined, 0, start_line)
                return _parse_single_quoted(joined, 0, start_line)
            except _YamlSyntaxError as exc:
                if exc.reason != "unterminated_string" or self.pos >= self.n:
                    raise
                nxt = self.raw_lines[self.pos]
                if nxt.startswith("---") or nxt.startswith("..."):
                    raise
                self.pos += 1
                cur_line += 1
                buf.append(nxt.lstrip(" "))

    def _parse_value_after_key(
        self, remainder: str, line_no: int, parent_indent: int, col: int, *, depth: int
    ) -> Any:
        stripped = _strip_comment(remainder)
        if not stripped:
            nxt = self._peek_content()
            if nxt is None:
                return None
            _, next_indent, next_content = nxt
            if next_indent == 0 and _DOC_MARKER_RE.match(next_content):
                return None
            if next_indent == parent_indent and (next_content == "-" or next_content.startswith("- ")):
                return self._parse_block_sequence(next_indent, depth=depth + 1)
            if next_indent <= parent_indent:
                return None
            return self._parse_block(next_indent, depth=depth + 1)
        if _BLOCK_HEADER_RE.match(stripped):
            return self._parse_block_scalar(parent_indent)
        return self._parse_inline_or_flow(remainder, line_no, col, depth=depth + 1, in_block=True, parent_indent=parent_indent)

    def _parse_block_scalar(self, parent_indent: int) -> str:
        lines: list[str] = []
        block_indent: int | None = None
        while self.pos < self.n:
            raw = self.raw_lines[self.pos]
            if not raw.strip(" \t"):
                lines.append("")
                self.pos += 1
                continue
            # Count leading spaces only up to block_indent; tabs *inside* block content are valid
            # (very common in shell/Makefile scripts inside CI YAML).
            spaces = 0
            while spaces < len(raw) and raw[spaces] == " ":
                spaces += 1
            if block_indent is None:
                if spaces < len(raw) and raw[spaces] == "\t":
                    raise _YamlSyntaxError("tab_indentation", self.pos + 1, spaces + 1)
                if spaces <= parent_indent:
                    break
                block_indent = spaces
            else:
                if spaces < block_indent:
                    if spaces < len(raw) and raw[spaces] == "\t" and spaces > parent_indent:
                        # Indented tab line inside block scalar body is valid content
                        pass
                    else:
                        break
            lines.append(raw[block_indent:] if len(raw) >= block_indent else "")
            self.pos += 1
        self._bump_node()
        return "\n".join(lines).rstrip("\n")

    def _parse_inline_or_flow(
        self,
        text: str,
        line_no: int,
        col: int,
        *,
        depth: int,
        in_block: bool,
        parent_indent: int = 0,
    ) -> Any:
        self._check_depth(depth)
        anchor, tag, rest, off = _extract_properties(text, line_no)
        col += off
        if not rest or rest[0] == "#":
            return None
        if _BLOCK_HEADER_RE.match(_strip_comment(rest)):
            val = self._parse_block_scalar(max(-1, col - 2))
            if anchor:
                self._store_anchor(anchor, val)
            return val
        if rest[0] == "*":
            name = _strip_comment(rest[1:]).strip()
            return self._deref_alias(name, line_no, col)
        if rest[0] in "[{":
            val = self._parse_flow_collection(rest, line_no, col, depth=depth)
            if anchor:
                self._store_anchor(anchor, val)
            return val
        if rest[0] in ('"', "'"):
            q = rest[0]
            # Try single line first; if unterminated, allow multiline quoted scalar in block context
            if in_block:
                val, end = self._collect_multiline_quoted(rest, q, line_no)
            else:
                val, end = _parse_double_quoted(rest, 0, line_no) if q == '"' else _parse_single_quoted(rest, 0, line_no)
            joined_tail_idx = end
            if not in_block:
                tail = _strip_comment(rest[joined_tail_idx:])
                if tail:
                    raise _YamlSyntaxError("invalid_mapping_entry", line_no, col + end)
            if anchor:
                self._store_anchor(anchor, val)
            return val
        plain = _strip_comment(rest)
        if plain in ("]", "}"):
            raise _YamlSyntaxError("unmatched_delimiter", line_no, col)
        if in_block and plain:
            plain = self._consume_plain_continuations(parent_indent, plain)
        val = _coerce_plain_scalar(plain)
        if anchor:
            self._store_anchor(anchor, val)
        return val

    def _collect_flow_text(self, first_rest: str, start_line: int) -> tuple[str, list[int], list[int]]:
        """Collect possibly multi-line flow collection text until top-level delimiters balance."""
        buf = [first_rest]
        off_positions: list[int] = [0]
        off_lines: list[int] = [start_line]
        cur_len = len(first_rest) + 1
        stack: list[str] = []
        in_single = False
        in_double = False
        escaped = False
        line_idx = 0
        while True:
            segment = buf[-1]
            cur_line = start_line + line_idx
            i = 0
            n = len(segment)
            while i < n:
                ch = segment[i]
                if in_double:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_double = False
                elif in_single:
                    if ch == "'":
                        if i + 1 < n and segment[i + 1] == "'":
                            i += 1
                        else:
                            in_single = False
                else:
                    if ch == '"':
                        in_double = True
                    elif ch == "'":
                        in_single = True
                    elif ch == "#" and (i == 0 or segment[i - 1] in (" ", "\t")):
                        break
                    elif ch in "[{":
                        stack.append(ch)
                        if len(stack) > self.max_depth:
                            raise Boundary("complexity_budget")
                    elif ch in "]}":
                        if not stack or (ch == "]" and stack[-1] != "[") or (ch == "}" and stack[-1] != "{"):
                            raise _YamlSyntaxError("unmatched_delimiter", cur_line, i + 1)
                        stack.pop()
                        if not stack:
                            return "\n".join(buf), off_positions, off_lines
                i += 1
            if in_double or in_single:
                raise _YamlSyntaxError("unterminated_string", cur_line, 1)
            if self.pos >= self.n:
                raise _YamlSyntaxError("unclosed_delimiter", start_line, 1)
            next_raw = self.raw_lines[self.pos]
            self.pos += 1
            buf.append(next_raw)
            off_positions.append(cur_len)
            off_lines.append(start_line + line_idx + 1)
            cur_len += len(next_raw) + 1
            line_idx += 1

    def _parse_flow_collection(self, first_rest: str, line_no: int, col: int, *, depth: int) -> Any:
        text, off_positions, off_lines = self._collect_flow_text(first_rest, line_no)
        pos = 0
        n = len(text)

        def line_of(p: int) -> int:
            idx = bisect_right(off_positions, p) - 1
            return off_lines[max(0, idx)]

        def skip_ws():
            nonlocal pos
            while pos < n:
                ch = text[pos]
                if ch in " \t\n":
                    pos += 1
                elif ch == "#" and (pos == 0 or text[pos - 1] in " \t\n"):
                    while pos < n and text[pos] != "\n":
                        pos += 1
                else:
                    break

        def consume_flow_props(cur_line: int) -> str | None:
            nonlocal pos
            anchor: str | None = None
            while pos < n:
                skip_ws()
                if pos >= n:
                    break
                ch = text[pos]
                if ch == "!":
                    start = pos
                    if pos + 1 < n and text[pos + 1] == "<":
                        end = text.find(">", pos + 2)
                        if end < 0:
                            raise _YamlSyntaxError("unsafe_yaml_tag", cur_line, 1)
                        pos = end + 1
                    else:
                        while pos < n and text[pos] not in " \t\n,[]{}":
                            pos += 1
                    _validate_tag(text[start:pos], cur_line, 1)
                    continue
                if ch == "&" and anchor is None:
                    pos += 1
                    start = pos
                    while pos < n and text[pos] not in " \t\n,[]{}":
                        pos += 1
                    name = text[start:pos]
                    if not name or not re.match(r"^[A-Za-z0-9_-]+$", name):
                        raise _YamlSyntaxError("invalid_mapping_entry", cur_line, 1)
                    anchor = name
                    continue
                break
            return anchor

        def parse_node(cur_depth: int) -> Any:
            nonlocal pos
            self._check_depth(cur_depth)
            self._bump_node()
            skip_ws()
            cur_line = line_of(pos)
            anchor = consume_flow_props(cur_line)
            skip_ws()
            if pos >= n:
                if anchor:
                    self._store_anchor(anchor, None)
                    return None
                raise _YamlSyntaxError("unclosed_delimiter", cur_line, 1)
            ch = text[pos]
            cur_line = line_of(pos)
            if ch == "[":
                pos += 1
                out: list[Any] = []
                while True:
                    skip_ws()
                    if pos >= n:
                        raise _YamlSyntaxError("unclosed_delimiter", cur_line, 1)
                    if text[pos] == "]":
                        pos += 1
                        if anchor:
                            self._store_anchor(anchor, out)
                        return out
                    out.append(parse_node(cur_depth + 1))
                    skip_ws()
                    if pos >= n:
                        raise _YamlSyntaxError("unclosed_delimiter", cur_line, 1)
                    if text[pos] == ",":
                        pos += 1
                        continue
                    if text[pos] == "]":
                        pos += 1
                        if anchor:
                            self._store_anchor(anchor, out)
                        return out
                    raise _YamlSyntaxError("invalid_mapping_entry", line_of(pos), 1)
            if ch == "{":
                pos += 1
                out_map: dict[Any, Any] = {}
                seen_sigs: set[tuple[type, Any]] = set()
                while True:
                    skip_ws()
                    if pos >= n:
                        raise _YamlSyntaxError("unclosed_delimiter", cur_line, 1)
                    if text[pos] == "}":
                        pos += 1
                        if anchor:
                            self._store_anchor(anchor, out_map)
                        return out_map
                    key_line = line_of(pos)
                    consume_flow_props(key_line)
                    skip_ws()
                    k = parse_scalar_in_flow(key_line)
                    skip_ws()
                    if pos >= n or text[pos] != ":":
                        raise _YamlSyntaxError("invalid_mapping_entry", line_of(pos), 1)
                    pos += 1
                    skip_ws()
                    if pos < n and text[pos] in ",}":
                        v = None
                    else:
                        v = parse_node(cur_depth + 1)
                    sig = _key_sig(k)
                    if sig in seen_sigs:
                        self.duplicate_keys.append({
                            "key": _safe_key(k),
                            "line": key_line,
                            "column": 1,
                        })
                    seen_sigs.add(sig)
                    out_map[k] = v
                    skip_ws()
                    if pos >= n:
                        raise _YamlSyntaxError("unclosed_delimiter", cur_line, 1)
                    if text[pos] == ",":
                        pos += 1
                        continue
                    if text[pos] == "}":
                        pos += 1
                        if anchor:
                            self._store_anchor(anchor, out_map)
                        return out_map
                    raise _YamlSyntaxError("invalid_mapping_entry", line_of(pos), 1)
            val = parse_scalar_in_flow(cur_line)
            if anchor:
                self._store_anchor(anchor, val)
            return val

        def parse_scalar_in_flow(cur_line: int) -> Any:
            nonlocal pos
            skip_ws()
            if pos >= n:
                return None
            ch = text[pos]
            if ch == '"':
                val, end = _parse_double_quoted(text, pos, cur_line)
                pos = end
                return val
            if ch == "'":
                val, end = _parse_single_quoted(text, pos, cur_line)
                pos = end
                return val
            if ch == "*":
                start = pos + 1
                while pos + 1 < n and text[pos + 1] not in ",]}: \t\n":
                    pos += 1
                name = text[start : pos + 1]
                pos += 1
                return self._deref_alias(name, cur_line, 1)
            start = pos
            while pos < n and text[pos] not in ",]}\n":
                # Only treat ':' as mapping separator when followed by whitespace, delimiter, or EOF
                # (allows URLs like `{url: https://example.com}`).
                if text[pos] == ":" and (pos + 1 == n or text[pos + 1] in " \t\n,[]}"):
                    break
                if text[pos] == "#" and pos > start and text[pos - 1] in " \t":
                    break
                pos += 1
            raw = text[start:pos].strip()
            return _coerce_plain_scalar(raw)

        value = parse_node(depth)
        skip_ws()
        if pos < n:
            raise _YamlSyntaxError("invalid_mapping_entry", line_of(pos), 1)
        return value


def parse_yaml(source: str, *, max_depth: int = 64, max_nodes: int = 4096) -> YamlParseResult:
    """Safely parse YAML text into plain Python data structures with duplicate-key reporting."""
    parser = _YamlParser(source, max_depth=max_depth, max_nodes=max_nodes)
    try:
        docs = parser.parse()
    except _YamlSyntaxError as exc:
        return YamlParseResult(
            ok=False,
            documents=[],
            duplicate_keys=parser.duplicate_keys,
            error={"reason": exc.reason, "line": exc.line, "column": exc.column},
        )
    return YamlParseResult(ok=True, documents=docs, duplicate_keys=parser.duplicate_keys, error=None)

"""A2 pure planning and bounded observation of a registered Local edit trial."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from codecs import BOM_UTF8
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
from unicodedata import normalize

from .local_inspection import Boundary, Budget, DiscoveryWalk, MAX_IGNORE_BYTES, REGULAR, _file_state, _posix, _reason
from .local_edit_security import POLICY, RECORD_VERSION, SecurityRefusal, project_metadata

MAX_FILE = 262144
MAX_LINES = 16384
MAX_MATCHES = 32
MAX_DIFF = 8192
EXTENSIONS = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".json", ".toml", ".yaml", ".yml", ".md", ".txt", ".rst", ".tsv",
    ".html", ".css", ".scss", ".svg", ".sql", ".xml", ".csv", ".ini", ".cfg",
    ".c", ".h", ".cpp", ".hpp", ".cc", ".swift", ".rs", ".go",
    ".java", ".kt", ".rb", ".vue", ".svelte", ".sh", ".zsh",
})
EXTENSIONLESS_NAMES = frozenset({"makefile", "dockerfile", "license", "justfile"})
SAFE_DOTFILES = frozenset({
    ".gitignore", ".gitattributes", ".editorconfig",
    ".prettierrc", ".prettierrc.json", ".prettierrc.yml", ".prettierrc.yaml",
    ".eslintrc", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml",
    ".flake8", ".ruff.toml", ".python-version", ".nvmrc", ".node-version",
    ".dockerignore", ".pre-commit-config.yaml",
})
SAFE_DOTDIRS = frozenset({".github", ".vscode"})
SCOPE_REASONS = frozenset({
    "path_not_allowed", "scope_not_available", "file_unavailable", "not_regular_file", "ignore_unavailable",
    "not_found", "file_too_large", "deadline", "cancelled", "input_budget", "entry_budget",
    "directory_budget", "workspace_unavailable", "workspace_changed", "file_changed",
})


class DraftFailure(Exception):
    def __init__(self, reason, index=None):
        super().__init__(reason)
        self.reason, self.index = reason, index


def exact_json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def fold(value):
    return normalize("NFC", normalize("NFC", value).casefold())


def scope_reason(exc):
    if isinstance(exc, DraftFailure):
        return exc.reason
    safe = _reason(exc)
    return safe if safe in SCOPE_REASONS else "scope_not_available"


def parent_fact(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, getattr(info, "st_flags", 0)]


def leaf_fact(info):
    return parent_fact(info) + [info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


class ProjectProof(DiscoveryWalk):
    """Adds mutation-scope observations only; all project handles stay read-only."""

    def __init__(self, selected, *, registration, secret, stop,
                 allow_readme=False, allow_config_dotfiles=False, allow_nested_mkdir=False):
        super().__init__(selected, stop=stop)
        self._registration = registration
        self._secret = secret
        self._allow_readme = allow_readme
        self._allow_config_dotfiles = allow_config_dotfiles
        self._allow_nested_mkdir = allow_nested_mkdir

    def source_data(self, parts):
        name = parts[-1].casefold()
        if self._allow_readme and name == "readme.md":
            return True
        return super().source_data(parts)

    def _part_hidden(self, part, *, is_dir):
        if not super().hidden(part):
            return False
        if not self._allow_config_dotfiles:
            return True
        low = part.casefold()
        return low not in (SAFE_DOTDIRS if is_dir else SAFE_DOTFILES)

    def hidden(self, part):
        if not super().hidden(part):
            return False
        if self._allow_config_dotfiles:
            low = part.casefold()
            if low in SAFE_DOTDIRS or low in SAFE_DOTFILES:
                return False
        return True

    def _tag(self, fd, info, parts, role):
        try:
            return project_metadata(fd, info, parts=parts, role=role,
                                    registration=self._registration, secret=self._secret)
        except SecurityRefusal as exc:
            raise DraftFailure(str(exc)) from None

    def _allowed(self, path, kind):
        parts = self.p.check_path(path)
        if (re.match(r"^[A-Za-z]:", parts[0])
                or any(self._part_hidden(p, is_dir=(idx < len(parts) - 1 or kind == "mkdir"))
                       for idx, p in enumerate(parts))
                or not self.source_data(parts)):
            raise DraftFailure("scope_not_available")
        if kind != "mkdir":
            leaf = parts[-1]
            low_leaf = leaf.lower()
            suffix = leaf[leaf.rfind("."):].lower() if "." in leaf else ""
            if (suffix not in EXTENSIONS and low_leaf not in EXTENSIONLESS_NAMES
                    and not (self._allow_config_dotfiles and low_leaf in SAFE_DOTFILES)):
                raise DraftFailure("file_type_not_allowed")
        return parts

    def _strong_components(self, parts, fd, role):
        self.tick()
        info = os.fstat(fd)
        self._track_directory(parts, fd)
        tag = self._tag(fd, info, parts, role)
        if parent_fact(info) != parent_fact(os.fstat(fd)):
            raise DraftFailure("workspace_changed")
        return {"role": role, "fact": parent_fact(info), "tag": tag}

    def _parent(self, parts, *, directory, leaf):
        selected, inherited = self.scope(_posix(parts))
        if self.ignored(selected + (leaf,), directory, self.rules_at(selected, inherited)):
            raise DraftFailure("scope_not_available")
        chain = []
        for i, component in enumerate(parts):
            ancestor = parts[:i]
            with self.p.directory(ancestor) as fd:
                chain.append(self._strong_components(ancestor, fd, "root" if not i else "ancestor"))
                aliases = {n for n in self._entry_names(ancestor, fd) if fold(n) == fold(component)}
                if aliases != {component}:
                    raise DraftFailure("scope_not_available")
        with self.p.directory(parts) as fd:
            chain.append(self._strong_components(parts, fd, "direct_parent" if parts else "root_parent"))
            return chain, self._entry_names(parts, fd)

    def existing(self, path, budget=None):
        parts = self._allowed(path, "patch")
        chain, entries = self._parent(parts[:-1], directory=False, leaf=parts[-1])
        if {n for n in entries if fold(n) == fold(parts[-1])} != {parts[-1]}:
            raise DraftFailure("scope_not_available")
        _, presence = self._file_scope(path)
        with self.p.directory(parts[:-1]) as pfd:
            if self._strong_components(parts[:-1], pfd, chain[-1]["role"]) != chain[-1]:
                raise DraftFailure("workspace_changed")
            fd = os.open(parts[-1], REGULAR, dir_fd=pfd)
            try:
                info = os.fstat(fd)
                if _file_state(info) != presence:
                    raise DraftFailure("file_changed")
                tag = self._tag(fd, info, parts, "target_file")
                leaf = leaf_fact(info)
                data = None
                if budget is not None:
                    if info.st_size > MAX_FILE:
                        raise DraftFailure("file_too_large")
                    if info.st_size > budget.remaining:
                        raise DraftFailure("input_budget")
                    budget.remaining -= info.st_size
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        data = stream.read(info.st_size)
                    if len(data) != info.st_size:
                        raise DraftFailure("file_changed")
                after_info = os.fstat(fd)
                if leaf != leaf_fact(after_info) or tag != self._tag(fd, after_info, parts, "target_file"):
                    raise DraftFailure("file_changed")
            finally:
                os.close(fd)
            if chain[-1] != self._strong_components(parts[:-1], pfd, chain[-1]["role"]):
                raise DraftFailure("workspace_changed")
        _, after = self._file_scope(path)
        if presence != after:
            raise DraftFailure("file_changed")
        return {"parent": chain[-1]["fact"], "chain": chain, "leaf": leaf,
                "leaf_tag": tag, "virtual_parent": None}, data

    def absent(self, path, kind, proposed):
        parts = self._allowed(path, kind)
        parent_path = _posix(parts[:-1])
        if parent_path in proposed:
            if kind != "create" and not (self._allow_nested_mkdir and kind == "mkdir"):
                raise DraftFailure("path_conflict")
            dep_index, parent_target = proposed[parent_path]
            earlier_proposed = {k: v for k, v in proposed.items() if v[0] < dep_index}
            existing_parent = self.absent(parent_path, "mkdir", earlier_proposed)
            if existing_parent != parent_target:
                raise DraftFailure("workspace_changed")
            # Walk back to the nearest pre-existing ancestor directory to evaluate inherited rules.
            anc_parts = parts[:-2]
            while anc_parts and _posix(anc_parts) in proposed:
                anc_parts = anc_parts[:-1]
            _, inherited = self.scope(_posix(anc_parts))
            rules = self.rules_at(anc_parts, inherited)
            if self.ignored(parts, kind == "mkdir", rules):
                raise DraftFailure("scope_not_available")
            return {**existing_parent, "virtual_parent": dep_index}
        chain, names = self._parent(parts[:-1], directory=kind == "mkdir", leaf=parts[-1])
        if any(fold(n) == fold(parts[-1]) for n in names):
            raise DraftFailure("target_exists")
        # Fail closed if exact negative lookup cannot be proven on this volume.
        with self.p.directory(parts[:-1]) as fd:
            if chain[-1] != self._strong_components(parts[:-1], fd, chain[-1]["role"]):
                raise DraftFailure("workspace_changed")
            try:
                os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                self._entry_names(parts[:-1], fd)
            else:
                raise DraftFailure("target_exists")
        return {"parent": chain[-1]["fact"], "chain": chain, "leaf": None, "leaf_tag": None, "virtual_parent": None}


@dataclass(frozen=True)
class Text:
    body: str
    bom: bool
    eol: str

    def encode(self, body):
        return (BOM_UTF8 if self.bom else b"") + body.replace("\n", self.eol).encode("utf-8")

    def layout(self, body):
        return {"bom": self.bom, "line_ending": "crlf" if self.eol == "\r\n" else "lf",
                "final_newline": body.endswith("\n")}


def _logical(raw):
    crlf = "\r\n" in raw
    logical = raw.replace("\r\n", "\n")
    if "\r" in logical or (crlf and raw.count("\n") != raw.count("\r\n")):
        raise DraftFailure("mixed_or_bare_cr")
    return logical, "\r\n" if crlf else "\n"


def parse_text(raw):
    if len(raw) > MAX_FILE:
        raise DraftFailure("file_too_large")
    if b"\0" in raw:
        raise DraftFailure("invalid_text")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeError:
        raise DraftFailure("invalid_text") from None
    bom = decoded.startswith("\ufeff")
    body, eol = _logical(decoded.removeprefix("\ufeff"))
    if _line_count(body) > MAX_LINES:
        raise DraftFailure("line_budget")
    if body.startswith("\ufeff"):
        raise DraftFailure("invalid_text")
    return Text(body, bom, eol)


def _line_count(body):
    return body.count("\n") + int(bool(body) and not body.endswith("\n"))


def _lines(text):
    rows = text.split("\n")
    return [row + "\n" for row in rows[:-1]] + (rows[-1:] if rows[-1] else [])


def _line_offsets(lines):
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    return offsets


def _verified_opcodes(old, new, edits, tick):
    """Anchor only whole lines known unchanged by the exact splice.

    This avoids re-matching repeated lines or treating them as popular/junk.
    At most one pass through unchanged old lines; partial lines at splice
    boundaries remain in the changed region, including EOL changes.
    """
    old_off, new_off = _line_offsets(old), _line_offsets(new)
    new_starts = {offset: i for i, offset in enumerate(new_off[:-1])}
    runs = []
    cursor, shift = 0, 0
    for edit in (*edits, (old_off[-1], old_off[-1], "", -1)):
        start, end, replacement, _ = edit
        i = bisect_left(old_off, cursor)
        while i < len(old) and old_off[i + 1] <= start:
            if i % 128 == 0:
                tick()
            j = new_starts.get(old_off[i] + shift)
            if (j is not None and new_off[j + 1] == old_off[i + 1] + shift
                    and old[i] == new[j]):
                if runs and (i, j) == (runs[-1][1], runs[-1][3]):
                    runs[-1][1] += 1
                    runs[-1][3] += 1
                else:
                    runs.append([i, i + 1, j, j + 1])
            i += 1
        cursor, shift = end, shift + len(replacement) - (end - start)
    if shift != new_off[-1] - old_off[-1]:
        raise DraftFailure("unverified_diff")
    i0 = j0 = 0
    for i1, i2, j1, j2 in (*runs, (len(old), len(old), len(new), len(new))):
        if i1 < i0 or j1 < j0:
            raise DraftFailure("unverified_diff")
        if i0 != i1 or j0 != j1:
            label = "replace" if i0 != i1 and j0 != j1 else "delete" if i0 != i1 else "insert"
            yield label, i0, i1, j0, j1
        if i1 != i2:
            yield "equal", i1, i2, j1, j2
        i0, j0 = i2, j2


def _hunks(codes, context=2):
    pending, has_change = [], False
    for tag, a, b, c, d in codes:
        if tag == "equal" and (not pending or b - a > 2 * context):
            if has_change:
                pending.append((tag, a, a + context, c, c + context))
                yield pending
            n = min(context, b - a)
            pending, has_change = [(tag, b - n, b, d - n, d)], False
        else:
            pending.append((tag, a, b, c, d))
            has_change |= tag != "equal"
    if has_change:
        if pending[-1][0] == "equal":
            tag, a, b, c, d = pending[-1]
            n = min(context, b - a)
            pending[-1] = tag, a, a + n, c, c + n
        yield pending


def _range(start, stop):
    count = stop - start
    if count == 1:
        return str(start + 1)
    return f"{start + bool(count)},{count}"


def _full_diff(path, before, after, *, created, edits, tick):
    old, new = _lines(before), _lines(after)
    if before == after:
        return ""
    if created:
        if old:
            raise DraftFailure("unverified_diff")
        codes = [("insert", 0, 0, 0, len(new))]
    else:
        # Keep no-op spans as unchanged source, so optional no-op fragments
        # cannot produce fictitious diff and consume the display budget.
        exact = tuple(span for span in edits if before[span[0]:span[1]] != span[2])
        codes = _verified_opcodes(old, new, exact, tick)
    result, length = [], 0

    def emit(token):
        nonlocal length
        tick()
        if not token.endswith("\n"):
            token += "\n\\ No newline at end of file\n"
        length += len(token.encode("utf-8"))
        if length > MAX_DIFF:
            raise DraftFailure("diff_budget")
        result.append(token)

    emit("--- " + ("/dev/null" if created else f"a/{path}") + "\n")
    emit(f"+++ b/{path}\n")
    count = 0
    for group in _hunks(codes):
        _, ai, _, bj, _ = group[0]
        _, _, an, _, bn = group[-1]
        count += 1
        emit(f"@@ -{_range(ai, an)} +{_range(bj, bn)} @@\n")
        for tag, a, b, c, d in group:
            if tag == "equal":
                for i in range(a, b):
                    emit(" " + old[i])
            else:
                if tag in ("replace", "delete"):
                    for i in range(a, b):
                        emit("-" + old[i])
                if tag in ("replace", "insert"):
                    for j in range(c, d):
                        emit("+" + new[j])
    if not count:
        raise DraftFailure("unverified_diff")
    tick()
    return "".join(result)



def _positions(body, starts, old, first, last, count, tick):
    if first is None:
        low, high = 0, len(body)
    else:
        if not (1 <= first <= last <= len(starts)):
            raise DraftFailure("line_range_invalid")
        low = starts[first - 1]
        high = starts[last] if last < len(starts) else len(body)
    out = []
    cursor = low
    while cursor < high:
        tick()
        start = body.find(old, cursor, high)
        if start < 0:
            break
        out.append(start)
        if len(out) > count:
            raise DraftFailure("match_count_mismatch")
        cursor = start + 1
    if len(out) != count:
        raise DraftFailure("match_count_mismatch")
    return out


def patch_bytes(raw, edits, tick):
    """Return exact bytes plus original 0-based byte/1-based line evidence."""
    text = parse_text(raw)
    body = text.body
    starts = ([0] + [i + 1 for i, ch in enumerate(body) if ch == "\n" and i + 1 < len(body)]
              if body else [])
    spans = []
    for index, edit in enumerate(edits):
        old, old_eol = _logical(edit.old_text)
        new, new_eol = _logical(edit.new_text)
        if "\r\n" in (old_eol, new_eol) and text.eol != "\r\n":
            raise DraftFailure("newline_style_mismatch")
        for start in _positions(body, starts, old, edit.start_line, edit.end_line, edit.expected_matches, tick):
            spans.append((start, start + len(old), new, index))
            if len(spans) > MAX_MATCHES:
                raise DraftFailure("match_budget")
    spans.sort(key=lambda entry: (entry[0], entry[1]))
    matches, pieces = [], []
    previous = 0
    for start, end, replacement, index in spans:
        if start < previous:
            raise DraftFailure("overlapping_edits")
        prefix = body[:start]
        byte_start = len(text.encode(prefix))
        byte_end = len(text.encode(body[:end]))
        matches.append({"edit_index": index, "start_byte": byte_start, "end_byte": byte_end,
                        "start_line": bisect_right(starts, start),
                        "end_line": bisect_right(starts, end - 1)})
        pieces.extend((body[previous:start], replacement))
        previous = end
    new_body = "".join((*pieces, body[previous:]))
    if new_body.startswith("\ufeff"):
        raise DraftFailure("bom_changed")
    if body.endswith("\n") != new_body.endswith("\n"):
        # The one explicitly EOF-touching replacement must mention the old
        # or new terminal newline. Never silently add or shave one.
        start, end, replacement, _ = spans[-1]
        if end != len(body) or not (body[start:end].endswith("\n") or replacement.endswith("\n")):
            raise DraftFailure("trailing_newline_changed")
    raw_after = text.encode(new_body)
    if len(raw_after) > MAX_FILE:
        raise DraftFailure("file_too_large")
    if _line_count(new_body) > MAX_LINES:
        raise DraftFailure("line_budget")
    return raw_after, text, new_body, matches, spans


def validate_conflicts(changes, *, allow_nested_mkdir=False):
    seen = {}
    for i, ch in enumerate(changes):
        path = tuple(fold(p) for p in ch.path.split("/"))
        if path in seen:
            raise DraftFailure("path_conflict", i)
        for earlier, (index, prev) in seen.items():
            if path[:len(earlier)] == earlier:
                if allow_nested_mkdir:
                    ok = (prev.kind == "mkdir" and ch.kind in ("mkdir", "create")
                          and ch.path.startswith(prev.path + "/"))
                else:
                    ok = (prev.kind == "mkdir" and ch.kind == "create"
                          and len(path) == len(earlier) + 1
                          and ch.path.rsplit("/", 1)[0] == prev.path)
                if not ok:
                    raise DraftFailure("path_conflict", i)
            elif earlier[:len(path)] == path:
                raise DraftFailure("path_conflict", i)
        seen[path] = i, ch


def build_items(walk, changes, binding):
    validate_conflicts(changes, allow_nested_mkdir=getattr(walk, "_allow_nested_mkdir", False))
    proposed, seen_inode, rows, private = {}, set(), [], []
    budget = Budget(MAX_FILE * 8)
    match_count = 0
    for i, ch in enumerate(changes):
        try:
            walk.tick()
            raw, raw_after, old_layout, new_layout, matches, content = None, None, None, None, [], None
            spans = ()
            if ch.kind == "patch":
                fact, raw = walk.existing(ch.path, budget)
                leaf_id = tuple(fact["leaf"][:2])
                if leaf_id in seen_inode:
                    raise DraftFailure("path_conflict")
                seen_inode.add(leaf_id)
                if ch.expected_sha256 is not None and digest(raw) != ch.expected_sha256:
                    raise DraftFailure("digest_mismatch")
                raw_after, text, after, matches, spans = patch_bytes(raw, ch.edits, walk.tick)
                match_count += len(matches)
                if match_count > MAX_MATCHES:
                    raise DraftFailure("match_budget")
                before = text.body
                old_layout, new_layout = text.layout(before), text.layout(after)
            else:
                fact = walk.absent(ch.path, ch.kind, proposed)
                before = after = ""
                if ch.kind == "mkdir":
                    proposed[ch.path] = i, fact
                else:
                    content = ch.content
                    raw_after = content.encode("utf-8")
                    text = parse_text(raw_after)
                    after, new_layout = text.body, text.layout(text.body)
            if ch.kind in ("patch", "create") and raw_after is not None and ch.path.rsplit("/", 1)[-1].casefold() == ".gitignore":
                if len(raw_after) > MAX_IGNORE_BYTES:
                    raise DraftFailure("ignore_unavailable")
                new_spec = walk.parse_rules(raw_after)
                gi_parts = tuple(ch.path.split("/"))
                gi_origin = gi_parts[:-1]
                new_rules = ((gi_origin, new_spec),)
                if walk.ignored(gi_parts, False, new_rules):
                    raise DraftFailure("ignore_unavailable")
                for other in changes:
                    o_parts = tuple(other.path.split("/"))
                    if o_parts != gi_parts and o_parts[:len(gi_origin)] == gi_origin:
                        if walk.ignored(o_parts, other.kind == "mkdir", new_rules):
                            raise DraftFailure("scope_not_available")
            item_status = "no_change" if ch.kind == "patch" and raw == raw_after else "unattempted"
            before_sha = digest(raw) if raw is not None else None
            after_sha = digest(raw_after) if raw_after is not None else None
            public = {
                "index": i, "kind": ch.kind, "path": ch.path, "status": item_status,
                "before_sha256": before_sha, "after_sha256": after_sha, "expected_absent": raw is None,
            }
            internal = {**public, "observation": fact}
            step = (digest(exact_json({"format": RECORD_VERSION, "policy": POLICY, "binding": binding, "item": internal}))
                    if item_status != "no_change" else None)
            private.append((dict(internal, step_sha256=step),
                            raw_after if item_status != "no_change" else None))
            diff = _full_diff(ch.path, before, after, created=ch.kind == "create", edits=spans, tick=walk.tick)
            rows.append({**public, "step_sha256": step, "matches": matches, "diff": diff,
                         "before_layout": old_layout, "after_layout": new_layout,
                         "impact": "none" if item_status == "no_change" else
                         {"patch": "replace_text", "mkdir": "create_empty_directory",
                          "create": "create_text_file"}[ch.kind]})
            if ch.kind == "create":
                # No truncated new-file summary: exact source text is presented.
                rows[-1]["content"] = content
        except (Boundary, OSError, DraftFailure) as exc:
            raise DraftFailure(scope_reason(exc), i) from None
    proof_again(walk, [i for i, _ in private])
    return rows, private


def proof_again(walk, items):
    # Compare all prepared observations before allocating the private plan.
    # Same fd, request-scoped rule identities, no cross-call read-cache.
    proposed = {}
    for item in items:
        i, path, kind = item["index"], item["path"], item["kind"]
        try:
            fresh = walk.existing(path)[0] if kind == "patch" else walk.absent(path, kind, proposed)
            if fresh != item["observation"]:
                raise DraftFailure("workspace_changed")
            if kind == "mkdir":
                proposed[path] = i, fresh
        except (Boundary, OSError, DraftFailure) as exc:
            raise DraftFailure(scope_reason(exc), i) from None
    walk.tick()
    walk.p.unchanged()


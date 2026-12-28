"""Unified sensitive-file and protected-state path filtering."""
import fnmatch
from pathlib import Path, PurePosixPath
import re


SAFE_TEMPLATE_EXACT_NAMES = frozenset({".env.example", ".env.sample", ".env.template",
                                       ".env.dist", ".env.schema"})

SENSITIVE_EXACT_NAMES = frozenset({
    ".env",
    "cookies", "cookies.sqlite", "cookies.binarycookies", "login data", "login data for account",
    "logins.json", "key4.db", ".git-credentials", ".gitconfig", ".authinfo",
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".htpasswd",
    "htpasswd",
    ".dockercfg",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
})

SENSITIVE_DIR_NAMES = frozenset({
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure", ".gemini-bridge-personal", "keychains",
    ".kube",
})

SENSITIVE_FILENAME_PATTERNS = (
    ".env.*",
    "*.env",
    "id_rsa.*",
    "id_ed25519.*",
    "id_ecdsa.*",
    "id_dsa.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.mobileprovision",
    "*.keychain",
    "*.keychain-db",
    "*credentials*.json",
    "*secret*.json",
    "service-account*.json",
    "client_secret*.json",
)

SENSITIVE_RELATIVE_SUBPATHS = (
    ".docker/config.json",
)

PROTECTED_STATE_FILENAMES = frozenset({
    "projects.json",
    "audit.sqlite3",
    "audit.sqlite3-wal",
    "audit.sqlite3-shm",
    "workspace-mode.json",
    "personal-tasks.json",
    "personal-tasks.lock",
    "proof-key-v2.bin",
    "sequence.sqlite",
    "mutex.lock",
    "session.lock",
    "control.sqlite3",
    "control.sqlite3-wal",
    "control.sqlite3-shm",
    "owner.sqlite3",
    "owner.sqlite3-wal",
    "owner.sqlite3-shm",
    "bridge.lock",
    "runtime.json",
    "tunnel.json",
})

_DIFF_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$", re.MULTILINE)
_SENSITIVE_LEAF_RE = re.compile(
    "|".join(f"(?:{fnmatch.translate(pattern)})" for pattern in SENSITIVE_FILENAME_PATTERNS)
)


def _normalize_rel_parts(rel_path: str | Path) -> tuple[str, ...]:
    raw = rel_path if isinstance(rel_path, str) else str(rel_path)
    if "\\" in raw:
        raw = raw.replace("\\", "/")
    raw = raw.strip("/")
    if not raw or raw == ".":
        return ()
    if "//" not in raw and "/./" not in raw and not raw.startswith("./") and not raw.endswith("/."):
        return tuple(raw.split("/"))
    return tuple(part for part in PurePosixPath(raw).parts if part not in ("", "."))


def is_sensitive_component(lowered_part: str) -> bool:
    """Fast single-component check matching directory, exact-file, and glob sensitive rules."""
    return (
        lowered_part in SENSITIVE_DIR_NAMES
        or lowered_part in SENSITIVE_EXACT_NAMES
        or (lowered_part not in SAFE_TEMPLATE_EXACT_NAMES and _SENSITIVE_LEAF_RE.match(lowered_part) is not None)
    )


def is_sensitive_relpath(rel_path: str | Path) -> tuple[bool, str | None]:
    """Return (True, reason) if rel_path targets .git, credentials, keys, or secret configs."""
    parts = _normalize_rel_parts(rel_path)
    if not parts:
        return False, None
    lowered_parts = tuple(part.casefold() for part in parts)
    for part in lowered_parts:
        if part in SENSITIVE_DIR_NAMES:
            return True, f"Access to {part!r} is blocked by sensitive-path policy."
    if ".docker" in lowered_parts:
        joined = "/".join(lowered_parts)
        for subpath in SENSITIVE_RELATIVE_SUBPATHS:
            if joined == subpath or joined.endswith("/" + subpath):
                return True, f"Access to sensitive config {subpath!r} is blocked."
    leaf = lowered_parts[-1]
    if leaf in SAFE_TEMPLATE_EXACT_NAMES:
        return False, None
    if leaf in SENSITIVE_EXACT_NAMES:
        return True, f"Access to sensitive file {parts[-1]!r} is blocked."
    if _SENSITIVE_LEAF_RE.match(leaf) is not None:
        for pattern in SENSITIVE_FILENAME_PATTERNS:
            if fnmatch.fnmatchcase(leaf, pattern):
                return True, f"Access to sensitive file {parts[-1]!r} ({pattern}) is blocked."
    return False, None


def is_protected_state_path(
    target: Path,
    *,
    state_dir: Path | None = None,
    extra_protected: tuple[Path, ...] = (),
) -> bool:
    """Check whether target points inside the local bridge state/config/helper directories."""
    resolved = target.resolve()
    protected_roots: list[Path] = list(extra_protected)
    if state_dir is not None:
        protected_roots.append(state_dir.resolve())
    home = Path.home().resolve()
    protected_roots.extend((
        (home / "Library/Application Support/GeminiBridgeLocal").resolve(),
        (home / "Library/Application Support/Gemini Bridge").resolve(),
    ))
    return any(resolved == root or resolved.is_relative_to(root) for root in protected_roots)


def ensure_not_sensitive_path(
    target: Path,
    *,
    root: Path | None = None,
    state_dir: Path | None = None,
    extra_protected: tuple[Path, ...] = (),
) -> None:
    """Raise PermissionError if target is a protected state file or sensitive path."""
    if is_protected_state_path(target, state_dir=state_dir, extra_protected=extra_protected):
        raise PermissionError("Access to protected bridge state files is blocked.")
    if root is not None:
        try:
            rel = target.relative_to(root)
        except ValueError:
            rel = None
        if rel is not None:
            bad, reason = is_sensitive_relpath(rel)
            if bad:
                raise PermissionError(reason)
            return
    # Fallback for root=None or paths outside the default root: inspect path components and leaf.
    bad, reason = is_sensitive_relpath(target)
    if bad:
        raise PermissionError(reason)


_C_ESCAPE_SIMPLE = {
    "a": b"\a",
    "b": b"\b",
    "f": b"\f",
    "n": b"\n",
    "r": b"\r",
    "t": b"\t",
    "v": b"\v",
    "\\": b"\\",
    '"': b'"',
}


def unquote_git_path(raw: str) -> str:
    """Decode Git C-style quoted paths (e.g. "a/\\344\\270\\255/.env")."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        buf = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch != "\\":
                buf.extend(ch.encode("utf-8"))
                i += 1
                continue
            i += 1
            if i >= n:
                buf.extend(b"\\")
                break
            esc = inner[i]
            if esc in _C_ESCAPE_SIMPLE:
                buf.extend(_C_ESCAPE_SIMPLE[esc])
                i += 1
            elif esc in "01234567" and i + 2 < n and all(c in "01234567" for c in inner[i:i + 3]):
                buf.append(int(inner[i:i + 3], 8))
                i += 3
            else:
                buf.extend(esc.encode("utf-8"))
                i += 1
        return buf.decode("utf-8", errors="replace")
    return s


def _split_git_diff_header_tokens(rest: str) -> tuple[str, str] | None:
    """Parse two path tokens from `diff --git <lhs> <rhs>` (quoted, unquoted, or prefixed)."""
    s = rest.strip()
    if not s:
        return None
    if s[0] == '"':
        tokens: list[str] = []
        i = 0
        n = len(s)
        while i < n and len(tokens) < 2:
            while i < n and s[i].isspace():
                i += 1
            if i >= n:
                break
            if s[i] == '"':
                j = i + 1
                while j < n:
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == '"':
                        j += 1
                        break
                    j += 1
                else:
                    return None
                tokens.append(unquote_git_path(s[i:j]))
                i = j
            else:
                j = i
                while j < n and not s[j].isspace():
                    j += 1
                tokens.append(unquote_git_path(s[i:j]))
                i = j
        if len(tokens) == 2 and i == n:
            return tokens[0], tokens[1]
        return None
    m_ab = re.match(r"^a/(.+?)\s+b/(.+)$", s)
    if m_ab:
        return unquote_git_path(m_ab.group(1)), unquote_git_path(m_ab.group(2))
    parts = s.split()
    if len(parts) == 2:
        return unquote_git_path(parts[0]), unquote_git_path(parts[1])
    return None


def _strip_diff_prefix(path_str: str) -> str:
    if path_str.startswith(("a/", "b/")):
        return path_str[2:]
    return path_str


def _section_touches_sensitive_header(section: str) -> str | None:
    for line in section.splitlines():
        if line.startswith(("--- ", "+++ ")):
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                continue
            cand = _strip_diff_prefix(unquote_git_path(raw_path))
            if is_sensitive_relpath(cand)[0]:
                return cand
        elif line.startswith("@@ "):
            break
    return None


_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_DIFF_HEADER_LINE_RE = re.compile(r"^diff --(git|cc|combined) (.+)$", re.MULTILINE)
_DIFF_MARKER_RE = re.compile(r"^(?:diff --cc |diff --combined |@@ |\+\+\+ |--- )", re.MULTILINE)
_GREP_CONTEXT_LINE_RE = re.compile(r"^(.+?)-\d+-")
_GREP_LINE_MATCH_RE = re.compile(r"^(.+?):(\d+):(.*)$")
_GREP_COLON_NUM_RE = re.compile(r":(\d+):")


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def filter_git_diff(diff_text: str, *, allow_non_diff_header: bool = False, hide_sensitive_names: bool = False) -> tuple[str, list[str]]:
    """Redact diff hunks touching sensitive files (fail-closed on unparseable or combined diff output)."""
    if not diff_text or not diff_text.strip():
        return diff_text, []
    diff_text = _strip_ansi(diff_text)
    matches = list(_DIFF_HEADER_LINE_RE.finditer(diff_text))
    if not matches:
        if not allow_non_diff_header or _DIFF_MARKER_RE.search(diff_text):
            return "[REDACTED: unparseable diff output withheld]\n", ["<unparseable>"]
        return diff_text, []
    out: list[str] = []
    redacted_paths: list[str] = []
    if matches[0].start() > 0:
        preamble = diff_text[:matches[0].start()]
        if _DIFF_MARKER_RE.search(preamble) or (not allow_non_diff_header and preamble.strip()):
            out.append("[REDACTED: unparseable diff preamble withheld]\n")
            redacted_paths.append("<unparseable>")
        else:
            out.append(preamble)
    for idx, match in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(diff_text)
        kind = match.group(1)
        section = diff_text[match.start():end]
        if kind in ("cc", "combined"):
            raw_cand = unquote_git_path(match.group(2).strip())
            label = raw_cand if is_sensitive_relpath(raw_cand)[0] else "<combined-diff>"
            redacted_paths.append(label)
            out.append(f"diff --{kind} [REDACTED]\n[REDACTED: combined diff content withheld]\n")
            continue
        parsed = _split_git_diff_header_tokens(match.group(2))
        if parsed is None:
            redacted_paths.append("<unparseable>")
            out.append("diff --git [REDACTED]\n[REDACTED: unparseable diff header withheld]\n")
            continue
        a_path = _strip_diff_prefix(parsed[0])
        b_path = _strip_diff_prefix(parsed[1])
        a_bad, _ = is_sensitive_relpath(a_path)
        b_bad, _ = is_sensitive_relpath(b_path)
        header_hit = _section_touches_sensitive_header(section)
        if a_bad or b_bad or header_hit is not None:
            display = b_path if b_bad else (a_path if a_bad else header_hit)
            redacted_paths.append(display)
            if hide_sensitive_names:
                a_path = b_path = "[REDACTED]"
            out.append(f"diff --git a/{a_path} b/{b_path}\n[REDACTED: sensitive file content withheld]\n")
        else:
            out.append(section)
    return "".join(out), redacted_paths


def filter_git_grep(grep_text: str) -> tuple[str, list[str]]:
    """Redact git grep output lines referencing sensitive files or ambiguous/missing attribution (fail-closed)."""
    if not grep_text:
        return grep_text, []
    # Fail closed if NUL-delimited output ever reaches the filter.
    if "\x00" in grep_text:
        return "[REDACTED: NUL-delimited grep output withheld]\n", ["<nul-delimited>"]
    grep_text = _strip_ansi(grep_text)
    out: list[str] = []
    redacted_paths: list[str] = []
    seen: set[str] = set()

    def _record(path_label: str) -> None:
        if path_label not in seen:
            seen.add(path_label)
            redacted_paths.append(path_label)

    for line in grep_text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if not stripped or stripped == "--":
            out.append(line)
            continue
        ending = "\n" if line.endswith("\n") else ""

        colon_num_matches = list(_GREP_COLON_NUM_RE.finditer(stripped))
        if len(colon_num_matches) > 1:
            matched_sensitive = None
            for m in colon_num_matches:
                cand = unquote_git_path(stripped[:m.start()])
                if is_sensitive_relpath(cand)[0]:
                    matched_sensitive = cand
                    break
            _record(matched_sensitive or "<ambiguous>")
            out.append(f"[REDACTED: ambiguous grep line withheld]{ending}")
            continue

        line_match = _GREP_LINE_MATCH_RE.match(stripped)
        ctx_match = _GREP_CONTEXT_LINE_RE.match(stripped)

        if line_match is not None and ctx_match is not None:
            line_cand = unquote_git_path(line_match.group(1))
            ctx_cand = unquote_git_path(ctx_match.group(1))
            if is_sensitive_relpath(ctx_cand)[0]:
                _record(ctx_cand)
            elif is_sensitive_relpath(line_cand)[0]:
                _record(line_cand)
            else:
                _record("<ambiguous>")
            out.append(f"[REDACTED: ambiguous grep line withheld]{ending}")
            continue

        if line_match is not None:
            cand = unquote_git_path(line_match.group(1))
            if is_sensitive_relpath(cand)[0]:
                _record(cand)
                out.append(f"[REDACTED: sensitive file match withheld]{ending}")
            else:
                out.append(line)
            continue

        if ctx_match is not None:
            ctx_path = unquote_git_path(ctx_match.group(1))
            _record(ctx_path if is_sensitive_relpath(ctx_path)[0] else "<context-line>")
            out.append(f"[REDACTED: unattributed grep context withheld]{ending}")
            continue

        dash_prefix_hit = None
        for idx, ch in enumerate(stripped):
            if ch == "-" and idx > 0:
                prefix = unquote_git_path(stripped[:idx])
                if is_sensitive_relpath(prefix)[0]:
                    dash_prefix_hit = prefix
                    break
        if dash_prefix_hit is not None:
            _record(dash_prefix_hit)
            out.append(f"[REDACTED: sensitive file match withheld]{ending}")
            continue

        if ":" not in stripped:
            cand = unquote_git_path(stripped)
            if is_sensitive_relpath(cand)[0]:
                _record(cand)
                out.append(f"[REDACTED: sensitive file match withheld]{ending}")
            elif any(ch.isspace() or ch in "=\"'`$(){}[];" for ch in stripped):
                _record("<unattributed>")
                out.append(f"[REDACTED: unattributed grep output withheld]{ending}")
            else:
                out.append(line)
            continue

        parts = stripped.split(":", 2)
        candidates = [unquote_git_path(parts[0])]
        if len(parts) >= 2 and not parts[1].isdigit():
            candidates.append(unquote_git_path(parts[1]))
        hit_path = None
        for cand in candidates:
            if is_sensitive_relpath(cand)[0]:
                hit_path = cand
                break
        if hit_path is not None:
            _record(hit_path)
            out.append(f"[REDACTED: sensitive file match withheld]{ending}")
        else:
            out.append(line)
    return "".join(out), redacted_paths

"""Owner-installed Local profile: Git execution and presentation, never HTTP or owner CLI."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

from .audit import redact_paths, redact_secrets
from .sensitive_files import is_sensitive_relpath

GIT = "/usr/bin/git"


def run(checkout: Path, repo: Path, args: list[str], timeout: float = 12):
    # Deliberately independent of the host's HOME, XDG paths, Git overrides and PATH.
    # Disabling the global config alone does NOT disable Git's default ignore file.
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(checkout.parent),
    }
    command = [
        GIT, "--no-optional-locks", "-C", str(repo), "-c", "core.excludesFile=" + os.devnull,
        "-c", "core.fsmonitor=false", "-c", "color.ui=never", "-c", "diff.external=",
        "-c", "core.pager=cat", "-c", "core.quotePath=false", *args,
    ]
    return subprocess.run(command, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=timeout)


def checked(checkout, *args):
    """Used only for fixed internal probes; do not propagate argv or captured diagnostics."""
    proc = run(checkout, checkout, list(args))
    if proc.returncode:
        raise RuntimeError("Git metadata unavailable. Check the registered repository locally.")
    return proc.stdout


def search_files(checkout, *args):
    if not (checkout / ".git").exists():
        raise FileNotFoundError("Not a repository.")  # Existing filesystem fallback.
    return checked(checkout, *args)


def _visible(path):
    return bool(path) and not is_sensitive_relpath(path)[0]


def _quoted(path):
    if any(ord(c) < 32 or c in '"\\' or ord(c) == 127 for c in path):
        return json.dumps(path, ensure_ascii=False)
    return path


def listing(stdout, action, nul=False):
    """Parse whole records BEFORE any character limit. In -z mode, renames are new NUL old."""
    records = stdout.split("\0")
    if records.pop():
        raise ValueError("Incomplete Git record.")
    result = []
    records = iter(records)
    for record in records:
        if action == "ls-files":
            if _visible(record):
                result.append(record if nul else _quoted(record))
            continue
        if record.startswith("## "):
            result.append(record)
            continue
        if len(record) < 4 or record[2] != " ":
            raise ValueError("Unexpected Git status format.")
        dest = record[3:]
        if "R" in record[:2] or "C" in record[:2]:
            source = next(records, None)
            if not source:
                raise ValueError("Incomplete Git rename.")
            if _visible(source) and _visible(dest):
                result.append(record + "\0" + source if nul else
                              record[:3] + _quoted(source) + " -> " + _quoted(dest))
        elif _visible(dest):
            result.append(record if nul else record[:3] + _quoted(dest))
    return result


def summary(path):
    if not (path / ".git").exists() or not os.access(GIT, os.X_OK):
        return None, None, []
    head = run(path, path, ["rev-parse", "--verify", "--quiet", "--short", "HEAD"])
    if head.returncode not in (0, 1):
        raise RuntimeError("Git HEAD unavailable.")
    branch = checked(path, "branch", "--show-current").decode().strip() or "(detached)"
    raw = checked(path, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    return (head.stdout.decode().strip() or None, clean(branch, path),
            listing(raw.decode(errors="replace"), "status"))


_STATUS = {"-s", "--short", "--porcelain", "--porcelain=v1", "--branch", "-b", "-sb", "-bs",
           "-z", "-u", "-uall", "--untracked-files", "--untracked-files=all",
           "-uno", "--untracked-files=no", "--ignored", "--no-renames"}
_FILES = {"-z", "--cached", "-o", "--others", "-m", "--modified", "-d", "--deleted", "-i",
          "--ignored", "--exclude-standard", "--full-name", "--deduplicate"}


def listing_args(action, args):
    """Keep only options whose record framing is known. Normalize status into porcelain v1."""
    split = args.index("--") if "--" in args else len(args)
    opts, paths = args[:split], args[split:]
    allowed = _STATUS if action == "status" else _FILES
    if any(v.startswith("-") and v not in allowed for v in opts):
        raise ValueError("Unsupported Local Git listing format. Use plain status or ls-files.")
    flags = [action, "-z"]
    if action == "status":
        flags += ["--porcelain=v1"]
        if any(v in opts for v in ("-b", "-sb", "-bs", "--branch")) or not opts:
            flags.append("--branch")
        if "-uno" in opts or "--untracked-files=no" in opts:
            flags.append("--untracked-files=no")
        else:
            flags.append("--untracked-files=all")
        flags += [v for v in opts if v in ("--ignored", "--no-renames") or not v.startswith("-")]
    else:
        flags.append("--full-name")  # Evaluate policy relative to repository, even in .docker/.
        flags += [v for v in opts if v not in ("-z", "--full-name")]
        if "--exclude-standard" not in opts and any(o in opts for o in ("-o", "--others", "-i", "--ignored")):
            flags.append("--exclude-standard")
    return flags + paths, "-z" in opts


def clean(text, checkout):
    """Best effort for arbitrary repository text. Never use this to clean raw argv or errors."""
    text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", text)
    text = redact_paths(text, known_paths=(str(checkout), str(Path.home())))
    return redact_secrets(text, max_chars=None)


def validate_history(args):
    # Output formats with separate path summaries bypass the normal diff-hunk filter.
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("-"):
            if arg in ("--oneline", "--abbrev-commit", "--no-abbrev-commit", "-p", "--patch",
                       "--no-patch", "-s", "--first-parent", "--no-merges", "--all", "--reverse",
                       "--cached", "--staged", "--no-renames", "--exit-code", "--quiet", "-n"):
                continue
            if re.fullmatch(r"(?:-|-[nU]|--max-count=|--unified=)[0-9]+", arg):
                continue
            raise ValueError("Unsupported Local Git history format.")
        if ":" in arg:
            raise ValueError("Use a commit and a separate relative path after --.")


def render_listing(records, nul, limit):
    """Never cut a pathname or a rename pair, or inject a text marker into -z."""
    rows = []
    used = 0
    for record in records:
        used += len(record) + 1
        if used > limit:
            break
        rows.append(record + ("\0" if nul else "\n"))
    return "".join(rows), len(rows) < len(records)


def read(checkout, repo, action, args, timeout, cmd_args, limit):
    """Only expose relative repo identity. Raw stderr and incomplete streams stay private."""
    nul = False
    if action in ("status", "ls-files"):
        cmd_args, nul = listing_args(action, args)
    if action in ("show", "log", "diff"):
        validate_history(args)
    result = {"repo_path": repo.relative_to(checkout).as_posix(), "command": ["git", cmd_args[0]],
              "exit_code": None, "timed_out": False, "stdout": "", "stderr": ""}
    try:
        proc = run(checkout, repo, cmd_args, timeout)
    except subprocess.TimeoutExpired:
        return {**result, "timed_out": True, "stderr": "Git inspection timed out."}
    result["exit_code"] = proc.returncode
    if proc.stderr:
        result["stderr"] = "Git reported a diagnostic. Check the repository locally."
    if proc.returncode and not (action in ("grep", "diff") and proc.returncode == 1):
        return result
    if action in ("status", "ls-files"):
        records = listing(proc.stdout.decode(errors="replace"), action, nul)
        result["stdout"], truncated = render_listing(records, nul, limit)
        if truncated:
            result["truncated"] = True
    elif len(proc.stdout) > 262144:
        # Never classify incomplete diff headers or remote records.
        result.update(stdout="", truncated=True, stderr="Output withheld. Narrow the Git query.")
    else:
        result["stdout"] = proc.stdout.decode(errors="replace")
    return result

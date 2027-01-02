"""Host-side file tools. Workspace paths are resolved here, never in the stdio client."""
from __future__ import annotations

import base64
import codecs
from collections import deque
import difflib
import fnmatch
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time

from pathspec import GitIgnoreSpec

from . import local_image_tools as images, local_pdf_helper as pdf, local_runtime as runtime
from . import local_snapshots as snapshots, local_workspaces as ws
from .local_agent_state import BridgeError, pause_status
from .local_runtime import ALWAYS_PRUNE as BASE_PRUNE
from .local_snapshots import Change
from .local_workspaces import resolve_workspace_path as resolve
from .platform_files import open_project_file_read
from .sensitive_files import is_sensitive_relpath

PRUNE = BASE_PRUNE | {".git", ".venv", ".cache", ".tox", ".pytest_cache", ".mypy_cache", ".swiftpm", ".build"}
MAX_SCAN = 120000
MAX_EDIT = 32 << 20


def toolchain():
    env = runtime.build_agent_env()
    paths = {exe: shutil.which(exe, path=env["PATH"]) for exe in
             ("node", "npm", "uv", "python3", "git", "rg", "cmake", "ninja", "clang++", "swift", "swiftc")}
    games = runtime.discover_game_toolchains()
    for key in ("xcode", "blender", "unreal", "godot", "unity"):
        paths[key] = games[key][0]["path"] if games[key] else None
    return dict(toolchains=paths, game_toolchains=games)


def workspace_info(state, workspace=None, *, sessions=None):
    from . import local_modules, local_daemon_ipc
    doc = ws.list_workspaces(state, detail=True, workspace=workspace)
    doc.update(modules=local_modules.modules(state), **pause_status(state),
               daemon=local_daemon_ipc.status(state), toolchains=toolchain()["toolchains"],
               **snapshots.list_snapshots(state, limit=5, workspace=workspace))
    doc["sessions"] = sessions.check_session(status="running")["sessions"] if sessions else []
    doc["recent_sessions"] = sessions.recent(workspace) if sessions else []
    doc["approvals"] = sessions.open_approvals() if sessions else []
    chosen = workspace or doc.get("default")
    for row in doc["workspaces"]:
        if row["name"] == chosen or len(doc["workspaces"]) == 1:
            doc["environment"] = (row.get("engine") or {}).get("environment", {})
        row["environment"] = (row.get("engine") or {}).get("environment", {})
    doc.setdefault("client_activity", dict(last_seen_at=None,last_tool=None,recent_count=0))
    return doc


def _ignore(base, inherited):
    rules = list(inherited)
    for name in (".gitignore", ".ignore", ".rgignore"):
        path = base / name
        try:
            st = path.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= 256 << 10:
                rules.append((base, GitIgnoreSpec.from_lines(path.read_text(errors="replace").splitlines())))
        except (OSError, ValueError):
            continue
    return rules


def _ignored(path, directory, rules):
    for start, spec in reversed(rules):
        decision=spec.check_file(path.relative_to(start).as_posix()+("/" if directory else "")).include
        if decision is not None:
            return decision
    return False


def _parents(root, start, ignore):
    rules=[]
    parent=start
    for part in root.relative_to(start).parts:
        if ignore:
            rules=_ignore(parent,rules)
        parent=parent/part
        if part.casefold() in PRUNE or _ignored(parent,True,rules):
            return None
    return rules


def _walk(state, root, *, depth=128, hidden=False, ignore=False, deadline=None, clipped=None, scope=None):
    parents=_parents(root,scope,ignore) if scope else []
    if parents is None:
        return
    pending = deque([(root, 1, parents)])
    visited = 0
    while pending:
        base, level, inherited = pending.popleft()
        rules = _ignore(base, inherited) if ignore else []
        try:
            with os.scandir(base) as stream:
                entries = sorted(stream, key=lambda e: e.name)
        except OSError:
            if clipped is not None:
                clipped[0] = True
            continue
        conditional = set()
        layout = {e.name.casefold() for e in entries if e.is_dir(follow_symlinks=False)}
        if {"intermediate","deriveddatacache","saved","binaries"} <= layout:
            conditional.update(("build","dist","binaries","logs"))
            if {"library","temp"} <= layout:
                conditional.update(("library","temp"))
        if (base/"ProjectSettings/ProjectVersion.txt").is_file():
            conditional.update(("library","temp","logs","obj","build"))
        if any(e.name.endswith(".uproject") for e in entries):
            conditional.update(("binaries","logs"))
        for entry in entries:
            visited += 1
            if visited > MAX_SCAN or (deadline and time.monotonic() >= deadline):
                if clipped is not None:
                    clipped[0] = True
                return
            if (entry.name.casefold() in PRUNE or (not hidden and entry.name.startswith(".")) or
                    entry.is_symlink() or is_sensitive_relpath(entry.name)[0]):
                continue
            path = Path(entry.path)
            try:
                ws.check_sensitive(state, path)
                info = entry.stat(follow_symlinks=False)
            except (OSError, BridgeError):
                continue
            directory = stat.S_ISDIR(info.st_mode)
            if directory and entry.name.casefold() in conditional:
                continue
            if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                continue
            if _ignored(path,directory,rules):
                continue
            yield path, "dir" if directory else "file", info
            if directory and level < depth:
                pending.append((path, level + 1, rules))


def _listing(state, selected, key, *, cap, depth=128, hidden=False, ignore=False, accept=None):
    items, clipped = [], [False]
    for file, kind, st in _walk(state, selected.path, depth=depth, hidden=hidden, ignore=ignore, clipped=clipped, scope=selected.root):
        if accept and not accept(file, kind):
            continue
        if len(items) == cap:
            clipped[0] = True
            break
        items.append(dict(name=file.name, path=str(file), rel_path=str(file.relative_to(selected.root)),
                          type=kind, size=st.st_size, mtime=st.st_mtime))
    if accept:
        items.sort(key=lambda x: x["rel_path"])
    return dict(workspace=selected.workspace, path=str(selected.path), **{key: items}, truncated=clipped[0])


def list_dir(state, path=None, workspace=None, max_depth=2, include_hidden=False, max_entries=300):
    selected = resolve(state, path, workspace=workspace, kind="dir")
    return _listing(state, selected, "entries", cap=max_entries, depth=max_depth, hidden=include_hidden)


def _match(path, root, pattern):
    if not pattern:
        return True
    rel = path.relative_to(root).as_posix()
    if not any(ch in pattern for ch in "*?["):
        return pattern.casefold() in rel.casefold()
    return (fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(path.name, pattern)
            or (pattern.startswith("**/") and fnmatch.fnmatchcase(rel, pattern[3:])))


def find_files(state, pattern, path=None, workspace=None, file_type="any", max_results=200,
               include_hidden=False, include_ignored=False):
    selected = resolve(state, path, workspace=workspace, kind="dir")
    return _listing(state, selected, "files", cap=max_results, hidden=include_hidden, ignore=not include_ignored,
                    accept=lambda p, k: (file_type == "any" or k == file_type) and _match(p, selected.path, pattern))


def _rg_hits(rg, base, names, query, regex, case_sensitive, remaining, deadline):
    """Pass only prefiltered paths. Reading files via an unrestricted recursive rg can leak secrets."""
    argv = [rg, "--no-config", "--json", "--sort", "path", "--no-follow", "-m", str(remaining)]
    if not regex:
        argv.append("-F")
    if not case_sensitive:
        argv.append("-i")
    argv += ["-e", query, "--", *names]
    with subprocess.Popen(argv, cwd=base, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        timeout = threading.Timer(max(0, deadline - time.monotonic()), proc.kill)
        timeout.start()
        try:
            for raw in proc.stdout:
                event = json.loads(raw)
                if event["type"] == "match":
                    item = event["data"]
                    path = item["path"].get("text")
                    if path:
                        yield base / path, item["line_number"]
            if proc.wait() not in (0, 1):
                raise BridgeError("search_timeout" if time.monotonic() >= deadline else "invalid_search")
        finally:
            timeout.cancel()
            if proc.poll() is None:
                proc.kill()


def _python_hits(base, names, matcher, deadline):
    for name in names:
        file = base / name
        try:
            with file.open("rb") as f:
                for number, line in enumerate(f, 1):
                    if time.monotonic() >= deadline:
                        raise BridgeError("search_timeout")
                    if b"\0" in line:
                        break
                    if matcher.search(line.decode(errors="replace").rstrip("\r\n")):
                        yield file, number
        except OSError:
            continue


def grep_search(state, query, path=None, workspace=None, glob=None, is_regex=False,
                case_sensitive=False, context_lines=0, max_results=100, include_hidden=False, include_ignored=False):
    anchor = resolve(state, path, workspace=workspace)
    root = anchor.path if anchor.path.is_dir() else anchor.path.parent
    rg = shutil.which("rg", path=runtime.build_macos_path())
    deadline = time.monotonic() + 15
    try:
        matcher = re.compile(query if is_regex else re.escape(query), 0 if case_sensitive else re.I)
    except re.error:
        raise BridgeError("invalid_search") from None
    clipped, hits = [False], []
    if anchor.path == root:
        walk=_walk(state,root,hidden=include_hidden,ignore=not include_ignored,deadline=deadline,
                   clipped=clipped,scope=anchor.root)
    else:
        rules=_parents(root,anchor.root,not include_ignored)
        blocked=rules is None or (not include_ignored and _ignored(anchor.path,False,_ignore(root,rules)))
        walk=[] if blocked else [(anchor.path, "file", anchor.path.stat())]
    names = []
    length = 0

    def search():
        stream = (_rg_hits(rg, root, names, query, is_regex, case_sensitive, max_results+1, deadline)
                  if rg else _python_hits(root, names, matcher, deadline))
        try:
            for match in stream:
                if len(hits) >= max_results:
                    clipped[0] = True
                    return True
                hits.append(match)
        finally:
            stream.close()
        return False

    for file, kind, st in walk:
        if kind != "file" or not _match(file, root, glob):
            continue
        name = str(file.relative_to(root))
        names.append(name)
        length += len(os.fsencode(name)) + 1
        if length >= 65536 or len(names) >= 512:
            if search():
                break
            names.clear()
            length = 0
    else:
        if names:
            search()
    grouped = {}
    for file, line in hits:
        grouped.setdefault(file, []).append(line)
    matches, budget = [], 1 << 20
    for file, numbers in sorted(grouped.items()):
        wanted = {i for n in numbers for i in range(max(1, n-context_lines), n+context_lines+1)}
        last = max(wanted)
        lines = {}
        with open_project_file_read(anchor.root, file.relative_to(anchor.root)) as (f, _, st):
            if st.st_nlink != 1:
                continue
            for i, raw in enumerate(f, 1):
                if i in wanted:
                    lines[i] = raw[:4096].decode(errors="replace").rstrip("\r\n")
                    if len(raw) > 4096:
                        clipped[0] = True
                if i >= last:
                    break
        for n in numbers:
            row = dict(path=str(file), rel_path=str(file.relative_to(anchor.root)), line=n,
                       text=lines.get(n, ""), before=[lines[i] for i in range(n-context_lines, n) if i in lines],
                       after=[lines[i] for i in range(n+1, n+1+context_lines) if i in lines])
            budget -= len(json.dumps(row))
            if budget < 0:
                clipped[0] = True
                break
            matches.append(row)
        if budget < 0:
            break
    return dict(workspace=anchor.workspace,engine="rg" if rg else "python", matches=matches, truncated=clipped[0])


def _text(stream, start, end, budget):
    """Hash and count the entire file in bounded blocks, retaining only the requested slice."""
    if start < 1 or (end is not None and end < start):
        raise BridgeError("invalid_line_range")
    digest = sha256()
    decoder = codecs.getincrementaldecoder("utf-8")()
    out = bytearray()
    count, size, clipped, binary, newline = 0, 0, False, False, True
    while block := stream.read(1 << 18):
        digest.update(block)
        size += len(block)
        if binary:
            continue
        try:
            decoder.decode(block)
        except UnicodeDecodeError:
            binary = True
        if b"\0" in block:
            binary = True
        if binary:
            continue
        newline = block.endswith(b"\n")
        pos = 0
        while pos < len(block):
            next_line = block.find(b"\n", pos) + 1
            stop = next_line or len(block)
            if start <= count+1 and (end is None or count+1 <= end):
                room = budget - len(out)
                out.extend(block[pos:min(stop, pos+room)])
                clipped |= stop - pos > room
            count += bool(next_line)
            pos = stop
    try:
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        binary = True
    meta = dict(sha256=digest.hexdigest(), size_bytes=size)
    if binary:
        return dict(meta, kind="binary", hint="Non-UTF-8 or NUL bytes detected.")
    total = count + int(not newline)
    content = out.decode(errors="ignore")
    lines = content.count("\n") + int(bool(content) and not content.endswith("\n"))
    return dict(meta, kind="text", content=content, start_line=start, end_line=start+lines-1,
                total_lines=total, truncated=clipped, has_more=start + lines - 1 < total)


def read_file(state, path, workspace=None, start_line=None, end_line=None, max_bytes=262144,
              as_image=True, max_dimension=2048, pdf_start_page=None, pdf_end_page=None, pdf_render_page=None):
    selected = resolve(state, path, workspace=workspace, kind="file")
    suffix = selected.path.suffix.lower()
    with open_project_file_read(selected.root, selected.rel_path) as (stream, _, st):
        if st.st_nlink != 1:
            raise BridgeError("unsafe_hardlink")
        if suffix == ".pdf" or (suffix in images.FORMATS and as_image):
            if st.st_size > images.MAX_SOURCE:
                raise BridgeError("media_too_large")
            # Pass a private copy to native decoders, never a mutable project symlink.
            with tempfile.TemporaryDirectory(prefix="gb-read-") as folder:
                source = Path(folder) / ("input" + suffix)
                with source.open("wb") as f:
                    shutil.copyfileobj(stream, f, 1 << 20)
                if suffix == ".pdf":
                    info = pdf.read_pdf(state, source, start=pdf_start_page, end=pdf_end_page,
                                        render=pdf_render_page, max_bytes=max_bytes, max_dimension=max_dimension)
                else:
                    raw, mime, info = images.resize_image_for_budget(source, max_bytes=5 << 20,
                                                                     max_dimension=max_dimension)
                    info.update(kind="image", mime_type=mime, image_base64=base64.b64encode(raw).decode())
                info["size_bytes"] = st.st_size
        else:
            info = _text(stream, start_line if start_line is not None else 1, end_line, max_bytes)
    return dict(info, path=str(selected.path), rel_path=selected.rel_path, workspace=selected.workspace)


_GIT_OPTIONS = {
    "status": {"-s", "-b", "-sb", "--short", "--branch", "--porcelain", "--porcelain=v1",
               "--untracked-files=all", "--untracked-files=no", "--ignored"},
    "branch": {"--list", "--show-current", "-a", "-r", "-v", "-vv", "--all", "--remotes"},
    "log": {"--oneline", "--graph", "--decorate", "--all", "--no-merges", "--first-parent",
            "--stat", "-p", "--name-only", "--name-status"},
    "show": {"--oneline", "--stat", "--name-only", "--name-status", "--no-patch", "-s"},
    "diff": {"--cached", "--staged", "--stat", "--name-only", "--name-status", "--check",
             "--shortstat", "-w", "--ignore-space-change", "--numstat"},
    "rev-parse": {"--show-toplevel","--show-prefix","--git-dir","--abbrev-ref","--short","--verify"},
    "ls-files": {"-c","-m","-d","-o","--exclude-standard","--others","--cached","--modified","--deleted","--directory"},
    "tag": {"--list","-l","--sort=-creatordate","--sort=-v:refname"},
    "stash-list": {"--oneline","--stat","--name-only"},
    "blame": {"-s", "-w", "--line-porcelain", "--show-name", "-l"},
}


def git_read(state, action, path=None, workspace=None, args=None, max_bytes=131072):
    if action not in _GIT_OPTIONS:
        raise BridgeError("invalid_git_action")
    selected = resolve(state, path, workspace=workspace)
    folder = selected.path if selected.path.is_dir() else selected.path.parent
    repo = folder
    while repo != selected.root and not os.path.lexists(repo / ".git"):
        repo = repo.parent
    if not runtime.checked_gitdir(repo, workspace_root=selected.root):
        raise BridgeError("git_repository_required")
    argv,env = runtime.git_command(repo)
    try:
        if not runtime.safe_git_config(argv,env,repo):
            raise BridgeError("git_filter_disabled")
    except subprocess.TimeoutExpired:
        raise BridgeError("git_timeout") from None
    git_base = argv.copy()
    # stash list treats exclusion pathspecs as revisions. The equivalent reflog
    # walk accepts them, so names and stats cannot reveal protected paths.
    stash_paths = action=="stash-list" and any(x in ("--name-only","--stat") for x in (args or ()))
    if stash_paths:
        argv.extend(["log","-g","--format=%gd: %gs","--diff-merges=first-parent"])
    else:
        argv.extend(["stash","list"] if action=="stash-list" else [action])
    if action=="tag":
        argv.append("--list")
    if action in {"diff","status","show","log"}:
        argv.append("--ignore-submodules=all")
    if action in {"diff", "show", "log", "stash-list"}:
        argv.extend(["--no-ext-diff", "--no-textconv", "--no-renames"])
    if action == "blame":
        argv.append("--no-textconv")
    if action == "branch" and "--show-current" not in (args or []):
        argv.append("--list")
    paths = [] if selected.path == folder else [selected.path.name]
    after_dash = False
    values = iter(args or [])
    for arg in values:
        if arg == "--" and action not in {"rev-parse","stash-list","tag","branch"} and not after_dash:
            after_dash = True
        elif not after_dash and arg in _GIT_OPTIONS[action]:
            argv.append(arg)
        elif not after_dash and action in {"log","stash-list"} and arg == "-n":
            amount = next(values, "")
            if not re.fullmatch(r"\d{1,5}", amount):
                raise BridgeError("unsafe_git_argument")
            argv += ["-n", amount]
        elif not after_dash and ((action in ("log", "show") and re.fullmatch(r"(?:-n?|\-\-max-count=)\d{1,5}", arg))
                                 or (action == "diff" and re.fullmatch(r"-U\d{1,4}", arg))):
            argv.append(arg)
        elif not after_dash and action == "blame" and arg == "-L":
            span = next(values, "")
            if not re.fullmatch(r"\d{1,9},\d{1,9}", span):
                raise BridgeError("unsafe_git_argument")
            argv += ["-L", span]
        elif (not arg or arg.startswith(("-", "/", "~")) or ":" in arg or "\0" in arg or
              ".." in Path(arg).parts or is_sensitive_relpath(arg)[0]):
            raise BridgeError("unsafe_git_argument")
        elif action in {"rev-parse","tag","stash-list"}:
            if ((action=="rev-parse" and re.fullmatch(r"[\w][\w./~^_-]*",arg)) or
                    (action=="tag" and re.fullmatch(r"[\w*?.][\w./*?\[\]-]*",arg))):
                argv.append(arg)
            else:
                raise BridgeError("unsafe_git_argument")
        elif action=="ls-files" and not after_dash:
            raise BridgeError("unsafe_git_argument")
        elif after_dash or action in ("status", "blame") or (folder / arg).exists():
            if action == "branch" or any(c in arg for c in "?*["):
                raise BridgeError("unsafe_git_argument")
            resolve(state, folder / arg, workspace=selected.workspace, allow_missing=True)
            paths.append(arg)
        elif (action in ("log", "show", "diff", "branch") and
              re.fullmatch(r"[\w][\w./~^_-]*", arg, re.ASCII)):
            argv.append(arg)
        else:
            raise BridgeError("unsafe_git_argument")
    if stash_paths:
        probe = subprocess.run(git_base+["rev-parse","--verify","--quiet","refs/stash"],cwd=folder,
                               env=env, capture_output=True, timeout=2)
        if probe.returncode:
            return dict(exit_code=0, stdout="", stderr="",truncated=False)
        argv.append("refs/stash")
    if action == "blame":
        if len(paths) != 1:
            raise BridgeError("git_blame_requires_file")
        argv += ["--", *paths]
    elif stash_paths or action not in {"branch","rev-parse","tag","stash-list"}:
        from .sensitive_files import SENSITIVE_EXACT_NAMES, SENSITIVE_DIR_NAMES, SENSITIVE_FILENAME_PATTERNS
        excluded = list(SENSITIVE_EXACT_NAMES) + list(SENSITIVE_FILENAME_PATTERNS) + [".docker/config.json"]
        # Git applies all exclusions last. Generate the complement of the five
        # exact names so a later include never has to override an exclusion.
        excluded.remove(".env.*")
        from .sensitive_files import SAFE_TEMPLATE_EXACT_NAMES
        prefixes = {name[:n] for name in SAFE_TEMPLATE_EXACT_NAMES for n in range(5,len(name)+1)}
        for prefix in prefixes:
            if prefix not in SAFE_TEMPLATE_EXACT_NAMES:
                excluded.append(prefix)
            following = sorted({n[len(prefix)] for n in SAFE_TEMPLATE_EXACT_NAMES
                                if n.startswith(prefix) and len(n)>len(prefix)})
            excluded.append(prefix+("[!"+"".join(following)+"]*" if following else "?*"))
        excluded.extend(name + "/**" for name in SENSITIVE_DIR_NAMES)
        argv += ["--", *paths, *(":(top,exclude,icase,glob)**/" + name for name in sorted(excluded))]
    with tempfile.TemporaryFile() as output:
        try:
            proc = subprocess.run(argv, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=output,
                                  stderr=subprocess.PIPE, timeout=15)
        except subprocess.TimeoutExpired:
            raise BridgeError("git_timeout") from None
        output.seek(0)
        data = output.read(max_bytes+1)
    return dict(exit_code=proc.returncode, stdout=data[:max_bytes].decode(errors="replace"),
                stderr=proc.stderr[:2048].decode(errors="replace"), truncated=len(data) > max_bytes)


def original(target, *, text=True):
    if not target.path.exists():
        return None, None
    with open_project_file_read(target.root, target.rel_path) as (stream, _, info):
        if info.st_size > MAX_EDIT or info.st_nlink != 1:
            raise BridgeError("file_too_large_for_edit")
        data = stream.read(MAX_EDIT + 1)
    digest = sha256(data).hexdigest()
    if not text:
        return data, digest
    try:
        if b"\0" in data:
            raise BridgeError("binary_file")
        return data.decode(), digest
    except UnicodeDecodeError:
        raise BridgeError("binary_file") from None


def diff_summary(before, after, source, target=None):
    diff = difflib.unified_diff(before.splitlines(), after.splitlines(), fromfile=source,
                                tofile=target or source, n=2, lineterm="")
    rows = []
    for line in diff:
        if len(rows) >= 100:
            rows.append("…")
            break
        rows.append(line[:1000])
    return "\n".join(rows)[:8192]


def edit_file(state, path, workspace=None, old_text=None, new_text=None, edits=None,
              replace_all=False, expected_sha256=None):
    if edits is not None:
        if old_text is not None or new_text is not None or replace_all or not edits:
            raise BridgeError("invalid_edits")
    else:
        edits = [dict(old_text=old_text, new_text=new_text, replace_all=replace_all)]
    with snapshots.transaction(state):
        selected = resolve(state, path, workspace=workspace, need_write=True, kind="file")
        before, digest = original(selected)
        if expected_sha256 is not None and expected_sha256 != digest:
            raise BridgeError("sha256_mismatch",current_sha256=digest,size_bytes=len(before.encode()))
        current = before
        for change in edits:
            old, new, every = change.get("old_text"), change.get("new_text"), change.get("replace_all", False)
            if not old or not isinstance(new, str):
                raise BridgeError("invalid_edits")
            count = current.count(old)
            if not count:
                raise BridgeError("edit_target_not_found")
            if not every and (count != 1 or current.find(old, current.find(old)+1) != -1):
                lines, pos = [], -1
                while len(lines)<10:
                    pos=current.find(old,pos+1)
                    if pos<0:
                        break
                    lines.append(current.count("\n",0,pos)+1)
                raise BridgeError("edit_not_unique", count=max(count,len(lines)), match_lines=lines)
            if len(current) + (len(new)-len(old))*count > MAX_EDIT:
                raise BridgeError("edit_too_large")
            current = current.replace(old, new)
        data = current.encode()
        result = snapshots.commit(state, "edit_file", [Change(selected, data, expected=digest)])
        return dict(result, path=str(selected.path), sha256=sha256(data).hexdigest(),
                    diff=diff_summary(before, current, selected.rel_path))


def write_file(state, path, content, workspace=None, mode="overwrite", expected_sha256=None):
    with snapshots.transaction(state):
        target = resolve(state, path, workspace=workspace, allow_missing=True, need_write=True, kind="file")
        exists = target.path.exists()
        if mode not in ("create", "overwrite", "append"):
            raise BridgeError("invalid_write_mode")
        if exists and mode == "create":
            raise BridgeError("file_already_exists")
        payload = content.encode()
        data = payload
        expected = expected_sha256 if expected_sha256 is not None else (... if exists else None)
        if exists and mode == "append":
            base, digest = original(target, text=False)
            if expected_sha256 is not None and digest != expected_sha256:
                raise BridgeError("sha256_mismatch",current_sha256=digest,size_bytes=len(base))
            data, expected = base + payload, digest
        result = snapshots.commit(state, "write_file", [Change(target, data, expected=expected)])
        return dict(result, path=str(target.path), action="modified" if exists else "created",
                    sha256=sha256(data).hexdigest(), bytes_written=len(payload), size_bytes=len(data))


def _directory_delete(state, target):
    """Directories move as a unit, but small ones are journaled file by file."""
    if any(Path(reg["root"]).is_relative_to(target.path) for reg in ws.registry(state)["workspaces"].values()):
        raise BridgeError("protected_workspace_root")
    files, size, count = [], 0, 0
    for base, subdirs, names in os.walk(target.path, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
        for name in [*subdirs, *names]:
            path = Path(base) / name
            if path.is_symlink():
                raise BridgeError("unsafe_symlink")
            child = resolve(state, path, workspace=target.workspace, need_write=True)
            if child.path.is_dir():
                change = Change(child, directory="delete", member=True)
            else:
                size += path.stat().st_size
                count += 1
                change = Change(child, member=True)
            if count < 200 and size <= 50 << 20 and len(files) <= 2000:
                files.append(change)
    large = count >= 200 or size > 50 << 20 or len(files) > 2000
    return [*([] if large else files), Change(target, directory="delete", metadata_only=large, directory_bytes=size)]


def manage_files(state, action, path, destination=None, workspace=None):
    with snapshots.transaction(state):
        src = resolve(state, path, workspace=workspace, need_write=True, allow_missing=action == "mkdir")
        if src.path == src.root:
            raise BridgeError("protected_workspace_root")
        if action == "mkdir":
            if src.path.exists():
                raise BridgeError("destination_exists")
            changes = [Change(src, directory="create")]
        elif action in ("move", "copy"):
            if not destination:
                raise BridgeError("destination_required")
            if src.path.is_dir() and action=="copy":
                raise BridgeError("file_required")
            # Explicit workspaces anchor both paths. With two absolute arguments,
            # resolve each independently, including the target's write permission.
            absolute = str(destination).startswith(("/", "~/"))
            anchor = workspace if absolute else src.workspace
            dst = resolve(state, destination, workspace=anchor, need_write=True, allow_missing=True)
            if dst.path.exists():
                raise BridgeError("destination_exists")
            if src.path.is_dir():
                changes = [Change(dst, move_from=src, directory="move")]
            else:
                changes = [Change(dst, move_from=src) if action == "move" else Change(dst, copy_from=src)]
        elif action == "delete":
            changes = _directory_delete(state, src) if src.path.is_dir() else [Change(src)]
        else:
            raise BridgeError("invalid_file_action")
        return dict(snapshots.commit(state, "manage_files", changes), action=action,
                    path=str(src.path), destination=destination)

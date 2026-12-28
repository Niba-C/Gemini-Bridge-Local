"""Host terminal sessions with independent lifetimes, identity checks and bounded log reads."""
from __future__ import annotations

from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field
import errno
import fcntl
import os
from pathlib import Path
import pty as pty_api
import re
import select
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
import uuid

from . import local_daemon_ipc as ipc, local_host_policy as policy, local_runtime as runtime
from .local_agent_state import BridgeError, locked, require_active, require_private
from .local_workspaces import resolve_workspace_path as resolve
from .local_agent_fs import PRUNE
from .sensitive_files import is_sensitive_relpath, _strip_ansi

BUDGET = 24 * 1024

def snapshot(root):
    start = time.monotonic()
    stack, result, count = [root], {}, 0
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for e in entries:
                    count += 1
                    if count > 20000 or time.monotonic() - start > 1.5:
                        return result, True
                    if e.is_symlink() or e.name.casefold() in PRUNE or e.name.startswith("."):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        info = e.stat(follow_symlinks=False)
                        name = os.path.relpath(e.path, root)
                        if not is_sensitive_relpath(name)[0]:
                            result[name] = (info.st_mtime_ns, info.st_size)
        except OSError:
            continue
    return result, False


def truncate(data):
    if len(data) <= BUDGET:
        return data.decode(errors="replace"), False
    mark = b"\n... [omitted] ...\n"
    head = int((BUDGET - len(mark)) * 0.4)
    return (data[:head] + mark + data[-(BUDGET - len(mark) - head):]).decode(errors="ignore"), True


def _pattern(value, regex=True, case=True):
    if not value:
        return None
    try:
        return re.compile(value if regex else re.escape(value), 0 if case else re.I)
    except (re.error, OverflowError, RecursionError):
        raise BridgeError("invalid_pattern") from None


def _filter(data, matcher, strip):
    if not (strip or matcher):
        return data
    text = data.decode(errors="replace")
    if strip:
        text = _strip_ansi(text)
    if matcher:
        text = "".join(line for line in text.splitlines(keepends=True) if matcher.search(line))
    return text.encode()


def tail(f, lines, grep, strip=False):
    size = f.seek(0, 2)
    # Bound memory and I/O even for multi-gigabyte engine logs.
    f.seek(max(0, size - (8 << 20)))
    data = f.read(8 << 20)
    selected = _filter(data,grep,strip).splitlines(keepends=True)
    return b"".join(selected[-lines:]), len(selected)>lines or size>len(data)


def stop_group(pid, proc=None):
    with suppress(ProcessLookupError):
        os.killpg(pid, signal.SIGTERM)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            if proc:
                proc.poll()
            os.killpg(pid, 0)
            time.sleep(0.04)
        os.killpg(pid, signal.SIGKILL)
    if proc:
        proc.wait(timeout=5)



# No preexec_fn in a multithreaded daemon. Popen does setsid and execs this isolated
# trampoline, which acquires the slave as its controlling terminal before the final exec.
_PTY_EXEC = ("import fcntl,os,sys,termios;fcntl.ioctl(0,termios.TIOCSCTTY,0);"
             "os.execvpe(sys.argv[1],sys.argv[1:],os.environ)")


_HERE = re.compile(r"""(?:[0-9]+)?<<(-?)[ \t]*((?:'[^'\n]*'|"(?:\\.|[^"\\\n])*"|\\.|[^ \t\n;&|<>()'"\\])+)""")
_SUBSTITUTION = re.compile(r"(?<!\\)(?:\$\(([^()\n]+)\)|`([^`\n]+)`)")


def _guard_source(text):
    """Prepare a copy for shlex. Bash always receives the original command.

    A heredoc is consumed at the next unquoted newline, in redirection order.
    NUL is forbidden in input, so markers cannot collide with user words. Retain
    the bodies separately for shell interpreters that execute standard input.
    """
    out, pending, documents = [], [], {}
    quote, boundary, arithmetic = "", True, 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'" and i + 1 < len(text):
            if text[i+1] != "\n":
                out.append(text[i:i+2])
                boundary = False
            i += 2
            continue
        if quote or ch in "'\"":
            quote = "" if ch == quote else quote or ch
            out.append(ch)
            boundary = False
            i += 1
            continue
        if ch == "#" and boundary:
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if ch == "\n":
            out.append(";")
            boundary = True
            i += 1
            for marker, delimiter, tabs, quoted in pending:
                start = i
                while True:
                    end = text.find("\n", i)
                    line = text[i:] if end == -1 else text[i:end]
                    if (line.lstrip("\t") if tabs else line) == delimiter:
                        documents[marker] = (text[start:i], quoted)
                        i = len(text) if end == -1 else end + 1
                        break
                    if end == -1:
                        raise BridgeError("invalid_command")
                    i = end + 1
            pending.clear()
            continue
        if ch == "(" and (arithmetic or text.startswith("((", i)):
            arithmetic += 1
        elif ch == ")" and arithmetic:
            arithmetic -= 1
        # The optional decimal file descriptor in 0<<EOF is not an argv word.
        if not arithmetic and ((ch == "<" and (not i or text[i-1] != "<")) or (boundary and ch.isdecimal())):
            match = _HERE.match(text, i)
            if match:
                word = match[2]
                delimiter = shlex.split(word, comments=False)[0]
                marker = "\0" + str(i)
                pending.append((marker, delimiter, bool(match[1]), delimiter != word))
                out.append(" " + marker + " ")
                boundary = False
                i = match.end()
                continue
        out.append(ch)
        boundary = ch in " \t;|&()<>"
        i += 1
    if pending:
        raise BridgeError("invalid_command")
    return "".join(out), documents


def guard_command(state, command=None, argv=None, cwd=None):
    """Reject obvious catastrophic operations. This is not a sandbox for arbitrary code."""
    if (command is None) == (argv is None) or (command is not None and not command.strip()) or argv == []:
        raise BridgeError("command_or_argv_required")
    if argv is not None and (not argv[0] or any("\0" in arg for arg in argv)):
        raise BridgeError("invalid_argv")
    raw = command if command is not None else shlex.join(argv)
    if "\0" in raw:
        raise BridgeError("invalid_command")
    compact = re.sub(r"\s+", "", raw)
    if ":(){:|:&};:" in compact or ("(){" in compact and re.search(r"(\w+)\(\)\{\1\|\1&[;]?\}", compact)):
        raise BridgeError("dangerous_command")
    home = str(Path.home())
    folded = raw.replace("\\ ", " ").replace('"', "").replace("'", "")
    folded = folded.replace("$" + "{HOME}", home).replace("$HOME", home).replace("~/", home + "/")
    if str(state).casefold() in os.path.normpath(folded).casefold() or str(state).casefold() in folded.casefold():
        raise BridgeError("bridge_state_protected")
    protected = {"/", "/*", home, home+"/*"}
    for root in ("/System", "/Applications", "/Library", "/Users"):
        protected.update({root, root + "/*"})
    protected = {item.casefold() for item in protected}

    def commands(text, depth=0):
        if depth > 12:
            raise BridgeError("invalid_command")
        source, documents = _guard_source(text)
        lexer = shlex.shlex(source, posix=True, punctuation_chars="();|&")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words, bodies = [], []
        try:
            for token in lexer:
                if token in documents:
                    body, quoted = documents[token]
                    bodies.append(body)
                    if not quoted:
                        # Unquoted here-documents still run command substitutions.
                        for match in _SUBSTITUTION.finditer(body):
                            commands(match[1] or match[2], depth+1)
                elif token and all(c in "();|&" for c in token):
                    if words:
                        inspect(words, depth, bodies)
                    # Input may reach an interpreter through a pipeline (cat <<EOF | bash).
                    words, bodies = [], bodies if token in ("|", "|&") else []
                else:
                    words.append(token)
        except BridgeError:
            raise
        except ValueError:
            raise BridgeError("invalid_command") from None
        if words:
            inspect(words, depth, bodies)

    def inspect(words, depth=0, bodies=()):
        for word in words:
            value = word.split("=", 1)[-1]
            if cwd and ("/" in value or value == "state"):
                try:
                    dest = (Path(cwd) / os.path.expanduser(value)).resolve()
                except (OSError, RuntimeError, ValueError):
                    continue
                if dest.is_relative_to(state):
                    raise BridgeError("bridge_state_protected")
        # Only inspect executable positions. Data such as a test name or echo argument
        # may itself be the name of a program.
        i = 0
        wrappers = {"command", "env", "sudo", "exec", "time", "nice", "nohup", "builtin", "xargs"}
        while i < len(words):
            exe = os.path.basename(words[i]).casefold()
            if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*=", words[i]) or exe in {"if","then","do","else","!"}:
                i += 1
                continue
            if exe not in wrappers:
                break
            i += 1
            while i < len(words) and words[i].startswith("-"):
                takes_value = (exe == "sudo" and words[i] in {"-u", "-g", "-p"}
                               or exe == "xargs" and words[i] in {"-I", "-n", "-P"}
                               or exe == "nice" and words[i] == "-n" or exe == "env" and words[i] == "-u")
                i += 2 if takes_value else 1
        if i >= len(words):
            return
        rest = words[i+1:]
        if exe in {"sh", "zsh", "bash", "dash", "ksh", "fish"}:
            for j, flag in enumerate(rest[:-1]):
                if flag.startswith("-") and not flag.startswith("--") and "c" in flag:
                    commands(rest[j+1], depth+1)
                    break
            else:
                for body in bodies:
                    commands(body, depth+1)
        if exe in {"reboot", "shutdown", "halt", "poweroff"} or exe.startswith("mkfs"):
            raise BridgeError("dangerous_command")
        if exe == "diskutil" and any(x.casefold().startswith("erase") for x in rest):
            raise BridgeError("dangerous_command")
        if exe == "dd" and any(re.match(r"of=/+dev/", x) for x in rest):
            raise BridgeError("dangerous_command")
        if exe == "rm":
            options = "".join(x[1:] for x in rest if x.startswith("-") and not x.startswith("--"))
            if "r" in options.lower() or "--recursive" in rest:
                for item in rest:
                    target = item.replace("$" + "{HOME}", home).replace("$HOME", home)
                    target = os.path.expanduser(target)
                    if cwd and not target.startswith("/"):
                        target = os.path.join(str(cwd), target)
                    target = os.path.normpath(target)
                    if target.startswith("//"):
                        target = "/" + target.lstrip("/")
                    if target.casefold() in protected:
                        raise BridgeError("dangerous_command")

    if argv is not None:
        inspect(argv)
    else:
        commands(command)

@dataclass
class Process:
    proc: subprocess.Popen
    master_fd: int | None
    cancel: threading.Event = field(default_factory=threading.Event)
    done: threading.Event = field(default_factory=threading.Event)
    io_lock: threading.Lock = field(default_factory=threading.Lock)
    private_parts: tuple = ()


class _PrivateOutput:
    """Redact configured proxy credentials before writing, including split reads."""
    def __init__(self, file, parts):
        self.file, self.parts, self.pending = file, parts, b""
        self.history = b""

    def write(self, data, final=False):
        block = self.pending + data
        self.pending = b""
        for part in self.parts:
            block = block.replace(part,b"***@")
        block = re.sub(rb"(://)[^/\s@]+@",rb"\1***@",block)
        if not final:
            # Keep only a possible authority or a partial credential across reads.
            # Delay an unterminated authority, never send a password to output.log.
            prefix = re.search(rb":(?://[^/\s@]*|/?)\Z",block)
            if prefix:
                prior = self.history + block[max(0,prefix.start()-16):prefix.start()]
                if prefix[0] in (b":",b":/") and not re.search(rb"(?i)(?:https?|socks[45]h?|ftp)$",prior):
                    prefix=None
                elif re.fullmatch(r"(?i)://(?:127\.0\.0\.1|localhost|\[::1\]):\d{2,5}",
                                  _strip_ansi(prefix[0].decode(errors="replace"))):
                    # A dev server can flush its listening address without a newline.
                    prefix=None
            end = prefix.start() if prefix else len(block)
            for part in self.parts:
                start = block.find(part[:1],max(0,len(block)-len(part)+1))
                while start>=0 and start<end:
                    if part.startswith(block[start:]):
                        end=start
                        break
                    start=block.find(part[:1],start+1)
            if len(block)-end>8192:
                block=block[:end]+b"://***"
            self.pending,block=block[end:],block[:end]
        self.history=(self.history+block)[-16:]
        self.file.write(block)


def _launch(argv, folder, env, log_path, use_pty):
    common = dict(cwd=folder, env=env, start_new_session=True, close_fds=True)
    parts=tuple(sorted({match[1].encode() for key,value in env.items() if key in runtime.PROXY_KEYS
                        if (match:=re.match(r"^(?:[\w+.-]+://)?([^/\s]+@)",value.strip()))},key=len,reverse=True))
    if not use_pty:
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,**common)
        os.set_blocking(proc.stdout.fileno(),False)
        return Process(proc,None,private_parts=parts)
    master, slave = pty_api.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
        os.set_blocking(master, False)
        cmd = [sys.executable, "-ISB", "-c", _PTY_EXEC, *argv]
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, **common)
        return Process(proc, master,private_parts=parts)
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)


def _drain(master, log, wait):
    if master is None:
        return
    try:
        if select.select([master], [], [], wait)[0]:
            for _ in range(64):
                chunk = os.read(master, 65536)
                if not chunk:
                    break
                log.write(chunk)
    except BlockingIOError:
        pass
    except OSError as exc:
        if exc.errno != errno.EIO:
            raise


def _public(record):
    result = {k: v for k, v in record.items() if k not in ("identity", "generation", "root_identity")}
    result["duration_seconds"] = round(max(0, result.get("finished_at", time.time()) - record["started_at"]), 3)
    return result


URL = re.compile(r"""https?://(?:127\.0\.0\.1|localhost|\[::1\]):\d{2,5}(?!\d)(?:/[^\s"'<>)]*)?""")


def _output(folder, record, tail_lines=100, offset_bytes=None, grep=None, strip=False):
    path = folder / record["session_id"] / "output.log"
    require_private(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        size = stream.seek(0, 2)
        if offset_bytes is None:
            chunk, cut = tail(stream, tail_lines, grep,strip)
            offset = size
        else:
            stream.seek(min(offset_bytes, size))
            chunk = stream.read(BUDGET)
            # Keep the next offset at a code point boundary when a page ends inside UTF-8.
            if stream.tell() < size:
                import codecs
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                decoder.decode(chunk)
                remainder = decoder.getstate()[0]
                if remainder:
                    chunk = chunk[:-len(remainder)]
                if strip:
                    # Leave an incomplete CSI or OSC sequence for the next raw page.
                    esc = chunk.rfind(b"\x1b")
                    if esc>0 and re.fullmatch(rb"\x1b(?:\[[0-?]*[ -/]*|\][^\x07\x1b]*)?",chunk[esc:]):
                        chunk=chunk[:esc]
            offset = min(offset_bytes, size) + len(chunk)
            cut = offset < size
            chunk = _filter(chunk,grep,strip)
    output, truncated = truncate(chunk)
    urls = list(dict.fromkeys(URL.findall(_strip_ansi(output))))[:10]
    return dict(_public(record), detected_urls=urls, output=output, next_offset=offset, truncated=bool(cut or truncated),
                has_more=offset < size, running_in_background=record["status"] == "running")


class Sessions:
    def __init__(self, state, stop):
        self.state, self.stop = state, stop
        self.folder = state / "sessions"
        self.lock = threading.RLock()
        self.records, self.active = {}, {}
        for path in self.folder.iterdir():
            if not ipc.ID.fullmatch(path.name):
                continue
            require_private(path, stat.S_ISDIR, 0o700)
            if not (path / "meta.json").exists():
                continue
            record = policy.read(path / "meta.json")
            if record["session_id"] != path.name:
                raise BridgeError("invalid_session")
            self.records[path.name] = record
            if record["status"] == "running":
                pid = record.get("pid")
                if runtime.verify_process_identity(pid, record.get("identity")) == "match":
                    with suppress(ProcessLookupError):
                        if os.getpgid(pid) == pid:
                            stop_group(pid)
                record.update(status="interrupted", finished_at=time.time())
                self._save(record)
        self._prune()

    def _save(self, record):
        policy.save(self.folder / record["session_id"] / "meta.json", record)

    def _prune(self):
        ended = sorted((r for r in self.records.values() if r.get("finished_at")),
                       key=lambda r: r["finished_at"], reverse=True)
        for row in ended[200:]:
            ident = row["session_id"]
            shutil.rmtree(self.folder / ident)
            self.records.pop(ident)

    def run_command(self, command=None, argv=None, cwd=None, workspace=None, env=None,
                    wait_seconds=15.0, timeout_seconds=600, pty=False, is_daemon=False,
                    track_artifacts=False, wait_for_pattern=None, strip_ansi=False, on_started=None):
        _pattern(wait_for_pattern)
        require_active(self.state)
        if not 0 <= wait_seconds <= 60 or timeout_seconds < 1:
            raise BridgeError("invalid_timeout")
        selected = resolve(self.state, cwd, workspace=workspace, need_exec=True, kind="dir")
        guard_command(self.state, command, argv, selected.path)
        child_env = runtime.build_agent_env(env,state=self.state)
        before, clipped = snapshot(selected.root) if track_artifacts else ({}, False)
        ident = uuid.uuid4().hex
        args = argv if argv is not None else ["/bin/bash", "--noprofile", "--norc", "-c", command]
        with locked(self.state, "workspaces.lock", shared=True), self.lock:
            require_active(self.state)
            if self.stop.is_set():
                raise BridgeError("daemon_stopping")
            if resolve(self.state, cwd, workspace=workspace, need_exec=True, kind="dir") != selected:
                raise BridgeError("workspace_changed")
            path = policy.ensure_dir(self.folder / ident)
            output = path / "output.log"
            output.touch(mode=0o600, exist_ok=False)
            started = time.time()
            try:
                running = _launch(args, selected.path, child_env, output, pty)
            except OSError as exc:
                shutil.rmtree(path)
                raise BridgeError("command_launch_failed", errno=exc.errno) from None
            if on_started:
                on_started(ident)
            proc = running.proc
            identity = None
            with suppress(OSError):
                identity = runtime.probe_process_identity(proc.pid)
            row = dict(session_id=ident, workspace=selected.workspace, generation=selected.generation,
                       root_identity=selected.root_identity, cwd=str(selected.path), status="running",
                       command_preview=runtime.redact_proxy(command or shlex.join(argv))[:300], pty=pty, is_daemon=is_daemon,
                       pid=proc.pid, identity=identity, started_at=started, exit_code=None,
                       timeout_seconds=None if is_daemon else timeout_seconds, artifacts=[],
                       artifacts_tracked=track_artifacts, artifacts_truncated=False)
            self.records[ident], self.active[ident] = row, running
            try:
                self._save(row)
                threading.Thread(target=self._monitor, args=(running, row, selected, before, clipped),
                                 name="session-" + ident).start()
            except BaseException:
                stop_group(proc.pid, proc)
                self.active.pop(ident)
                self.records.pop(ident)
                raise
        result = self.check_session(ident,wait_seconds=wait_seconds, wait_for_pattern=wait_for_pattern,
                                    strip_ansi=strip_ansi)
        if result["status"] == "running":
            result.update(output_so_far=result["output"], hint="poll with check_session")
        return result

    def _monitor(self, running, row, selected, before, clipped):
        ident, proc = row["session_id"], running.proc
        outcome = {"status": "failed"}
        deadline = time.monotonic() + row["timeout_seconds"] if row["timeout_seconds"] else None
        try:
            with (self.folder / ident / "output.log").open("ab", buffering=0) as file:
                log=_PrivateOutput(file,running.private_parts)
                channel=running.master_fd if row["pty"] else (proc.stdout.fileno() if proc.stdout else None)
                while proc.poll() is None:
                    cancelled = running.cancel.is_set() or self.stop.is_set()
                    if cancelled or (deadline is not None and time.monotonic() >= deadline):
                        outcome["status"] = "cancelled" if cancelled else "timed_out"
                        stop_group(proc.pid, proc)
                        break
                    if channel is not None:
                        _drain(channel, log, .04)
                    else:
                        running.cancel.wait(.025)
                else:
                    outcome["status"] = "succeeded" if proc.returncode == 0 else "failed"
                    # Do not let descendants outlive a finished session leader.
                    with suppress(ProcessLookupError):
                        os.killpg(proc.pid, 0)
                        stop_group(proc.pid, proc)
                _drain(channel, log, 0)
                log.write(b"",final=True)
                outcome["exit_code"] = proc.returncode
            if row["artifacts_tracked"] and resolve(self.state, selected.root, workspace=selected.workspace,
                                                   kind="dir").generation == selected.generation:
                after, partial = snapshot(selected.root)
                changes = [dict(path=k, change="modified" if k in before else "created", size_bytes=v[1])
                           for k, v in after.items() if before.get(k) != v and (not clipped or k in before)]
                if not partial:
                    changes += [dict(path=k, change="deleted", size_bytes=0) for k in before.keys()-after.keys()]
                outcome.update(artifacts=changes[:100], artifacts_truncated=clipped or partial or len(changes)>100)
        except Exception as exc:
            outcome.update(error=type(exc).__name__)
            if proc.poll() is None:
                stop_group(proc.pid, proc)
        finally:
            with running.io_lock:
                if running.master_fd is not None:
                    os.close(running.master_fd)
                    running.master_fd = None
                if proc.stdout:
                    proc.stdout.close()
                if proc.stdin:
                    with suppress(OSError):
                        proc.stdin.close()
            with self.lock:
                row.update(outcome, finished_at=time.time())
                self.active.pop(ident, None)
                try:
                    self._save(row)
                    self._prune()
                finally:
                    running.done.set()

    def _visible(self, row, *, need_write=False):
        selected = resolve(self.state, row["cwd"], workspace=row["workspace"], need_exec=need_write,
                           allow_missing=True)
        if selected.generation != row["generation"] or selected.root_identity != row["root_identity"]:
            raise BridgeError("stale_session")

    def _lookup(self, ident):
        with self.lock:
            if ident not in self.records:
                raise BridgeError("unknown_session")
            return dict(self.records[ident]), self.active.get(ident)

    def verify_receipt(self, ident):
        row,_ = self._lookup(ident)
        self._visible(row)

    def recent(self, workspace):
        with self.lock:
            rows=sorted((r for r in self.records.values() if r.get("finished_at")),
                        key=lambda r:r["finished_at"],reverse=True)
        result=[]
        for row in rows:
            if workspace and workspace!=row["workspace"]:
                continue
            try:
                self._visible(row)
            except (ValueError,OSError):
                continue
            public=_public(row)
            result.append({k:public.get(k) for k in ("session_id","workspace","command_preview",
                          "status","exit_code","duration_seconds","finished_at")})
            if len(result)==3:
                break
        return result

    def _wait(self, ident, seconds, pattern, offset, strip, owner):
        end = time.monotonic()+seconds
        row,proc = self._lookup(ident)
        if not owner:
            self._visible(row)
        path = self.folder/ident/"output.log"
        position, carry = offset or 0,b""
        while True:
            done = proc is None or proc.done.is_set()
            if pattern or offset is not None:
                require_private(path)
                with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as log:
                    limit = log.seek(0,2)
                    if pattern and position < limit:
                        log.seek(position)
                        while position < limit:
                            piece=log.read(min(65536,limit-position))
                            if not piece:
                                break
                            position+=len(piece)
                            block=carry+piece
                            text=block.decode(errors="replace")
                            text=_strip_ansi(text) if strip else text
                            # Internal buffer edges are not the start/end of the log.
                            hit=pattern.search(text, int(position-len(block)>(offset or 0) and bool(text)))
                            if hit and (position == limit or hit.end()<len(text)-1):
                                return dict(pattern_matched=True, timed_out_waiting=False)
                            carry=block[-65536:]
                    if offset is not None and limit>offset:
                        break
            if done:
                break
            left=end-time.monotonic()
            if left<=0:
                return dict(pattern_matched=False,timed_out_waiting=seconds>0)
            proc.done.wait(min(.08,left) if pattern or offset is not None else left)
        return dict(pattern_matched=False,timed_out_waiting=False)

    def check_session(self, session_id=None, tail_lines=100, offset_bytes=None, grep=None,
                      status=None, limit=30, *, owner=False, strip_ansi=False, wait_seconds=0,
                      wait_for_pattern=None, grep_regex=False, grep_case_sensitive=True):
        matcher = _pattern(grep,grep_regex,grep_case_sensitive)
        pattern = _pattern(wait_for_pattern)
        if session_id is not None:
            flags = self._wait(session_id, wait_seconds,pattern,offset_bytes,strip_ansi,owner)
        if session_id is None:
            with self.lock:
                rows = [dict(r) for r in self.records.values()]
            results=[]
            for row in sorted(rows,key=lambda r:r["started_at"],reverse=True):
                if status and row["status"]!=status:
                    continue
                if not owner:
                    try:
                        self._visible(row)
                    except (OSError,ValueError):
                        continue
                entry=_public(row)
                entry.pop("artifacts",None)
                results.append(entry)
                if len(results)>=limit:
                    break
            return {"sessions":results}
        visible,_ = self._lookup(session_id)
        if not owner:
            self._visible(visible)
        return dict(_output(self.folder,visible,tail_lines,offset_bytes,matcher,strip_ansi),**flags)

    def control_session(self, session_id, action, input_text=None, append_newline=False, *, owner=False,
                        wait_seconds=.5,strip_ansi=False,on_started=None):
        row,proc = self._lookup(session_id)
        if not owner or action!="kill":
            self._visible(row,need_write=action!="kill")
        if action == "kill":
            if proc:
                proc.cancel.set()
                if on_started:
                    on_started(session_id)
                if not proc.done.wait(10):
                    raise BridgeError("session_stop_timeout")
            return self.check_session(session_id, owner=owner,strip_ansi=strip_ansi)
        if action != "send_input" or input_text is None or not proc:
            raise BridgeError("session_not_writable")
        require_active(self.state)
        payload = (input_text + ("\n" if append_newline else "")).encode()
        if len(payload) > 65536:
            raise BridgeError("input_too_large")
        with proc.io_lock, locked(self.state,"workspaces.lock",shared=True):
            require_active(self.state)
            self._visible(row, need_write=True)
            if proc.proc.poll() is not None:
                raise BridgeError("session_not_writable")
            fd = proc.master_fd if proc.master_fd is not None else proc.proc.stdin.fileno()
            os.set_blocking(fd, False)
            sent, end = 0, time.monotonic()+2
            while sent < len(payload):
                if time.monotonic() >= end or not select.select([], [fd], [], max(0,end-time.monotonic()))[1]:
                    raise BridgeError("input_timeout", bytes_written=sent)
                try:
                    self._visible(row, need_write=True)
                    sent += os.write(fd, payload[sent:])
                    if on_started:
                        on_started(session_id)
                except BlockingIOError:
                    continue
                except OSError:
                    raise BridgeError("session_not_writable") from None
        proc.done.wait(wait_seconds)
        return dict(self.check_session(session_id, owner=owner,strip_ansi=strip_ansi), bytes_written=sent)

    def kill_all(self):
        with self.lock:
            active = list(self.active.items())
            for _, proc in active:
                proc.cancel.set()
        for _, proc in active:
            if not proc.done.wait(10):
                raise BridgeError("session_stop_timeout")
        return {"stopped": [ident for ident, _ in active]}


def history(state, session_id=None, tail_lines=100, status=None, limit=30):
    """Owner-only offline history. Reading logs never signals processes or mutates metadata."""
    rows = []
    for path in (state / "sessions").iterdir():
        if not ipc.ID.fullmatch(path.name) or (session_id is not None and path.name != session_id):
            continue
        require_private(path, stat.S_ISDIR, 0o700)
        if not (path / "meta.json").is_file():
            continue
        data = policy.read(path / "meta.json")
        if data.get("session_id") != path.name:
            raise BridgeError("invalid_session")
        if session_id:
            return _output(path.parent, data, max(1, min(tail_lines, 2000)))
        if not status or data["status"] == status:
            rows.append(_public(data))
    if session_id:
        raise BridgeError("unknown_session")
    rows.sort(key=lambda row: row["started_at"], reverse=True)
    return {"sessions": rows[:max(1,min(limit,200))]}

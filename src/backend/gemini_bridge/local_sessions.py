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

from . import (
    local_approvals as approvals,
    local_daemon_ipc as ipc,
    local_egress_proxy as egress,
    local_host_policy as policy,
    local_runtime as runtime,
    local_sandbox as sandbox,
    local_violations as violations,
)
from .local_agent_state import BridgeError, client_session, locked, require_active, require_private
from .local_workspaces import resolve_exec_workspace, resolve_workspace_path as resolve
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
    def _signal_session(sig):
        with suppress(ProcessLookupError):
            os.killpg(pid, sig)
        with suppress(Exception):
            pids, _ = runtime._scan_session_pids(pid)
            for child_pid in pids:
                with suppress(ProcessLookupError, PermissionError, OSError):
                    os.kill(child_pid, sig)

    def _any_alive():
        try:
            os.killpg(pid, 0)
            return True
        except ProcessLookupError:
            pass
        with suppress(Exception):
            pids, _ = runtime._scan_session_pids(pid)
            if pids:
                return True
        return False

    _signal_session(signal.SIGTERM)
    end = time.monotonic() + 3
    while time.monotonic() < end:
        if proc:
            proc.poll()
        if not _any_alive():
            break
        time.sleep(0.04)
    else:
        _signal_session(signal.SIGKILL)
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
        # Also inspect unquoted / double-quoted command substitutions outside heredocs.
        # Single-quoted segments are literal data and skipped.
        subst_quote = ""
        subst_i = 0
        while subst_i < len(source):
            ch = source[subst_i]
            if ch == "\\" and subst_quote != "'" and subst_i + 1 < len(source):
                subst_i += 2
                continue
            if ch == "'" and subst_quote != '"':
                subst_quote = "" if subst_quote == "'" else "'"
                subst_i += 1
                continue
            if ch == '"' and subst_quote != "'":
                subst_quote = "" if subst_quote == '"' else '"'
                subst_i += 1
                continue
            if subst_quote != "'":
                m = _SUBSTITUTION.match(source, subst_i)
                if m:
                    commands(m[1] or m[2], depth + 1)
                    subst_i = m.end()
                    continue
            subst_i += 1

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
            if exe == "sudo":
                raise BridgeError("dangerous_command")
            i += 1
            while i < len(words) and words[i].startswith("-"):
                takes_value = (exe == "sudo" and words[i] in {"-u", "-g", "-p"}
                               or exe == "xargs" and words[i] in {"-I", "-n", "-P", "-L"}
                               or exe == "nice" and words[i] == "-n"
                               or exe == "env" and words[i] in {"-u", "-C", "-S"})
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


def _launch(argv, folder, env, log_path, use_pty, pty_fds=None):
    common = dict(cwd=folder, env=env, start_new_session=True, close_fds=True)
    parts=tuple(sorted({match[1].encode() for key,value in env.items() if key in runtime.PROXY_KEYS
                        if (match:=re.match(r"^(?:[\w+.-]+://)?([^/\s]+@)",value.strip()))},key=len,reverse=True))
    if not use_pty:
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,**common)
        os.set_blocking(proc.stdout.fileno(),False)
        return Process(proc,None,private_parts=parts)
    master, slave = pty_fds if pty_fds is not None else pty_api.openpty()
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
    def __init__(self, state, stop, *, violation_store=None, proxy_manager=None, broker=None,
                 sandbox_backend=None, unsandboxed_backend=None, bridge_root=None):
        self.state, self.stop = state, stop
        self.bridge_root = bridge_root or state.parent
        self.folder = state / "sessions"
        self.lock = threading.RLock()
        self.records, self.active = {}, {}
        self.violations = violation_store or violations.ViolationStore()
        self.proxy_manager = proxy_manager
        self.broker = broker or approvals.ApprovalBroker(state, bridge_root=self.bridge_root)
        self.sandbox_backend = sandbox_backend or sandbox.SeatbeltBackend()
        self.unsandboxed_backend = unsandboxed_backend or sandbox.HostUnsandboxedBackend()
        self.sandbox_health = self.sandbox_backend.self_check()
        self._proxy_owned = False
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

    def _ensure_proxy(self):
        if self.proxy_manager is None:
            self.proxy_manager = egress.EgressProxyManager(self.violations)
            self._proxy_owned = True
        if not self.proxy_manager.healthy:
            self.proxy_manager.start()
        return self.proxy_manager

    def _approval_wait_seconds(self):
        raw = os.environ.get("GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS")
        if raw is None:
            return approvals.DEFAULT_APPROVAL_WAIT_SECONDS
        try:
            return max(0.0, min(approvals.MAX_APPROVAL_WAIT_SECONDS, float(raw)))
        except ValueError:
            return approvals.DEFAULT_APPROVAL_WAIT_SECONDS

    def _scope_covered(self, scope_type, target, active_presets, allowed_domains, extra_write_dirs, has_l3):
        if has_l3:
            return True
        if scope_type == "unsandboxed":
            return False
        if scope_type == "preset":
            return target in active_presets
        if scope_type == "net_domain":
            if target.startswith("*."):
                return target in allowed_domains
            return egress.domain_allowed(target, allowed_domains)
        if scope_type == "fs_write":
            tgt = Path(target).resolve(strict=False)
            return any(tgt == d or tgt.is_relative_to(d) for d in extra_write_dirs)
        return False

    def _collect_capabilities(self, ws_row):
        presets = list(ws_row.get("sandbox_presets") or [])
        leases = approvals.active_leases(self.state, workspace=ws_row["name"])
        allowed_domains = egress.expand_preset_domains(presets)
        extra_write_dirs = []
        has_l3 = False
        for lease in leases:
            if lease["level"] == "L3" or lease["scope_type"] == "unsandboxed":
                has_l3 = True
            elif lease["scope_type"] == "preset":
                if lease["target"] not in presets:
                    presets.append(lease["target"])
                for dom in egress.expand_preset_domains([lease["target"]]):
                    if dom not in allowed_domains:
                        allowed_domains.append(dom)
            elif lease["scope_type"] == "net_domain":
                if lease["target"] not in allowed_domains:
                    allowed_domains.append(lease["target"])
            elif lease["scope_type"] == "fs_write":
                extra_write_dirs.append(Path(lease["target"]).resolve(strict=False))
        return presets, allowed_domains, extra_write_dirs, has_l3, leases

    def _apply_carveout(self, scope_type, target, presets, allowed_domains, extra_write_dirs):
        if scope_type == "unsandboxed":
            return True
        if scope_type == "preset":
            if target not in presets:
                presets.append(target)
            for dom in egress.expand_preset_domains([target]):
                if dom not in allowed_domains:
                    allowed_domains.append(dom)
        elif scope_type == "net_domain":
            if target not in allowed_domains:
                allowed_domains.append(target)
        elif scope_type == "fs_write":
            p = Path(target).resolve(strict=False)
            if p not in extra_write_dirs:
                extra_write_dirs.append(p)
        return False

    def run_command(self, command=None, argv=None, cwd=None, workspace=None, env=None,
                    wait_seconds=15.0, timeout_seconds=600, pty=False, is_daemon=False,
                    track_artifacts=False, wait_for_pattern=None, strip_ansi=False,
                    elevation=None, approval_ticket_id=None, on_started=None):
        _pattern(wait_for_pattern)
        require_active(self.state)
        if not 0 <= wait_seconds <= 60 or timeout_seconds < 1:
            raise BridgeError("invalid_timeout")
        if elevation is not None and approval_ticket_id is not None:
            raise BridgeError("invalid_arguments")
        selected, base_tier, ws_row = resolve_exec_workspace(self.state, cwd, workspace=workspace)
        if base_tier == "L0" and (elevation is not None or approval_ticket_id is not None):
            raise BridgeError("ro_workspace_escalation_denied")
        guard_command(self.state, command, argv, selected.path)

        # Resolve capabilities from workspace presets + active TTL leases.
        presets, allowed_domains, extra_write_dirs, has_l3, active_lease_rows = (
            ([], [], [], False, []) if base_tier == "L0" else self._collect_capabilities(ws_row)
        )
        sid = client_session.get()
        raw_redacted = runtime.redact_proxy(command or shlex.join(argv))
        preview = raw_redacted[:300]
        env_overrides = {
            k: runtime.redact_proxy(v)[:200]
            for k, v in list((env or {}).items())[:32]
        }
        consumed_ticket = None
        if approval_ticket_id is not None:
            ticket_info = self.broker.get_ticket(approval_ticket_id)
            p_hash = approvals.payload_hash(
                workspace=selected.workspace,
                cwd_realpath=str(selected.path),
                root_identity=selected.root_identity,
                command=command,
                argv=argv,
                env=env,
                pty=pty,
                is_daemon=is_daemon,
                scope_type=ticket_info.scope_type,
                target=ticket_info.target,
            )
            consumed_ticket = self.broker.consume_approved_ticket(
                approval_ticket_id, p_hash, current_generation=selected.generation
            )
            if self._apply_carveout(
                consumed_ticket.scope_type, consumed_ticket.target, presets, allowed_domains, extra_write_dirs
            ):
                has_l3 = True
        elif elevation is not None:
            scope_type = elevation["scope_type"]
            raw_target = elevation["target"]
            reason = elevation["reason"]
            req_ttl = elevation.get("requested_ttl_minutes")
            risk_level, canonical_target, target_identity = approvals.validate_scope(
                scope_type, raw_target, bridge_root=self.bridge_root, bridge_state=self.state
            )
            if not self._scope_covered(scope_type, canonical_target, presets, allowed_domains, extra_write_dirs, has_l3):
                p_hash = approvals.payload_hash(
                    workspace=selected.workspace,
                    cwd_realpath=str(selected.path),
                    root_identity=selected.root_identity,
                    command=command,
                    argv=argv,
                    env=env,
                    pty=pty,
                    is_daemon=is_daemon,
                    scope_type=scope_type,
                    target=canonical_target,
                )
                if (
                    self.broker.is_denied(sid, selected.workspace, scope_type, canonical_target, p_hash)
                    or self.broker.recently_denied(workspace=selected.workspace, payload_hash=p_hash)
                ):
                    return dict(
                        status="user_denied_final",
                        retryable=False,
                        error="elevation_denied",
                        message="用户已明确拒绝该提权，禁止重试或换壳绕行，请直接汇报限制。",
                    )
                ticket = self.broker.find_reusable(
                    workspace=selected.workspace,
                    payload_hash=p_hash,
                    generation=selected.generation,
                )
                reused = ticket is not None
                if ticket is None:
                    ticket = self.broker.create_ticket(
                        workspace_row=ws_row,
                        cwd=str(selected.path),
                        client_session_id=sid,
                        command_preview=preview,
                        command_full=raw_redacted[:4096],
                        command_full_length=len(raw_redacted),
                        command_truncated=len(raw_redacted) > 300,
                        env_overrides=env_overrides,
                        scope_type=scope_type,
                        target=canonical_target,
                        target_identity=target_identity,
                        risk_level=risk_level,
                        reason=reason,
                        requested_ttl_minutes=req_ttl,
                        p_hash=p_hash,
                        violations=[],
                    )
                wait_start = time.monotonic()
                decision = self.broker.wait_for_decision(ticket.ticket_id, self._approval_wait_seconds(), stop_event=self.stop)
                waited = time.monotonic() - wait_start
                if decision == "denied":
                    return dict(
                        status="user_denied_final",
                        retryable=False,
                        error="elevation_denied",
                        ticket_id=ticket.ticket_id,
                        message="用户已明确拒绝该提权，禁止重试或换壳绕行，请直接汇报限制。",
                    )
                if decision == "expired":
                    return dict(
                        status="approval_expired",
                        retryable=False,
                        error="approval_ticket_expired",
                        ticket_id=ticket.ticket_id,
                    )
                if decision != "approved":
                    return dict(
                        status="pending_approval",
                        ticket_id=ticket.ticket_id,
                        reused_ticket=reused,
                        retry_after_seconds=5,
                        approval_expires_at=ticket.expires_at,
                        scope_type=scope_type,
                        target=canonical_target,
                        risk_level=risk_level,
                        hint="审批弹窗仍在 Gemini Bridge Manager 中等待（票据 5 分钟有效）。可用 check_session(ticket_id=..., wait_seconds=10) 长轮询状态（单次最多等待 12 秒）。批准后有两种重试方式（二选一，参数互斥）：1) 传 approval_ticket_id 并去掉 elevation；2) 省略 approval_ticket_id，以完全相同参数（含原 elevation）重新调用以自动复用已批准票据。若超时丢失 ticket_id，调用无参 check_session() 查看 approvals。",
                    )
                consumed_ticket = self.broker.consume_approved_ticket(
                    ticket.ticket_id, p_hash, current_generation=selected.generation
                )
                # Reload workspace row after waiting for approval and refresh capabilities.
                from . import local_workspaces as ws_mod
                fresh_ws_row = ws_mod.registry(self.state)["workspaces"].get(selected.workspace)
                if (
                    not fresh_ws_row
                    or fresh_ws_row.get("access") != "workspace"
                    or fresh_ws_row.get("generation") != selected.generation
                    or fresh_ws_row.get("root_identity") != selected.root_identity
                ):
                    raise BridgeError("workspace_changed")
                ws_row = fresh_ws_row
                presets, allowed_domains, extra_write_dirs, has_l3, active_lease_rows = self._collect_capabilities(ws_row)
                if self._apply_carveout(
                    consumed_ticket.scope_type, consumed_ticket.target, presets, allowed_domains, extra_write_dirs
                ):
                    has_l3 = True
                wait_seconds = min(wait_seconds, max(1.0, approvals.ELEVATION_CALL_BUDGET_SECONDS - waited))

        # Re-determine effective isolation tier.
        if base_tier == "L0":
            effective_level = "L0"
        elif has_l3:
            effective_level = "L3"
        elif presets or allowed_domains or extra_write_dirs:
            effective_level = "L2"
        else:
            effective_level = "L1"

        if effective_level != "L3" and not self.sandbox_health.get("ok"):
            self.sandbox_health = self.sandbox_backend.self_check()
            if not self.sandbox_health.get("ok"):
                raise BridgeError("sandbox_unavailable", reason=self.sandbox_health.get("error"))

        exec_id = uuid.uuid4().hex[:16]
        proxy_binding = None
        proxy_env = None
        if effective_level in ("L1", "L2"):
            proxy_mgr = self._ensure_proxy()
            upstream_env = runtime.network_env(self.state)
            proxy_binding = proxy_mgr.allocate(exec_id, allowed_domains, upstream_env=upstream_env)
            proxy_env = proxy_binding.env_vars

        try:
            child_env = runtime.build_agent_env(
                env,
                state=self.state,
                sandbox_level=effective_level,
                proxy_env=proxy_env,
            )
        except BaseException:
            if proxy_binding is not None and self.proxy_manager is not None:
                self.proxy_manager.release(exec_id)
            raise

        raw_args = argv if argv is not None else ["/bin/bash", "--noprofile", "--norc", "-c", command]
        home_eff = Path.home().resolve(strict=False)
        try:
            home_real = runtime.macos_real_home().resolve(strict=False)
        except OSError:
            home_real = home_eff

        pty_fds = None
        pty_slave_path = None
        if pty and effective_level != "L3":
            try:
                pty_fds = pty_api.openpty()
                pty_slave_path = Path(os.ttyname(pty_fds[1])).resolve(strict=False)
            except BaseException:
                if pty_fds is not None:
                    for fd in pty_fds:
                        with suppress(OSError):
                            os.close(fd)
                if proxy_binding is not None and self.proxy_manager is not None:
                    self.proxy_manager.release(exec_id)
                raise

        spec = sandbox.PolicySpec(
            exec_id=exec_id,
            level=effective_level,
            workspace=selected.workspace,
            workspace_root=selected.root,
            cwd=selected.path,
            effective_home=home_eff,
            real_home=home_real,
            bridge_root=self.bridge_root,
            bridge_state=self.state,
            private_tmpdir=sandbox.make_private_tmpdir(exec_id, self.state),
            writable_dirs=list(extra_write_dirs),
            pty_slave=pty_slave_path,
            allow_localhost=False if effective_level == "L0" else bool(ws_row.get("allow_localhost", True)),
            proxy_http_port=proxy_binding.http_port if proxy_binding else None,
            proxy_socks_port=proxy_binding.socks_port if proxy_binding else None,
            allow_tls_mach=bool(allowed_domains),
            presets=tuple(presets),
        )
        backend = self.unsandboxed_backend if effective_level == "L3" else self.sandbox_backend
        try:
            prepared = backend.prepare(spec, raw_args, child_env)
        except BaseException:
            if pty_fds is not None:
                for fd in pty_fds:
                    with suppress(OSError):
                        os.close(fd)
            if proxy_binding is not None and self.proxy_manager is not None:
                self.proxy_manager.release(exec_id)
            raise

        before, clipped = snapshot(selected.root) if track_artifacts else ({}, False)
        ident = uuid.uuid4().hex
        with locked(self.state, "workspaces.lock", shared=True), self.lock:
            try:
                require_active(self.state)
                if self.stop.is_set():
                    raise BridgeError("daemon_stopping")
                recheck, recheck_tier, _ = resolve_exec_workspace(self.state, cwd, workspace=workspace)
                if recheck != selected or recheck_tier != base_tier:
                    raise BridgeError("workspace_changed")
                path = policy.ensure_dir(self.folder / ident)
                output = path / "output.log"
                output.touch(mode=0o600, exist_ok=False)
                started = time.time()
                try:
                    fds_to_pass = pty_fds
                    pty_fds = None
                    running = _launch(prepared.argv, selected.path, prepared.env, output, pty, pty_fds=fds_to_pass)
                except OSError as exc:
                    shutil.rmtree(path)
                    raise BridgeError("command_launch_failed", errno=exc.errno) from None
            except BaseException:
                if pty_fds is not None:
                    for fd in pty_fds:
                        with suppress(OSError):
                            os.close(fd)
                prepared.cleanup()
                if proxy_binding is not None and self.proxy_manager is not None:
                    self.proxy_manager.release(exec_id)
                raise
            if on_started:
                on_started(ident)
            if effective_level == "L3":
                try:
                    from .local_host_daemon import audit
                    audit(
                        self.state,
                        "l3_unsandboxed_exec",
                        session_id=ident,
                        workspace=selected.workspace,
                        exec_id=exec_id,
                        ticket_id=consumed_ticket.ticket_id if consumed_ticket else None,
                    )
                except Exception:
                    pass
            proc = running.proc
            identity = None
            with suppress(OSError):
                identity = runtime.probe_process_identity(proc.pid)
            row = dict(
                session_id=ident,
                exec_id=exec_id,
                workspace=selected.workspace,
                generation=selected.generation,
                root_identity=selected.root_identity,
                cwd=str(selected.path),
                status="running",
                command_preview=preview,
                pty=pty,
                is_daemon=is_daemon,
                pid=proc.pid,
                identity=identity,
                started_at=started,
                exit_code=None,
                timeout_seconds=None if is_daemon else timeout_seconds,
                artifacts=[],
                artifacts_tracked=track_artifacts,
                artifacts_truncated=False,
                sandbox_level=effective_level,
                sandbox_backend=prepared.backend,
                sandbox_blocked=False,
                attribution="OK",
                sandbox_violations=[],
                suggested_elevation=None,
                sandbox_warning=None,
                output_trust="untrusted_data",
            )
            self.records[ident], self.active[ident] = row, running
            try:
                self._save(row)
                threading.Thread(
                    target=self._monitor,
                    args=(running, row, selected, before, clipped, prepared, proxy_binding is not None),
                    name="session-" + ident,
                ).start()
            except BaseException:
                stop_group(proc.pid, proc)
                self.active.pop(ident)
                self.records.pop(ident)
                prepared.cleanup()
                if proxy_binding is not None and self.proxy_manager is not None:
                    self.proxy_manager.release(exec_id)
                raise
        result = self.check_session(ident, wait_seconds=wait_seconds, wait_for_pattern=wait_for_pattern,
                                    strip_ansi=strip_ansi)
        if active_lease_rows:
            result["active_leases"] = [
                {k: lr[k] for k in ("lease_id", "level", "scope_type", "target", "expires_at")}
                for lr in active_lease_rows
            ]
        if result["status"] == "running":
            result.update(output_so_far=result["output"], hint="poll with check_session")
        return result

    def _monitor(self, running, row, selected, before, clipped, prepared=None, has_proxy=False):
        ident, proc = row["session_id"], running.proc
        exec_id = row.get("exec_id")
        level = row.get("sandbox_level", "L1")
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
            # Deterministic sandbox violation attribution (Unified Log + Egress Proxy).
            if exec_id and level in ("L0", "L1", "L2"):
                drain_ms = 150 if outcome["status"] == "failed" else (
                    40 if (self.violations.monitor and self.violations.monitor.healthy) else 0
                )
                viols = self.violations.wait_and_get(exec_id, drain_ms=drain_ms)
                try:
                    home_dirs = approvals._home_dirs()
                except Exception:
                    home_dirs = (Path.home().resolve(strict=False),)
                if viols and outcome["status"] == "failed":
                    outcome["status"] = "sandbox_blocked"
                    outcome["sandbox_blocked"] = True
                    outcome["attribution"] = "SANDBOX_BLOCKED"
                    outcome["sandbox_violations"] = [v.public() for v in viols[:20]]
                    outcome["suggested_elevation"] = violations.suggest_elevation(
                        viols,
                        workspace_root=selected.root,
                        home_dirs=home_dirs,
                        bridge_root=self.bridge_root,
                        bridge_state=self.state,
                        allow_ro_only=(level == "L0"),
                    )
                elif outcome["status"] == "failed":
                    outcome["sandbox_blocked"] = False
                    outcome["attribution"] = "COMMAND_ERROR"
                    outcome["sandbox_violations"] = []
                    outcome["suggested_elevation"] = None
                elif outcome["status"] == "succeeded":
                    outcome["sandbox_blocked"] = False
                    outcome["attribution"] = "OK"
                    silent_auth = violations.detect_silent_auth_denials(viols)
                    if silent_auth:
                        outcome["sandbox_warning"] = (
                            "沙箱拦截了 Keychain/SSH 认证，命令虽返回 0 但认证可能已静默失败："
                            + ", ".join(silent_auth[:3])
                        )
                        outcome["sandbox_violations"] = [v.public() for v in viols[:20]]
                        outcome["suggested_elevation"] = violations.suggest_elevation(
                            viols,
                            workspace_root=selected.root,
                            home_dirs=home_dirs,
                            bridge_root=self.bridge_root,
                            bridge_state=self.state,
                            allow_ro_only=(level == "L0"),
                        )
            elif outcome["status"] == "failed":
                outcome["sandbox_blocked"] = False
                outcome["attribution"] = "COMMAND_ERROR"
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
            if has_proxy and exec_id and self.proxy_manager is not None:
                with suppress(Exception):
                    self.proxy_manager.release(exec_id)
            if prepared is not None:
                with suppress(Exception):
                    prepared.cleanup()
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
        if need_write and row.get("sandbox_level") == "L0":
            selected, tier, _ = resolve_exec_workspace(self.state, row["cwd"], workspace=row["workspace"])
            if tier != "L0" or selected.generation != row["generation"] or selected.root_identity != row["root_identity"]:
                raise BridgeError("stale_session")
            return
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

    def _verify_ticket_visible(self, info):
        workspace = str(info.get("workspace") or "")
        if info.get("scope_type") == "remote" or workspace.startswith("remote:"):
            from . import local_modules as modules, local_remote_policy as rpol
            modules.require_remote(self.state)
            host_id = workspace.split(":", 1)[1] if workspace.startswith("remote:") else ""
            if host_id:
                cfg, _ = rpol.load_hosts_config(self.state)
                if host_id not in cfg.hosts:
                    raise BridgeError("unknown_remote_host", host_id=host_id)
            return
        resolve(self.state, ".", workspace=workspace, kind="dir")

    def open_approvals(self, *, owner=False, limit=20):
        rows = self.broker.open_tickets(limit=limit)
        if owner:
            return rows
        out = []
        for row in rows:
            try:
                self._verify_ticket_visible(row)
            except (OSError, ValueError):
                continue
            out.append(row)
        return out

    def check_session(self, session_id=None, ticket_id=None, tail_lines=100, offset_bytes=None, grep=None,
                      status=None, limit=30, *, owner=False, strip_ansi=False, wait_seconds=0,
                      wait_for_pattern=None, grep_regex=False, grep_case_sensitive=True):
        if ticket_id is not None:
            info = self.broker.status(ticket_id)
            if not owner:
                self._verify_ticket_visible(info)
            effective_wait = min(max(0.0, float(wait_seconds or 0.0)), approvals.MAX_TICKET_POLL_WAIT_SECONDS)
            waited = False
            if effective_wait > 0 and info["status"] in ("pending_approval", "approving"):
                self.broker.wait_for_decision(ticket_id, effective_wait, stop_event=self.stop)
                waited = True
                info = self.broker.status(ticket_id)
                if not owner:
                    self._verify_ticket_visible(info)
            timed_out = bool(waited and info["status"] in ("pending_approval", "approving"))
            result = dict(info, timed_out_waiting=timed_out)
            if info["status"] == "pending_approval":
                result["retry_after_seconds"] = 5
            return result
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
            return {"sessions":results, "approvals": self.open_approvals(owner=owner)}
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
        if self._proxy_owned and self.proxy_manager is not None:
            with suppress(Exception):
                self.proxy_manager.stop()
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

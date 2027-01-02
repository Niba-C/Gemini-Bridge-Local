"""Private local RPC. Fall back only before sending anything, never replay a submitted job."""
import ctypes
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress

from .local_agent_state import BridgeError, require_private
from .local_host_policy import ensure_dir, private, read, save

LIMIT = 12 << 20
ID = re.compile("[a-f0-9]{32}")
FALLBACK = {errno.EPERM, errno.EACCES, errno.ENOENT, errno.ECONNREFUSED}
DIRS = ("daemon", "daemon/queue", "daemon/queue/pending", "daemon/queue/responses",
        "host-jobs", "dcc-sessions", "logs")
FILES = ("host-dev.json", "host-dev.lock", "daemon/daemon.json", "daemon/daemon.pid", "logs/daemon.log")


def socket_path(state):
    path = state / "daemon/daemon.sock"
    if len(os.fsencode(path)) >= 104:
        key = hashlib.sha256(os.fsencode(state)).hexdigest()[:12]
        return Path("/tmp") / ("gb-daemon-" + key) / "daemon.sock"
    return path


def check_state(state):
    for name in DIRS + FILES:
        with suppress(FileNotFoundError):
            private(state / name, stat.S_ISDIR if name in DIRS else stat.S_ISREG)
    sock = socket_path(state)
    if sock.parent != state / "daemon":
        with suppress(FileNotFoundError):
            require_private(sock.parent, stat.S_ISDIR, 0o700)
    for path in {sock, state / "daemon/daemon.sock"}:
        with suppress(FileNotFoundError):
            require_private(path, stat.S_ISSOCK)


def alive_pid(pid, *, allow_eperm=False):
    if type(pid) is not int or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return allow_eperm


def heartbeat(state):
    try:
        info = read(state / "daemon/daemon.json", 8192)
        if (info["uid"] == os.getuid() and info["socket_path"] == str(socket_path(state))
                and info["installation"] == read(state / "workspace-mode.json")["installation"]
                and -2 < time.time() - info["heartbeat_at"] < 15
                and alive_pid(info["pid"], allow_eperm=True)
                and re.fullmatch("[a-f0-9]{64}", info["auth_token"])):
            return info
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return {}


def is_daemon_alive(state):
    return bool(heartbeat(state))


def status(state, probe=False):
    info = heartbeat(state) if state else {}
    channel = "none"
    if info:
        channel = "uds" if socket_path(state).exists() and not forced() else "file_queue"
        if probe:
            try:
                pong = DaemonClient(state).request("ping", {}, timeout=1.5)
                channel = pong["transport"]
                info.update(active_jobs=pong["active_jobs"], client_activity=pong.get("client_activity"),
                            sandbox=pong.get("sandbox"), remote=pong.get("remote"))
            except (OSError, ValueError, KeyError, RuntimeError):
                channel = "none"
                info = {}
    return dict(alive=bool(info), client_activity=info.get("client_activity"), sandbox=info.get("sandbox"),
                remote=info.get("remote"),
                pid=info.get("pid"), version=info.get("version"),
                active_jobs=info.get("active_jobs", 0), aqua_session=info.get("aqua_session"),
                heartbeat_at=info.get("heartbeat_at"), channel=channel, transport_available=channel)


def forced():
    return os.environ.get("GEMINI_BRIDGE_FORCE_QUEUE_IPC") == "1"


def peer_uid(conn):
    uid = ctypes.c_uint()
    gid = ctypes.c_uint()
    if ctypes.CDLL(None).getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        raise PermissionError("invalid_peer")
    return uid.value


def encode(obj):
    data = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode("utf8")
    if len(data) > LIMIT:
        raise ValueError("rpc_payload_too_large")
    return data


def send(conn, obj):
    data = encode(obj)
    conn.sendall(struct.pack(">I", len(data)) + data)


def receive(conn):
    def exact(n):
        data = bytearray()
        while len(data) < n:
            part = conn.recv(n - len(data))
            if not part:
                raise ConnectionError("daemon_disconnected")
            data.extend(part)
        return data
    size, = struct.unpack(">I", exact(4))
    if not 1 <= size <= LIMIT:
        raise ValueError("invalid_packet")
    obj = json.loads(exact(size))
    if not isinstance(obj, dict):
        raise ValueError("invalid_packet")
    return obj


class DaemonClient:
    def __init__(self, state):
        self.state = state
        self.closed = threading.Event()
        self.conn = None

    def close(self):
        self.closed.set()
        if self.conn:
            with suppress(OSError):
                self.conn.shutdown(socket.SHUT_RDWR)

    def request(self, op, payload, timeout=30, *, token=None, client_meta=None):
        info = heartbeat(self.state)
        if not info:
            raise RuntimeError("daemon_offline")
        ident = uuid.uuid4().hex
        req = dict(id=ident, token=info["auth_token"] if token is None else token, op=op, payload=payload)
        if client_meta is not None:
            req["_client"] = client_meta
        if self.closed.is_set():
            raise RuntimeError("client_closed")
        reply = None
        if not forced():
            try:
                self.conn = socket.socket(socket.AF_UNIX)
                self.conn.settimeout(timeout)
                self.conn.connect(info["socket_path"])
            except OSError as exc:
                if self.conn:
                    self.conn.close()
                if exc.errno not in FALLBACK or not heartbeat(self.state):
                    raise
            else:
                with self.conn:
                    if peer_uid(self.conn) != os.getuid():
                        raise PermissionError("invalid_peer")
                    send(self.conn, req)
                    reply = receive(self.conn)
        if reply is None:
            encode(req)
            folder = self.state / "daemon/queue"
            pending = folder / "pending" / (ident + ".json")
            response = folder / "responses" / pending.name
            for path in (folder, pending.parent, response.parent):
                private(path, stat.S_ISDIR)
            save(pending, req)
            try:
                end = time.monotonic() + timeout
                delay = 0.03
                while not self.closed.is_set() and time.monotonic() < end:
                    try:
                        reply = read(response, LIMIT)
                        break
                    except FileNotFoundError:
                        self.closed.wait(delay)
                        delay = min(0.1, delay * 1.25)
                if reply is None:
                    raise TimeoutError("daemon_response_timeout")
            finally:
                pending.unlink(missing_ok=True)
                response.unlink(missing_ok=True)
        if reply.get("id") != ident:
            raise RuntimeError("invalid_response_id")
        if not reply["ok"]:
            error = reply["error"]
            if error.get("type") == "BridgeError":
                raise BridgeError(error["message"], **error.get("details", {}))
            raise RuntimeError(error["message"])
        return dict(reply["result"], transport=reply["transport"])


class Server:
    def __init__(self, state, token, handler, stop):
        self.state, self.token, self.handler, self.stop = state, token, handler, stop
        self.queue = state / "daemon/queue"
        self.sock = socket_path(state)
        self.ingress_pool = ThreadPoolExecutor(max_workers=8)
        self.owner_pool = ThreadPoolExecutor(max_workers=8)
        self.pool = ThreadPoolExecutor(max_workers=24)
        self.listener = socket.socket(socket.AF_UNIX)
        ensure_dir(self.sock.parent)
        with suppress(FileNotFoundError):
            private(self.sock, stat.S_ISSOCK)
            self.sock.unlink()
        # The daemon starts single-threaded. Restrict the socket at bind time.
        mask = os.umask(0o177)
        try:
            self.listener.bind(str(self.sock))
        finally:
            os.umask(mask)
        self.sock.chmod(0o600)
        self.listener.listen(32)
        self.listener.settimeout(0.2)
        self.clean()
        self.threads = [threading.Thread(target=func, daemon=True) for func in (self.listen, self.consume)]
        for thread in self.threads:
            thread.start()

    def clean(self):
        for sub in ("pending", "responses"):
            for path in (self.queue / sub).iterdir():
                with suppress(OSError):
                    if time.time() - path.lstat().st_mtime > 300:
                        path.unlink()

    def dispatch(self, req, transport):
        ident = req.get("id")
        if not isinstance(ident, str) or not ID.fullmatch(ident):
            raise ValueError("invalid_id")
        response = dict(id=ident, transport=transport, ok=False, result=None, error=None)
        try:
            token = req.get("token")
            if not isinstance(token, str) or not hmac.compare_digest(token.encode(), self.token.encode()):
                raise PermissionError("unauthorized")
            if not isinstance(req["payload"], dict):
                raise ValueError("invalid_payload")
            meta=req.get("_client")
            if meta is not None and (not isinstance(meta,dict) or meta.get("name")!="mcp-stdio"
                    or not isinstance(meta.get("session_id"),str)
                    or not re.fullmatch("[0-9a-f]{16}",meta["session_id"])):
                raise BridgeError("invalid_client")
            result = self.handler(req["op"], req["payload"], **({"client_meta":meta} if meta else {}))
            if req["op"] == "workspace_info" and "daemon" in result:
                result["daemon"].update(transport_available=transport, channel=transport)
            response.update(ok=True, result=result)
            encode(response)
        except BridgeError as exc:
            response.update(ok=False, result=None, error=dict(type="BridgeError", message=exc.code, details=exc.details))
        except Exception as exc:
            msg = str(exc) if type(exc) in (PermissionError, RuntimeError, ValueError, TimeoutError) and not getattr(exc, "errno", None) else "host_request_failed"
            response.update(ok=False, result=None, error=dict(type=type(exc).__name__, message=msg[:800]))
        return response

    def listen(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.ingress_pool.submit(self.connection, conn)

    @staticmethod
    def _is_priority_op(op):
        return op == "ping" or (isinstance(op, str) and op.startswith("owner_"))

    def connection(self, conn):
        hand_off = False
        try:
            conn.settimeout(10)
            if peer_uid(conn) != os.getuid():
                return
            req = receive(conn)
            target_pool = self.owner_pool if self._is_priority_op(req.get("op")) else self.pool
            def _handle():
                with conn, suppress(OSError, ValueError, AttributeError):
                    send(conn, self.dispatch(req, "uds"))
            target_pool.submit(_handle)
            hand_off = True
        except (OSError, ValueError, AttributeError, RuntimeError):
            pass
        finally:
            if not hand_off:
                with suppress(OSError):
                    conn.close()

    def respond(self, req):
        save(self.queue / "responses" / (req["id"] + ".json"), self.dispatch(req, "file_queue"))

    def consume(self):
        next_clean = time.monotonic() + 60
        while not self.stop.wait(0.05):
            if time.monotonic() >= next_clean:
                self.clean()
                next_clean = time.monotonic() + 60
            for path in (self.queue / "pending").glob("*.json"):
                try:
                    req = read(path, LIMIT)
                    path.unlink()
                    if ID.fullmatch(path.stem) and req.get("id") == path.stem:
                        target_pool = self.owner_pool if self._is_priority_op(req.get("op")) else self.pool
                        target_pool.submit(self.respond, req)
                except (ValueError, OSError, RecursionError):
                    with suppress(OSError):
                        path.unlink()

    def close(self):
        self.stop.set()
        self.listener.close()
        for thread in self.threads:
            thread.join()
        self.ingress_pool.shutdown(wait=True)
        self.owner_pool.shutdown(wait=True)
        self.pool.shutdown(wait=True)
        self.sock.unlink(missing_ok=True)
        if self.sock.parent != self.state / "daemon":
            with suppress(OSError):
                self.sock.parent.rmdir()

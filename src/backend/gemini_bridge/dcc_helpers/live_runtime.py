"""Standard-library transport shared by editor companions. No editor APIs on HTTP threads."""
import atexit
import contextlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import queue
import secrets
import stat
import tempfile
import threading
import time
import traceback
import types


def execute(params, engine):
    filename = params.get("filename", "<bridge>")
    ns = dict(__name__="__main__", __file__=filename, bridge_args=params.get("args", {}))
    ns[engine.__name__] = engine
    stdout, stderr = io.StringIO(), io.StringIO()
    script = compile(params["code"], filename, "exec")
    args = ns["bridge_args"]
    label = str(args.get("_undo_label") or args.get("label") or "Gemini Bridge")[:80]
    with contextlib.ExitStack() as stack:
        stack.enter_context(contextlib.redirect_stdout(stdout))
        stack.enter_context(contextlib.redirect_stderr(stderr))
        if not args.get("_no_undo"):
            # This function runs only for exec, on the editor thread. Never
            # retry the script on transaction failure or on script errors.
            if engine.__name__=="bpy" and not engine.app.background:
                with contextlib.suppress(RuntimeError,AttributeError):
                    engine.ops.ed.undo_push(message=label)
            if engine.__name__=="unreal" and hasattr(engine,"ScopedEditorTransaction"):
                with contextlib.suppress(RuntimeError,AttributeError,TypeError):
                    stack.enter_context(engine.ScopedEditorTransaction(label))
        exec(script, ns)
    return dict(stdout=stdout.getvalue(), stderr=stderr.getvalue(), bridge_result=ns.get("bridge_result"))


def safe(value):
    return json.loads(json.dumps(value, default=str, allow_nan=False))


def targets(params, root):
    views = params.get("views") or [{}]
    if not isinstance(views, list) or len(views) > 16:
        raise ValueError("expected 1–16 camera dictionaries")
    for index, view in enumerate(views):
        p = {**params, **view}
        width, height = int(p.get("width", 1280)), int(p.get("height", 720))
        if not (32 <= width <= 8192 and 32 <= height <= 8192):
            raise ValueError("invalid_capture_size")
        out = Path(p.get("output_path") or root / "Outputs" / ("capture-" + secrets.token_hex(6) + ".png"))
        if not out.is_absolute():
            out = root / out
        if len(views) > 1 and "output_path" not in view:
            out = out.with_name(out.stem + "-" + str(index+1) + ".png")
        if (out.suffix.lower() != ".png" or out.resolve() != out or not out.is_relative_to(root)
                or out.exists() and (not out.is_file() or out.stat().st_nlink > 1)):
            raise ValueError("invalid_capture_path")
        out.parent.mkdir(parents=True, exist_ok=True)
        yield p, out, width, height


class Live:
    def __init__(self, engine, version, root, module, handler):
        self.module, self.handler = module, handler
        self.root = Path(root).resolve()
        self.stop = threading.Event()
        self.stop_requested = threading.Event()
        self.work = queue.Queue(maxsize=32)
        self.current = None
        self.busy = False
        folder = Path(os.environ.get("GEMINI_BRIDGE_DCC_SESSION_DIR") or globals().get("DEFAULT_SESSION_DIR")
                      or Path.home() / ".local/share/gemini-bridge-local-v1.1.0/state/dcc-sessions")
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = folder.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise PermissionError("Private DCC session directory required")
        self.token = secrets.token_hex(32)
        ident = ("ue" if engine == "unreal" else engine) + "-" + secrets.token_hex(8)
        self.path = folder / (ident + ".json")
        live = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 10

            def log_message(self, *args):
                pass

            def reply(self, status, value):
                raw = json.dumps(value, ensure_ascii=True).encode()
                if len(raw) > (7 << 20):
                    status, raw = 413, b'{"ok":false}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(raw)

            def do_GET(self):
                if self.path != "/health":
                    return self.reply(404, {})
                self.reply(200, dict(ok=True, dcc=engine, engine_version=version, busy=live.busy or live.current is not None))

            def do_POST(self):
                if self.path != "/rpc":
                    return self.reply(404, {})
                if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + live.token).encode()):
                    return self.reply(401, dict(ok=False))
                try:
                    size = int(self.headers["Content-Length"])
                    if not 1 <= size <= 8 << 20:
                        raise ValueError
                    req = json.loads(self.rfile.read(size))
                    if (not isinstance(req["id"], str) or req["method"] not in ("action", "exec")
                            or not isinstance(req["params"], dict)):
                        raise ValueError
                    timeout = min(86400, max(1, int(req.get("timeout", 120))))
                except (KeyError, TypeError, ValueError, RecursionError):
                    return self.reply(400, dict(ok=False))
                done, box = threading.Event(), dict(id=req["id"], ok=False, error=None, result=None)
                try:
                    live.work.put_nowait((req, done, box, time.monotonic()+timeout))
                except queue.Full:
                    return self.reply(429, dict(ok=False))
                if not done.wait(timeout):
                    return self.reply(504, dict(ok=False))
                self.reply(200, box)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.record = dict(format=1, dcc=engine, engine_version=version, session_id=ident, project_root=str(self.root),
                           project_name=self.root.name, pid=os.getpid(), host="127.0.0.1",
                           port=self.server.server_port, token=self.token, started_at=time.time())
        self.publish()
        self.http = threading.Thread(target=self.server.serve_forever, args=(.1,), daemon=True)
        self.beat = threading.Thread(target=self.heartbeat, daemon=True)
        self.http.start()
        self.beat.start()
        atexit.register(self.close)

    def publish(self):
        fd, name = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(dict(self.record, heartbeat_at=time.time()), f)
            os.replace(name, self.path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name)

    def heartbeat(self):
        while not self.stop.wait(5):
            self.publish()

    def drain(self):
        if self.stop.is_set() or self.busy:
            return
        self.busy = True
        try:
            if not self.current:
                try:
                    self.current = (*self.work.get_nowait(), None)
                except queue.Empty:
                    return
            req, done, box, deadline, iterator = self.current
            try:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Editor request expired")
                if iterator is None:
                    params = req["params"]
                    result = (execute(params, self.module) if req["method"] == "exec" else
                              self.handler(params["action"], params.get("params", {}), self.root))
                    if isinstance(result, types.GeneratorType):
                        iterator = result
                if iterator is not None:
                    try:
                        next(iterator)
                    except StopIteration as final:
                        result = final.value
                    else:
                        self.current = (req, done, box, deadline, iterator)
                        return
                box.update(ok=True, result=safe(result))
            except BaseException as exc:
                box.update(ok=False, error=dict(type=type(exc).__name__, message=str(exc),
                                                 traceback=traceback.format_exc()))
            self.current = None
            done.set()
        finally:
            self.busy = False

    def close(self):
        if self.stop.is_set():
            return
        self.stop.set()
        self.stop_requested.set()
        self.server.shutdown()
        self.server.server_close()
        self.beat.join(timeout=1)
        self.http.join(timeout=1)
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()
        atexit.unregister(self.close)

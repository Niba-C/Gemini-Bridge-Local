"""Aqua user daemon, local IPC dispatcher and persistent process-group job supervisor."""
import fcntl
from collections import OrderedDict, deque
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import signal
import subprocess
import threading
import time
import uuid
from contextlib import suppress

from . import (
    local_agent_fs as fs,
    local_agent_tools as tools,
    local_approvals as approvals,
    local_daemon_ipc as ipc,
    local_egress_proxy as egress,
    local_host_policy as policy,
    local_modules as modules,
    local_rc as rc,
    local_remote as remote,
    local_runtime as runtime,
    local_sandbox as sandbox,
    local_snapshots as snapshots,
    local_violations as violations,
)
from .local_agent_patch import apply_patch
from .local_agent_state import BridgeError, require_active, client_session
from .local_sessions import Sessions, stop_group

LABEL = "com.geminibridge.local.v130.daemon"


def audit(state, event, **fields):
    raw = json.dumps(dict(time=time.time(), event=event, **fields), separators=(",", ":")) + "\n"
    with os.fdopen(os.open(state / "logs/daemon.log", os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "a") as f:
        f.write(raw)


class Agent:
    def __init__(self, state, stop):
        self.state, self.stop = state, stop
        self.violations = violations.ViolationStore()
        self.log_monitor = violations.LogStreamMonitor(self.violations, stop)
        self.log_monitor.start()
        self.log_monitor.ready.wait(timeout=2.0)
        self.proxy_manager = egress.EgressProxyManager(self.violations)
        self.proxy_manager.start()
        self.broker = approvals.ApprovalBroker(state, bridge_root=state.parent)
        self.remote = remote.RemoteService(state, self.broker, stop)
        self.sandbox_backend = sandbox.SeatbeltBackend()
        self.sessions = Sessions(
            state,
            stop,
            violation_store=self.violations,
            proxy_manager=self.proxy_manager,
            broker=self.broker,
            sandbox_backend=self.sandbox_backend,
            bridge_root=state.parent,
        )
        self.headless = set()
        self.lock = threading.Lock()
        self.events = deque(maxlen=100)
        self.last_client_seen_at = self.last_client_tool = self.last_client_session_id = None
        self._idempotency = OrderedDict()

    def sandbox_status(self):
        leases = approvals.active_leases(self.state)
        l3_leases = [l for l in leases if l.get("level") == "L3"]
        return dict(
            backend=self.sandbox_backend.name,
            seatbelt_ok=bool(self.sessions.sandbox_health.get("ok")),
            seatbelt_error=self.sessions.sandbox_health.get("error"),
            log_stream_ok=self.log_monitor.healthy,
            proxy_ok=self.proxy_manager.healthy,
            pending_approvals=self.broker.pending_count(),
            active_leases=len(leases),
            active_l3_leases=len(l3_leases),
        )

    def shutdown_services(self):
        with suppress(Exception):
            self.remote.shutdown()
        with suppress(Exception):
            self.proxy_manager.stop()
        with suppress(Exception):
            self.log_monitor.stop()

    def count(self):
        with self.sessions.lock, self.lock:
            return len(self.sessions.active) + len(self.headless)

    def activity(self):
        with self.lock:
            return dict(last_seen_at=self.last_client_seen_at,last_tool=self.last_client_tool,
                        last_client_session_id=self.last_client_session_id,recent_count=len(self.events))

    @staticmethod
    def target(op, data):
        # Do not retain shell arguments, inline scripts, file contents or input.
        if op=="run_command":
            binary=(data.get("argv") or [None])[0]
            if not binary:
                binary=(data.get("command") or "").strip().split(" ",1)[0]
            name=Path(binary).name if isinstance(binary,str) else ""
            return (name if re.fullmatch(r"[\w.+-]+",name) else "shell")[:118]+" …"
        for key in ("path","asset_path","script_path","action","snapshot_id","to_snapshot_id","session_id","ticket_id","host_id","service_id","template_id","remote_root_id","job_id"):
            if isinstance(data.get(key),str):
                return runtime.redact_proxy(data[key])[:120]
        return ""

    def _scope(self, op, data, result):
        if result.get("workspaces") and result.get("snapshot_id"):
            return ", ".join(result["workspaces"])
        if result.get("workspace") or data.get("workspace"):
            return result.get("workspace") or data.get("workspace")
        if op in ("check_session","control_session") and data.get("session_id"):
            row,_ = self.sessions._lookup(data["session_id"])
            return row["workspace"]
        doc = fs.ws.registry(self.state)
        path = data.get("path") or data.get("cwd") or data.get("asset_path")
        if not path and data.get("image_paths"):
            paths = data["image_paths"]
            path = paths[0] if isinstance(paths,list) else paths
        if path and Path(path).expanduser().is_absolute():
            match=fs.ws._matching(doc["workspaces"], Path(path).expanduser())
            return match and match["name"]
        return doc["default"]

    def handle(self, op, payload, client_meta=None):
        if not client_meta or op.startswith("owner_") or op=="ping":
            return self._dispatch(op,payload)
        sid=client_meta["session_id"]
        started=time.monotonic()
        with self.lock:
            self.last_client_seen_at=time.time()
            self.last_client_tool=op
            self.last_client_session_id=sid
        if op=="list_tools":
            return self.activity()
        error, result = None, {}
        token=client_session.set(sid)
        try:
            result=self._dispatch(op,payload)
            if result.get("ok") is False:
                error="editor_error"
            elif op=="run_command" and result.get("status") in {"failed","timed_out","interrupted","cancelled","sandbox_blocked"}:
                error="command_"+result["status"]
            elif op=="run_command" and result.get("status") == "user_denied_final":
                error="elevation_denied"
            elif op=="git_read" and result.get("exit_code"):
                error="git_failed"
            return result
        except Exception as exc:
            error=exc.code if isinstance(exc,BridgeError) else type(exc).__name__
            raise
        finally:
            client_session.reset(token)
            workspace=None
            with suppress(OSError,ValueError,KeyError,RuntimeError,TypeError):
                workspace=self._scope(op,payload,result)
            event=dict(time=time.time(),tool=op,workspace=workspace,target=self.target(op,payload),
                       ok=not error,error=error,elapsed_ms=round(1000*(time.monotonic()-started),2),
                       client_session_id=sid)
            with self.lock:
                self.events.appendleft(event)
            if op=="workspace_info":
                result["client_activity"]=self.activity()

    def _dispatch(self, op, payload):
        if op == "ping":
            return dict(alive=True, active_jobs=self.count(), client_activity=self.activity(),
                        sandbox=self.sandbox_status(), remote=self.remote.status_summary())
        if op == "owner_sandbox_status":
            return self.sandbox_status()
        if op == "owner_approvals":
            if payload.get("heartbeat"):
                self.broker.mark_manager_seen()
            return dict(approvals=self.broker.list_tickets(only_pending=bool(payload.get("pending_only"))))
        if op == "owner_remote_status":
            if payload.get("heartbeat"):
                self.broker.mark_manager_seen()
            return self.remote.list_hosts()
        if op == "owner_remote_remove":
            return self.remote.remove_host(payload["host_id"], delete_keys=bool(payload.get("delete_keys")))
        if op == "owner_remote_test":
            return self.remote.self_test_host(payload["host_id"])
        if op == "owner_remote_kill":
            return self.remote.kill_switch(payload.get("host_id"))
        if op == "owner_remote_lock":
            return self.remote.lock_host(payload["host_id"], payload.get("reason") or "owner_locked")
        if op == "owner_remote_unlock":
            return self.remote.unlock_host(payload["host_id"])
        if op == "owner_remote_grant_lease":
            from .local_remote_policy import load_hosts_config, load_locks_doc
            host_id = payload["host_id"]
            cfg, hashes = load_hosts_config(self.state)
            hcfg = cfg.hosts.get(host_id)
            if hcfg is None:
                raise BridgeError("unknown_remote_host", host_id=host_id)
            if not hcfg.enabled:
                raise BridgeError("remote_host_disabled", host_id=host_id)
            if host_id in load_locks_doc(self.state).get("locked_hosts", {}):
                raise BridgeError("remote_host_locked", host_id=host_id)
            return approvals.grant_remote_lease(
                self.state,
                host_id,
                hashes[host_id],
                payload["target"],
                int(payload["ttl_minutes"]),
                granted_by="owner_cli",
            )
        if op == "owner_approve":
            return self.broker.approve(
                payload["ticket_id"],
                mode=payload.get("mode", "once"),
                ttl_minutes=payload.get("ttl_minutes"),
            )
        if op == "owner_deny":
            return self.broker.deny(
                payload["ticket_id"],
                lock_session=bool(payload.get("lock_session", True)),
            )
        if op == "owner_leases":
            return dict(leases=approvals.active_leases(self.state, workspace=payload.get("workspace")))
        if op == "owner_grant_lease":
            ws_name = payload["workspace"]
            ws_row = fs.ws.registry(self.state)["workspaces"].get(ws_name)
            if not ws_row:
                raise BridgeError("unknown_workspace")
            return approvals.grant_lease(
                self.state,
                ws_row,
                payload["scope_type"],
                payload["target"],
                int(payload["ttl_minutes"]),
                granted_by="owner_cli",
                bridge_root=self.state.parent,
            )
        if op == "owner_revoke_lease":
            return approvals.revoke_lease(self.state, payload["lease_id"])
        if op == "owner_revoke_all_leases":
            return approvals.revoke_all_leases(self.state, level=payload.get("level"))
        if op=="owner_activity":
            summary=self.activity()
            with self.lock:
                return dict(client_activity=summary,activity=list(self.events)[:max(1,min(100,payload.get("limit",50)))])
        if op=="owner_input":
            return self.sessions.control_session(**tools.validated("control_session",payload,drop_request_id=True),owner=True)
        if op == "owner_kill_all":
            return self.sessions.kill_all()
        if op in ("owner_check_session", "owner_kill"):
            if op == "owner_kill":
                return self.sessions.control_session(payload["session_id"], "kill", owner=True)
            return self.sessions.check_session(**tools.validated("check_session", payload), owner=True)
        if not rc.enabled():
            raise BridgeError("bridge_disabled")
        if op == "game_toolchains":
            return fs.toolchain()
        if op in ("inspect_3d", "render_3d", "dcc_rpc"):
            op = {"inspect_3d": "inspect_3d_asset", "render_3d": "render_3d_preview",
                  "dcc_rpc": "dcc_live_action" if "action" in payload else "dcc_live_exec"}[op]
        if op in tools.DCC:
            modules.require_dcc(self.state)
        if op in tools.REMOTE:
            modules.require_remote(self.state)
        if op not in tools.READ_ONLY and not (op == "control_session" and payload.get("action") == "kill"):
            require_active(self.state)
        data = tools.validated(op, payload)
        ident=data.pop("request_id",None)
        if not ident:
            return self._execute(op,data)
        key=(op,ident)
        signature=sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).digest()
        with self.lock:
            now=time.monotonic()
            for k,(stamp,_,_) in list(self._idempotency.items()):
                if stamp is not None and now-stamp>=900:
                    del self._idempotency[k]
            cached=self._idempotency.get(key)
            if cached:
                stamp,old,result=cached
                if stamp is None:
                    raise BridgeError("request_in_progress")
                if old!=signature:
                    raise BridgeError("request_id_conflict")
            else:
                if len(self._idempotency)>=200:
                    oldest=next((k for k,v in self._idempotency.items() if v[0] is not None),None)
                    if oldest is None:
                        raise BridgeError("request_cache_busy")
                    del self._idempotency[oldest]
                self._idempotency[key]=(None,signature,None)
        # Never acquire other locks while holding the replay cache lock.
        if cached:
            if result.get("session_id"):
                self.sessions.verify_receipt(result["session_id"])
            if result.get("snapshot_id"):
                record=snapshots.show(self.state,result["snapshot_id"])
                registry=fs.ws.registry(self.state)["workspaces"]
                for entry in record["entries"]:
                    for prefix in (["","source_"] if entry.get("source_workspace") else [""]):
                        current=registry.get(entry[prefix+"workspace"])
                        if (not current or current.get("generation")!=entry[prefix+"generation"]
                                or fs.ws.identity(Path(current["root"]))!=entry[prefix+"root_identity"]):
                            raise BridgeError("workspace_changed")
            return dict(result,replayed=True)
        effect={}
        if op in ("run_command","control_session"):
            data["on_started"]=lambda session_id: effect.update(session_id=session_id,status="already_dispatched")
        elif op in ("remote_http_action", "remote_transfer", "remote_run_task"):
            data["on_started"]=lambda info: effect.update(status="already_dispatched", **(info if isinstance(info, dict) else {"id": info}))
        try:
            result=self._execute(op,data)
        except Exception:
            with self.lock:
                if effect:
                    self._idempotency[key]=(time.monotonic(),signature,effect)
                else:
                    self._idempotency.pop(key,None)
            raise
        if op in ("run_command", "remote_http_action", "remote_transfer", "remote_run_task") and result.get("status") in {"pending_approval", "user_denied_final", "approval_expired"}:
            with self.lock:
                self._idempotency.pop(key, None)
            return result
        with self.lock:
            self._idempotency[key]=(time.monotonic(),signature,dict(result))
            self._idempotency.move_to_end(key)
        return result

    def _execute(self, op, data):
        if op in tools.DCC:
            return self.dcc(op, data)
        if op in tools.REMOTE:
            return getattr(self.remote, op)(**data)
        if op in ("run_command", "check_session", "control_session"):
            return getattr(self.sessions, op)(**data)
        if op == "workspace_info":
            return dict(fs.workspace_info(self.state, sessions=self.sessions, **data),client_activity=self.activity())
        funcs = {"apply_patch": apply_patch, "rollback_change": snapshots.rollback}
        return (funcs[op] if op in funcs else getattr(fs, op))(self.state, **data)

    def dcc(self, op, data):
        from . import local_3d_tools as headless, local_dcc_bridge as live, local_image_tools as images
        if op == "dcc_sessions":
            return live.list_sessions(**data)
        if op in ("dcc_live_action", "dcc_live_exec"):
            return live.rpc(data)
        if op == "compose_contact_sheet":
            return images.project_sheet(**data)
        key = uuid.uuid4().hex
        with self.lock:
            self.headless.add(key)
        try:
            return headless.run(op, self.stop, **data)
        finally:
            with self.lock:
                self.headless.discard(key)


def run(state):
    if state != rc.STATE:
        raise BridgeError("wrong_installation_state")
    rc.check_install()
    with os.fdopen(os.open(state / "daemon/instance.lock", os.O_RDWR | os.O_NOFOLLOW), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        agent = Agent(state, stop)
        info = dict(format=1, version=rc.LOCAL_VERSION, installation=rc.install_mode()["installation"],
                    pid=os.getpid(), uid=os.getuid(), auth_token=secrets.token_hex(32), started_at=time.time(),
                    socket_path=str(ipc.socket_path(state)), queue_dir=str(state / "daemon/queue"),
                    aqua_session=os.environ.get("GB_AQUA_SESSION") == "1")
        server = ipc.Server(state, info["auth_token"], agent.handle, stop)
        path, pid = state / "daemon/daemon.json", state / "daemon/daemon.pid"
        try:
            policy.atomic(pid, str(os.getpid()).encode())
            audit(state, "started", pid=os.getpid())
            while not stop.is_set():
                policy.save(path, dict(info, heartbeat_at=time.time(), active_jobs=agent.count()))
                stop.wait(2)
        finally:
            stop.set()
            path.unlink(missing_ok=True)
            pid.unlink(missing_ok=True)
            agent.sessions.kill_all()
            agent.shutdown_services()
            server.close()
            audit(state, "stopped", pid=os.getpid())


def agent_config(root, label=LABEL):
    log = str(root / "state/logs/daemon.log")
    env = dict(PATH=runtime.build_agent_env()["PATH"], LANG="en_US.UTF-8", GB_AQUA_SESSION="1")
    if label != LABEL:
        env["HOME"] = str(Path.home())
        env["TMPDIR"] = os.environ.get("TMPDIR", "/tmp")
    return dict(Label=label, ProgramArguments=[str(root / "runtime/bin/python"), "-IB", "-m",
                "gemini_bridge.local_rc", "owner", "daemon", "run"], LimitLoadToSessionType="Aqua",
                RunAtLoad=True, KeepAlive=dict(SuccessfulExit=False), StandardOutPath=log, StandardErrorPath=log,
                EnvironmentVariables=env, Umask=0o077, ExitTimeOut=15)


def manage(action, root, label=LABEL):
    if not re.fullmatch(re.escape(LABEL) + r"(?:\.test\.[a-f0-9]{12,32})?", label):
        raise ValueError("invalid_agent_label")
    state = root / "state"
    plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
    domain = f"gui/{os.getuid()}"
    service = domain + "/" + label
    def ctl(*args, check=True):
        p = subprocess.run(["/bin/launchctl", *args], capture_output=True, timeout=20)
        if check and p.returncode:
            raise RuntimeError("launchctl " + args[0] + " failed: " + str(p.returncode))
        return p.returncode == 0
    previous_pid = ipc.heartbeat(state).get("pid")
    if action != "status":
        if os.path.lexists(plist):
            if (plist.is_symlink() or not plist.is_file() or plist.stat().st_uid != os.getuid()
                    or plistlib.loads(plist.read_bytes()).get("ProgramArguments") != agent_config(root, label)["ProgramArguments"]):
                raise ValueError("foreign_launch_agent")
        elif action != "install":
            raise ValueError("install_launch_agent_first")
        if action == "install":
            plist.parent.mkdir(parents=True, exist_ok=True)
            policy.ensure_dir(state / "logs")
            (state / "logs/daemon.log").touch(mode=0o600)
            policy.atomic(plist, plistlib.dumps(agent_config(root, label)))
            plist.chmod(0o600)
        elif action in ("stop", "uninstall"):
            if ctl("print", service, check=False):
                ctl("bootout", service)
                # bootout is asynchronous. A disappearing heartbeat can precede
                # launchd removing the job; kickstarting that retiring label is lost.
                for _ in range(180):
                    if not ipc.is_daemon_alive(state) and not ctl("print", service, check=False):
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError("daemon_stop_timeout")
            if action == "uninstall":
                plist.unlink()
        elif action in ("start", "restart"):
            if action == "restart" and ctl("print", service, check=False):
                manage("stop", root, label)
            if not ctl("print", service, check=False):
                ctl("bootstrap", domain, str(plist))
            else:
                ctl("kickstart", service)
            for _ in range(160):
                current = ipc.heartbeat(state)
                if (current and (action != "restart" or current["pid"] != previous_pid)
                        and ipc.status(state, probe=True)["alive"]):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("daemon_start_timeout")
    return dict(ipc.status(state, probe=True), installed=plist.is_file(), label=label)

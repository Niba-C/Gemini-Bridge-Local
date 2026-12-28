"""Local owner CLI and stdio entry point. Identity is bound to this installed runtime."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys

from . import local_daemon_ipc as ipc, local_agent_state as private, local_host_policy as storage

ROOT = Path(sys.prefix).parent
STATE = ROOT / "state"
ENABLED = STATE / "enabled"
LOCAL_VERSION = "1.1.0"
MARKER = f"gemini-bridge-local/{LOCAL_VERSION}/1\n"


def install_mode():
    doc = storage.read(STATE / "workspace-mode.json")
    for key, path in (("prefix_identity", ROOT), ("state_identity", STATE)):
        if not storage.same_identity(doc.get(key), path):
            raise ValueError("installation_changed")
    if doc.get("format") != 1 or doc.get("version") != LOCAL_VERSION or not doc.get("installation"):
        raise ValueError("invalid_installation")
    return doc


def initialize_install():
    private.initialize(STATE, install_mode()["installation"])


def check_install(*, deep=True):
    for folder in (ROOT, ROOT / "runtime", STATE):
        private.require_private(folder, stat.S_ISDIR, 0o700)
    for path in (ROOT / ".local-rc", STATE / "workspace-mode.json", STATE / "projects.json"):
        private.require_private(path)
    if (Path(sys.prefix) != ROOT / "runtime" or ROOT.resolve() != ROOT
            or (ROOT / ".local-rc").read_text() != MARKER):
        raise ValueError("unrecognized_installation")
    install_mode()
    ipc.check_state(STATE)
    private.validate(STATE, deep=deep)
    if deep:
        from . import local_workspaces, local_modules
        local_workspaces.registry(STATE)
        local_modules.modules(STATE)
        private.pause_status(STATE)


def enabled(mode=None):
    if not os.path.lexists(ENABLED):
        return False
    private.require_private(ENABLED)
    if ENABLED.read_text() != MARKER:
        raise ValueError("invalid_activation_marker")
    return True


def parser():
    cli = argparse.ArgumentParser(prog="bridge", description="Gemini Bridge Local 1.1.0 · offline owner controls")
    cli.add_argument("--json", action="store_true", help="All commands emit JSON. The flag is optional.")
    commands = cli.add_subparsers(dest="command", required=True)
    for name in ("doctor", "pause", "resume", "pause-status", "module-status", "client-config",
                 "enable", "disable", "toolchain"):
        commands.add_parser(name)
    commands.add_parser("workspaces").add_argument("--detail", action="store_true")
    sub = commands.add_parser("workspace").add_subparsers(dest="action", required=True)
    sub.add_parser("list").add_argument("--detail", action="store_true")
    add = sub.add_parser("add")
    add.add_argument("path", type=Path)
    add.add_argument("--name")
    add.add_argument("--access", default="read_only", choices=["read_only", "read_write", "workspace"])
    add.add_argument("--label", default="")
    add.add_argument("--default", action="store_true")
    for action in ("remove", "set-access", "set-default"):
        cmd = sub.add_parser(action)
        cmd.add_argument("name")
        if action == "set-access":
            cmd.add_argument("access", choices=["read_only", "read_write", "workspace"])
            cmd.add_argument("--ttl-minutes",type=int)
            cmd.add_argument("--revert-access",choices=["read_only","read_write"])
    label = sub.add_parser("set-label")
    label.add_argument("name")
    label.add_argument("label")
    rebind = sub.add_parser("rebind")
    rebind.add_argument("name")
    rebind.add_argument("new_path",type=Path,nargs="?")
    for name in ("import-v090","import-v100"):
        migrate = commands.add_parser(name)
        migrate.add_argument("prefix", type=Path)
        migrate.add_argument("--enable-dcc-3d", action="store_true")
    commands.add_parser("activity").add_argument("--limit",type=int,default=50)
    net = commands.add_parser("network-env").add_subparsers(dest="action", required=True)
    net.add_parser("show")
    net.add_parser("clear")
    config=net.add_parser("set")
    config.add_argument("values",nargs="*")
    config.add_argument("--stdin-json",action="store_true")
    for key in ("http","https","all","no"):
        config.add_argument("--"+key+"-proxy")
    modules = commands.add_parser("module").add_subparsers(dest="action", required=True)
    modules.add_parser("list")
    for action in ("enable", "disable"):
        modules.add_parser(action).add_argument("name")
    shots = commands.add_parser("snapshot").add_subparsers(dest="action", required=True)
    shots.add_parser("list").add_argument("--limit", type=int, default=30)
    shots.add_parser("show").add_argument("id")
    shots.add_parser("gc")
    diff=shots.add_parser("diff")
    diff.add_argument("id")
    diff.add_argument("--path")
    shots.add_parser("preview").add_argument("id")
    undo = shots.add_parser("rollback")
    undo.add_argument("id", nargs="?")
    undo.add_argument("--workspace")
    undo.add_argument("--path",action="append")
    undo.add_argument("--to-snapshot")
    undo.add_argument("--expected-head")
    undo.add_argument("--force", action="store_true")
    sessions = commands.add_parser("session").add_subparsers(dest="action", required=True)
    listing = sessions.add_parser("list")
    listing.add_argument("--limit", type=int, default=30)
    listing.add_argument("--status")
    show = sessions.add_parser("show")
    show.add_argument("id")
    show.add_argument("--tail", type=int, default=100)
    sessions.add_parser("kill").add_argument("id")
    sessions.add_parser("kill-all")
    send=sessions.add_parser("input")
    send.add_argument("id")
    send.add_argument("text")
    send.add_argument("--newline",action="store_true")
    service = commands.add_parser("daemon")
    service.add_argument("action", choices=["install", "start", "stop", "restart", "uninstall", "status", "run"])
    service.add_argument("--state", type=Path)
    service.add_argument("--label")
    dcc = commands.add_parser("dcc").add_subparsers(dest="action", required=True)
    dcc.add_parser("sessions").add_argument("--workspace")
    dcc.add_parser("status").add_argument("--workspace")
    launch=dcc.add_parser("launch-blender")
    launch.add_argument("--workspace",required=True)
    launch.add_argument("--file")
    launch.add_argument("--dry-run",action="store_true")
    for action in ("install-plugin", "uninstall-plugin"):
        item = dcc.add_parser(action)
        item.add_argument("--workspace", required=True)
        item.add_argument("--dcc", choices=["unreal", "blender"], required=True)
    logs = commands.add_parser("logs")
    logs.add_argument("source", choices=["daemon", "stdio"])
    logs.add_argument("--tail", type=int, default=100)
    return cli


def doctor():
    from . import local_modules, local_workspaces as ws, local_snapshots as snapshots, local_dcc_bridge as dcc
    doc = ws.registry(STATE)
    daemon = ipc.status(STATE, probe=True)
    paused = private.pause_status(STATE)["paused"]
    modules = local_modules.modules(STATE)
    active = daemon["active_jobs"]
    from .local_runtime import network_env
    return dict(version=LOCAL_VERSION, enabled=enabled(), ready=bool(enabled() and daemon["alive"] and
                not paused and doc["workspaces"]), daemon=daemon, paused=paused,
                workspace_count=len(doc["workspaces"]), default=doc["default"], modules=modules,
                client_activity=daemon.get("client_activity") or dict(last_seen_at=None,last_tool=None,recent_count=0),
                network_env_keys=sorted(network_env(STATE)),
                workspaces=[dict(name=r["name"],access=r["access"],expires_at=r.get("expires_at"))
                            for r in doc["workspaces"].values()],
                active_sessions=active, snapshot_quota=snapshots.list_snapshots(STATE, 0)["quota"],
                dcc_sessions=len(dcc.list_sessions(clean=False)["sessions"]) if modules["dcc_3d"] else 0)


def client_config():
    path = str(ROOT / "gemini")
    return {"gemini": path, "claude_desktop": {"mcpServers": {"gemini-bridge-local-v110": {
            "command": path, "args": []}}}}


def owner(args):
    from . import local_modules, local_workspaces as ws, local_snapshots as snapshots
    cmd, action = args.command, getattr(args, "action", None)
    if cmd == "doctor":
        return doctor()
    if cmd == "activity":
        return ipc.DaemonClient(STATE).request("owner_activity",dict(limit=args.limit))
    if cmd == "network-env":
        from . import local_runtime as runtime
        path = STATE/"network-env.json"
        with private.locked(STATE,"workspaces.lock"):
            data=runtime.network_env(STATE)
            if action=="clear":
                path.unlink(missing_ok=True)
                data={}
            elif action=="set":
                updates={}
                if args.stdin_json:
                    try:
                        updates=runtime.validate_proxy(json.loads(sys.stdin.read(131073)))
                    except ValueError:
                        raise private.BridgeError("invalid_network_env") from None
                for pair in args.values:
                    key,sep,value=pair.partition("=")
                    if not sep:
                        raise private.BridgeError("invalid_network_env")
                    updates[key]=value
                updates.update({k:getattr(args,k.lower()) for k in runtime.PROXY_KEYS
                                if k.isupper() and getattr(args,k.lower()) is not None})
                data.update(runtime.validate_proxy(updates))
                data={k:v for k,v in data.items() if v}
                storage.save(path,data)
            return dict(keys=sorted(data),values={k:runtime.redact_proxy(v) if "@" not in v else
                        "***@"+v.rsplit("@",1)[1] for k,v in data.items()})
    if cmd == "client-config":
        return client_config()
    if cmd in ("enable", "disable"):
        with private.locked(STATE, "workspaces.lock"):
            if cmd == "enable":
                storage.atomic(ENABLED, MARKER.encode())
            else:
                ENABLED.unlink(missing_ok=True)
        return dict(enabled=enabled())
    if cmd == "pause-status":
        return private.pause_status(STATE)
    if cmd in ("pause", "resume"):
        return private.set_pause(STATE, cmd == "pause")
    if cmd in ("workspace", "workspaces"):
        if action == "add":
            return ws.add_workspace(STATE, args.path, name=args.name, access=args.access, default=args.default,label=args.label)
        if action not in ("list", None):
            result=ws.update_workspace(STATE, action, args.name, getattr(args, "access", None),
                    **{k:getattr(args,k,None) for k in ("ttl_minutes","revert_access","new_path","label")})
            if "hint" in result:
                return dict(ws.list_workspaces(STATE),hint=result["hint"])
        return ws.list_workspaces(STATE, detail=getattr(args, "detail", False))
    if cmd in ("import-v090","import-v100"):
        result = (ws.import_from_v090 if cmd=="import-v090" else ws.import_from_v100)(STATE,args.prefix)
        if args.enable_dcc_3d:
            result["modules"] = local_modules.set_module(STATE, "dcc_3d", True)
        return result
    if cmd in ("module", "module-status"):
        if action not in ("list", None):
            local_modules.set_module(STATE, args.name, action == "enable")
        return dict(modules=local_modules.modules(STATE), reconnect=False)
    if cmd == "snapshot":
        if action == "list":
            return snapshots.list_snapshots(STATE, min(max(args.limit, 1), 200))
        if action == "show":
            return snapshots.show(STATE, args.id)
        if action == "gc":
            return snapshots.gc(STATE)
        if action=="diff":
            return snapshots.snapshot_diff(STATE,args.id,args.path)
        if action=="preview":
            return snapshots.preview_range(STATE,args.id)
        return snapshots.rollback(STATE, args.id, args.force, workspace=args.workspace,
                                  paths=args.path, to_snapshot_id=args.to_snapshot,expected_head=args.expected_head)
    if cmd == "session":
        client = ipc.DaemonClient(STATE)
        if action=="input":
            return client.request("owner_input",dict(session_id=args.id,action="send_input",
                                  input_text=args.text,append_newline=args.newline))
        if action in ("kill", "kill-all"):
            return client.request("owner_kill_all" if action == "kill-all" else "owner_kill",
                                  {} if action == "kill-all" else dict(session_id=args.id))
        data = (dict(status=args.status, limit=args.limit) if action == "list"
                else dict(session_id=args.id, tail_lines=args.tail))
        if ipc.is_daemon_alive(STATE):
            return client.request("owner_check_session", data)
        from .local_sessions import history
        return history(STATE, **data)
    if cmd == "daemon":
        from . import local_host_daemon as daemon
        if args.state and args.state.resolve() != STATE:
            raise private.BridgeError("wrong_installation_state")
        if action == "run":
            return daemon.run(STATE)
        return daemon.manage(action, ROOT, args.label or daemon.LABEL)
    if cmd == "dcc":
        from . import local_dcc_bridge as dcc
        if action == "sessions":
            return dcc.list_sessions(workspace=args.workspace, clean=False)
        if action=="status":
            return dcc.status(STATE,args.workspace)
        if action=="launch-blender":
            return dcc.launch_blender(STATE,args.workspace,args.file,dry_run=args.dry_run)
        local_modules.require_dcc(STATE)
        private.require_active(STATE)
        return dcc.plugin(args.workspace, args.dcc, action == "install-plugin")
    if cmd == "toolchain":
        from .local_agent_fs import toolchain
        return toolchain()
    if cmd == "logs":
        path = STATE / "logs" / (args.source+".log")
        private.require_private(path)
        with path.open("rb") as f:
            size = f.seek(0, 2)
            f.seek(max(0, size-131072))
            return dict(source=args.source, lines=f.read().decode(errors="replace").splitlines()[-min(500,max(1,args.tail)):])
    raise private.BridgeError("invalid_command")


def main():
    os.umask(0o077)
    stdio = sys.argv[1:2] == ["stdio"]
    argv = sys.argv[2:]
    try:
        check_install(deep=not stdio and "doctor" in argv)
        if stdio:
            if argv:
                return 64
            if not enabled():
                raise private.BridgeError("bridge_disabled")
            from .local_agent_mcp import run_agent_stdio
            run_agent_stdio(STATE)
            return 0
        if sys.argv[1:2] != ["owner"]:
            return 64
        boundary = argv.index("--") if "--" in argv else len(argv)
        parsed = parser().parse_args([word for word in argv[:boundary] if word != "--json"]+argv[boundary:])
        result = owner(parsed)
        if result is not None:
            print(json.dumps(result, ensure_ascii=False, allow_nan=False))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, KeyError, TypeError, RuntimeError, ValueError, ImportError) as exc:
        if isinstance(exc, private.BridgeError):
            result = exc.result()
        else:
            result = {"error": str(exc)[:300] if isinstance(exc, (RuntimeError, ValueError))
                      else type(exc).__name__}
        print(json.dumps(dict(result, status="rejected"), ensure_ascii=False),
              file=sys.stderr if stdio else sys.stdout)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

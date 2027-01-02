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
LOCAL_VERSION = "1.3.0"
MARKER = f"gemini-bridge-local/{LOCAL_VERSION}/1\n"


def _split_csv_arg(values: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in values or []:
        for part in str(item).replace("，", ",").split(","):
            val = part.strip()
            if val and val not in seen:
                seen.add(val)
                out.append(val)
    return out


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
    cli = argparse.ArgumentParser(prog="bridge", description="Gemini Bridge Local 1.3.0 · offline owner controls")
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
    ro_exec = sub.add_parser("set-ro-exec")
    ro_exec.add_argument("name")
    ro_exec.add_argument("enabled", choices=["on", "off"])
    sb_cfg = sub.add_parser("set-sandbox")
    sb_cfg.add_argument("name")
    sb_cfg.add_argument("--preset", action="append", choices=["pkg_js", "pkg_python", "pkg_rust_go", "xcode_swift", "metal_gpu", "chromium", "unreal"])
    sb_cfg.add_argument("--clear-presets", action="store_true")
    sb_cfg.add_argument("--allow-localhost", choices=["on", "off"])
    for name in ("import-v090","import-v100","import-v110","import-v120"):
        migrate = commands.add_parser(name)
        migrate.add_argument("prefix", type=Path)
        migrate.add_argument("--enable-dcc-3d", action="store_true")
    rem_cmd = commands.add_parser("remote").add_subparsers(dest="action", required=True)
    rem_cmd.add_parser("status").add_argument("--heartbeat", action="store_true")
    rem_cmd.add_parser("list").add_argument("--heartbeat", action="store_true")
    r_kg = rem_cmd.add_parser("keygen")
    r_kg.add_argument("host_id")
    r_kg.add_argument("--overwrite", action="store_true")
    r_is = rem_cmd.add_parser("init-script")
    r_is.add_argument("host_id")
    r_is.add_argument("--os", dest="os_family", required=True, choices=["windows", "linux"])
    r_is.add_argument("--cidr", action="append", required=True)
    r_is.add_argument("--preset", default="comfyui_blender", choices=["comfyui_blender", "generic_compute", "sftp_only"])
    r_is.add_argument("--exchange-dir")
    r_is.add_argument("--comfy-port", type=int, default=8188)
    r_is.add_argument("--worker-user", default="ai_worker")
    r_is.add_argument("--sftp-user", default="ai_sftp")
    r_is.add_argument("--allow-admin-user", action="append", default=[])
    r_is.add_argument("--no-keep-current-user", action="store_true")
    r_pair = rem_cmd.add_parser("pair")
    r_pair.add_argument("pairing_code")
    r_pair.add_argument("--cidr", action="append", required=True)
    r_pair.add_argument("--host-id")
    r_pair.add_argument("--display-name")
    r_pair.add_argument("--preset", choices=["comfyui_blender", "generic_compute", "sftp_only"])
    r_add = rem_cmd.add_parser("add-json")
    r_add.add_argument("host_id")
    r_add.add_argument("--stdin-json", action="store_true", required=True)
    r_rm = rem_cmd.add_parser("remove")
    r_rm.add_argument("host_id")
    r_rm.add_argument("--delete-keys", action="store_true")
    r_test = rem_cmd.add_parser("test")
    r_test.add_argument("host_id")
    r_lock = rem_cmd.add_parser("lock")
    r_lock.add_argument("host_id")
    r_lock.add_argument("--reason", default="owner_locked")
    rem_cmd.add_parser("unlock").add_argument("host_id")
    r_kill = rem_cmd.add_parser("kill")
    r_kill.add_argument("--host-id")
    r_grant = rem_cmd.add_parser("grant")
    r_grant.add_argument("host_id")
    r_grant.add_argument("--target", required=True)
    r_grant.add_argument("--ttl-minutes", type=int, required=True)
    r_aud = rem_cmd.add_parser("audit")
    r_aud.add_argument("--limit", type=int, default=50)
    r_aud.add_argument("--verify", action="store_true")
    sb_cmd = commands.add_parser("sandbox").add_subparsers(dest="action", required=True)
    sb_cmd.add_parser("status")
    sb_leases = sb_cmd.add_parser("leases")
    sb_leases.add_argument("--workspace")
    sb_grant = sb_cmd.add_parser("grant")
    sb_grant.add_argument("workspace")
    sb_grant.add_argument("--scope-type", required=True, choices=["preset", "net_domain", "fs_write", "unsandboxed"])
    sb_grant.add_argument("--target", required=True)
    sb_grant.add_argument("--ttl-minutes", required=True, type=int)
    sb_cmd.add_parser("revoke").add_argument("lease_id")
    sb_revall = sb_cmd.add_parser("revoke-all")
    sb_revall.add_argument("--level", choices=["L2", "L3", "REMOTE"])
    ap_cmd = commands.add_parser("approval").add_subparsers(dest="action", required=True)
    ap_list = ap_cmd.add_parser("list")
    ap_list.add_argument("--pending-only", action="store_true")
    ap_list.add_argument("--heartbeat", action="store_true")
    ap_ok = ap_cmd.add_parser("approve")
    ap_ok.add_argument("ticket_id")
    ap_ok.add_argument("--mode", default="once", choices=["once", "lease"])
    ap_ok.add_argument("--ttl-minutes", type=int)
    ap_no = ap_cmd.add_parser("deny")
    ap_no.add_argument("ticket_id")
    ap_no.add_argument("--no-lock-session", action="store_true")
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
    from . import local_modules, local_workspaces as ws, local_snapshots as snapshots, local_dcc_bridge as dcc, local_approvals as approvals
    doc = ws.registry(STATE)
    daemon = ipc.status(STATE, probe=True)
    paused = private.pause_status(STATE)["paused"]
    modules = local_modules.modules(STATE)
    active = daemon["active_jobs"]
    from .local_runtime import network_env
    leases = approvals.active_leases(STATE)
    sb_live = daemon.get("sandbox") if isinstance(daemon.get("sandbox"), dict) else {}
    rem_live = daemon.get("remote") if isinstance(daemon.get("remote"), dict) else {}
    from . import local_remote_policy as rpol
    if rem_live:
        remote_info = dict(
            enabled=bool(modules.get("remote")),
            host_count=int(rem_live.get("host_count", 0)),
            enabled_hosts=int(rem_live.get("enabled_hosts", 0)),
            locked_hosts=list(rem_live.get("locked_hosts") or []),
            active_jobs=int(rem_live.get("active_jobs", 0)),
            active_remote_leases=int(rem_live.get("active_remote_leases", 0)),
            manager_online=bool(rem_live.get("manager_online", False)),
            fail_closed_when_manager_offline=bool(rem_live.get("fail_closed_when_manager_offline", True)),
        )
    else:
        try:
            rcfg, _ = rpol.load_hosts_config(STATE)
            locks = rpol.load_locks_doc(STATE).get("locked_hosts", {})
            remote_info = dict(
                enabled=bool(modules.get("remote")),
                host_count=len(rcfg.hosts),
                enabled_hosts=sum(1 for h in rcfg.hosts.values() if h.enabled),
                locked_hosts=sorted(locks.keys()),
                active_jobs=0,
                active_remote_leases=sum(1 for l in leases if l.get("scope_type") == "remote"),
                manager_online=False,
                fail_closed_when_manager_offline=rcfg.security_defaults.fail_closed_when_manager_offline,
            )
        except Exception:
            remote_info = dict(
                enabled=bool(modules.get("remote")), host_count=0, enabled_hosts=0,
                locked_hosts=[], active_jobs=0, active_remote_leases=0,
                manager_online=False, fail_closed_when_manager_offline=True,
            )
    sandbox_info = dict(
        backend=sb_live.get("backend", "seatbelt"),
        seatbelt_ok=bool(sb_live.get("seatbelt_ok", False)) if daemon["alive"] else False,
        log_stream_ok=bool(sb_live.get("log_stream_ok", False)) if daemon["alive"] else False,
        proxy_ok=bool(sb_live.get("proxy_ok", False)) if daemon["alive"] else False,
        pending_approvals=int(sb_live.get("pending_approvals", 0)) if daemon["alive"] else 0,
        active_leases=len(leases),
        active_l3_leases=sum(1 for l in leases if l.get("level") == "L3"),
    )
    return dict(version=LOCAL_VERSION, enabled=enabled(), ready=bool(enabled() and daemon["alive"] and
                not paused and doc["workspaces"]), daemon=daemon, paused=paused,
                workspace_count=len(doc["workspaces"]), default=doc["default"], modules=modules,
                sandbox=sandbox_info, remote=remote_info,
                client_activity=daemon.get("client_activity") or dict(last_seen_at=None,last_tool=None,recent_count=0),
                network_env_keys=sorted(network_env(STATE)),
                workspaces=[dict(name=r["name"],access=r["access"],expires_at=r.get("expires_at"),
                                 allow_ro_exec=bool(r.get("allow_ro_exec", False)),
                                 sandbox_presets=list(r.get("sandbox_presets") or []),
                                 allow_localhost=bool(r.get("allow_localhost", True)))
                            for r in doc["workspaces"].values()],
                active_sessions=active, snapshot_quota=snapshots.list_snapshots(STATE, 0)["quota"],
                dcc_sessions=len(dcc.list_sessions(clean=False)["sessions"]) if modules["dcc_3d"] else 0)


def client_config():
    path = str(ROOT / "gemini")
    return {"gemini": path, "claude_desktop": {"mcpServers": {"gemini-bridge-local-v130": {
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
        if action == "set-ro-exec":
            ws.update_workspace(STATE, action, args.name, allow_ro_exec=(args.enabled == "on"))
            return ws.list_workspaces(STATE, detail=False)
        if action == "set-sandbox":
            presets = [] if args.clear_presets else (list(args.preset) if args.preset is not None else None)
            localhost = None if args.allow_localhost is None else (args.allow_localhost == "on")
            ws.update_workspace(STATE, action, args.name, sandbox_presets=presets, allow_localhost=localhost)
            return ws.list_workspaces(STATE, detail=False)
        if action not in ("list", None):
            result=ws.update_workspace(STATE, action, args.name, getattr(args, "access", None),
                    **{k:getattr(args,k,None) for k in ("ttl_minutes","revert_access","new_path","label")})
            if "hint" in result:
                return dict(ws.list_workspaces(STATE),hint=result["hint"])
        return ws.list_workspaces(STATE, detail=getattr(args, "detail", False))
    if cmd in ("import-v090","import-v100","import-v110","import-v120"):
        importer = {"import-v090": ws.import_from_v090, "import-v100": ws.import_from_v100,
                    "import-v110": ws.import_from_v110, "import-v120": ws.import_from_v120}[cmd]
        result = importer(STATE,args.prefix)
        if args.enable_dcc_3d:
            result["modules"] = local_modules.set_module(STATE, "dcc_3d", True)
        return result
    if cmd == "remote":
        from . import local_remote as rem, local_remote_policy as rpol, local_approvals as approvals
        if action in ("status", "list"):
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_remote_status", dict(heartbeat=bool(args.heartbeat)))
            cfg, hashes = rpol.load_hosts_config(STATE)
            locks = rpol.load_locks_doc(STATE).get("locked_hosts", {})
            leases = approvals.active_leases(STATE, scope_type="remote")
            rows = []
            for hid, h in sorted(cfg.hosts.items()):
                h_leases = [l for l in leases if str(l.get("target", "")).startswith(hid + ":")]
                rows.append(dict(
                    host_id=hid, display_name=h.display_name, os_family=h.os_family,
                    enabled=h.enabled, locked=hid in locks, lock_reason=locks.get(hid, {}).get("reason"),
                    addresses=list(h.addresses), allowed_cidrs=list(h.allowed_cidrs), port=h.port,
                    host_key_sha256=h.host_key_sha256, config_sha256=hashes[hid][:16],
                    profiles=[p for p in ("worker", "sftp") if getattr(h.key_profiles, p) is not None],
                    roots={k: {"access": v.access, "allowed_extensions": v.allowed_extensions}
                           for k, v in h.allowed_remote_paths.items()},
                    services={k: {"profile": v.profile, "port": v.remote_port} for k, v in h.http_services.items()},
                    templates={k: {"description": v.description} for k, v in h.task_templates.items()},
                    active_leases=len(h_leases),
                ))
            return dict(hosts=rows, summary=dict(
                host_count=len(cfg.hosts),
                enabled_hosts=sum(1 for h in cfg.hosts.values() if h.enabled),
                locked_hosts=sorted(locks.keys()),
                active_jobs=0,
                active_remote_leases=len(leases),
                manager_online=False,
                fail_closed_when_manager_offline=cfg.security_defaults.fail_closed_when_manager_offline,
            ))
        if action == "keygen":
            return rem.generate_host_keys(STATE, args.host_id, overwrite=args.overwrite)
        if action == "init-script":
            return rem.init_pairing_script(
                STATE, host_id=args.host_id, os_family=args.os_family,
                allowed_cidrs=_split_csv_arg(args.cidr), preset=args.preset,
                exchange_dir=args.exchange_dir, comfy_port=args.comfy_port,
                worker_user=args.worker_user, sftp_user=args.sftp_user,
                allow_admin_users=_split_csv_arg(args.allow_admin_user) or None,
                keep_current_user=not args.no_keep_current_user,
            )
        if action == "pair":
            return rem.pair_host_from_code(
                STATE, args.pairing_code, allowed_cidrs=_split_csv_arg(args.cidr),
                display_name=args.display_name, host_id_override=args.host_id,
                preset_override=args.preset,
            )
        if action == "add-json":
            raw_obj = json.loads(sys.stdin.read(262144))
            hcfg = rpol.RemoteHostConfig.model_validate(raw_obj, strict=True)
            with private.locked(STATE, "remote/remote.lock"):
                cfg, _ = rpol.load_hosts_config(STATE)
                cfg.hosts[args.host_id] = hcfg
                hashes = rpol.save_hosts_config(STATE, cfg)
            return dict(host_id=args.host_id, config_sha256=hashes[args.host_id][:16])
        if action == "remove":
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_remote_remove", dict(host_id=args.host_id, delete_keys=bool(args.delete_keys)))
            return rem.remove_host_config(STATE, args.host_id, delete_keys=args.delete_keys)
        if action == "test":
            return ipc.DaemonClient(STATE).request("owner_remote_test", dict(host_id=args.host_id), timeout=30)
        if action == "lock":
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_remote_lock", dict(host_id=args.host_id, reason=args.reason))
            with private.locked(STATE, "remote/remote.lock"):
                doc = rpol.load_locks_doc(STATE)
                doc["locked_hosts"][args.host_id] = {"locked_at": __import__("time").time(), "reason": args.reason[:200]}
                rpol.save_locks_doc(STATE, doc)
            approvals.revoke_remote_leases(STATE, host_id=args.host_id)
            return dict(host_id=args.host_id, locked=True)
        if action == "unlock":
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_remote_unlock", dict(host_id=args.host_id))
            with private.locked(STATE, "remote/remote.lock"):
                doc = rpol.load_locks_doc(STATE)
                doc["locked_hosts"].pop(args.host_id, None)
                rpol.save_locks_doc(STATE, doc)
            return dict(host_id=args.host_id, locked=False)
        if action == "kill":
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_remote_kill", dict(host_id=args.host_id), timeout=15)
            revoked = approvals.revoke_remote_leases(STATE, host_id=args.host_id)
            cfg, _ = rpol.load_hosts_config(STATE)
            targets = [args.host_id] if args.host_id else list(cfg.hosts.keys())
            with private.locked(STATE, "remote/remote.lock"):
                doc = rpol.load_locks_doc(STATE)
                for hid in targets:
                    doc["locked_hosts"][hid] = {"locked_at": __import__("time").time(), "reason": "emergency_kill_switch"}
                rpol.save_locks_doc(STATE, doc)
            return dict(ok=True, host_id=args.host_id, revoked_leases=revoked["revoked_count"],
                        locked_hosts=targets, cancelled_jobs=0, closed_connections=0,
                        interrupted_services=[], elapsed_ms=0.0)
        if action == "grant":
            cfg, hashes = rpol.load_hosts_config(STATE)
            hcfg = cfg.hosts.get(args.host_id)
            if hcfg is None:
                raise private.BridgeError("unknown_remote_host", host_id=args.host_id)
            if not hcfg.enabled:
                raise private.BridgeError("remote_host_disabled", host_id=args.host_id)
            if args.host_id in rpol.load_locks_doc(STATE).get("locked_hosts", {}):
                raise private.BridgeError("remote_host_locked", host_id=args.host_id)
            return approvals.grant_remote_lease(
                STATE, args.host_id, hashes[args.host_id], args.target, args.ttl_minutes, granted_by="owner_cli"
            )
        if action == "audit":
            if args.verify:
                return rem.verify_audit_chain(STATE)
            return dict(entries=rem.tail_audit_log(STATE, args.limit), chain=rem.verify_audit_chain(STATE))
    if cmd == "sandbox":
        from . import local_approvals as approvals
        if action == "status":
            if ipc.is_daemon_alive(STATE):
                return ipc.DaemonClient(STATE).request("owner_sandbox_status", {})
            leases = approvals.active_leases(STATE)
            return dict(backend="seatbelt", seatbelt_ok=False, log_stream_ok=False, proxy_ok=False,
                        pending_approvals=0, active_leases=len(leases),
                        active_l3_leases=sum(1 for l in leases if l.get("level") == "L3"))
        if action == "leases":
            return dict(leases=approvals.active_leases(STATE, workspace=args.workspace))
        if action == "grant":
            ws_row = ws.registry(STATE)["workspaces"].get(args.workspace)
            if not ws_row:
                raise private.BridgeError("unknown_workspace")
            return approvals.grant_lease(STATE, ws_row, args.scope_type, args.target, args.ttl_minutes,
                                         granted_by="owner_cli", bridge_root=ROOT)
        if action == "revoke":
            return approvals.revoke_lease(STATE, args.lease_id)
        if action == "revoke-all":
            return approvals.revoke_all_leases(STATE, level=args.level)
    if cmd == "approval":
        client = ipc.DaemonClient(STATE)
        if action == "list":
            if not ipc.is_daemon_alive(STATE):
                return dict(approvals=[])
            return client.request("owner_approvals", dict(pending_only=bool(args.pending_only), heartbeat=bool(args.heartbeat)))
        if action == "approve":
            return client.request("owner_approve", dict(ticket_id=args.ticket_id, mode=args.mode,
                                                        ttl_minutes=args.ttl_minutes))
        if action == "deny":
            return client.request("owner_deny", dict(ticket_id=args.ticket_id,
                                                     lock_session=not args.no_lock_session))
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

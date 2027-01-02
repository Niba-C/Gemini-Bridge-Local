"""Live editor session registry."""
import os
from pathlib import Path
import re
import time

from . import local_daemon_ipc as ipc, local_host_policy as policy, local_snapshots as snapshots
from .local_workspaces import resolve_workspace_path as resolve
from .local_agent_state import BridgeError


def session_records(workspace=None, clean=True):
    from . import local_rc as rc
    if workspace:
        resolve(rc.STATE, ".", workspace=workspace, kind="dir")
    for path in (rc.STATE / "dcc-sessions").glob("*.json"):
        try:
            info = policy.read(path, 32768)
            if (not ipc.alive_pid(info["pid"]) or time.time() - info["heartbeat_at"] > 30):
                if clean:
                    path.unlink(missing_ok=True)
                continue
            if (info["host"] != "127.0.0.1" or info["session_id"] != path.stem
                    or info["dcc"] not in ("blender", "unreal") or not 0 < info["port"] < 65536
                    or not re.fullmatch("[a-f0-9]{64}", info["token"])):
                continue
            base = Path(info["project_root"])
            if not base.is_absolute() or not base.is_dir() or base.resolve() != base:
                continue
            selected = resolve(rc.STATE, base, kind="dir")
            if not workspace or selected.workspace == workspace:
                yield dict(info, workspace=selected.workspace)
        except (KeyError, ValueError, TypeError, OSError):
            continue


def list_sessions(workspace=None, clean=True):
    keys = ("session_id", "dcc", "engine_version", "workspace", "pid", "port", "started_at", "heartbeat_at")
    return {"sessions": [{key: record.get(key) for key in keys}
                         for record in session_records(workspace, clean)]}


def rpc(data):
    import http.client
    import json
    import uuid
    from . import local_rc as rc
    from .local_host_daemon import audit
    from .platform_files import read_project_bytes_safe

    if data.get("workspace"):
        resolve(rc.STATE,".",workspace=data["workspace"],need_exec=True,kind="dir")
    session = next((x for x in session_records(data.get("workspace")) if x["session_id"] == data["session_id"]), None)
    if not session:
        raise ValueError("no_live_session")
    workspace = session["workspace"]
    target = resolve(rc.STATE, session["project_root"], workspace=workspace, need_exec=True, kind="dir")
    method = "action" if "action" in data else "exec"
    timeout = data["timeout_seconds"]
    root = target.root
    if method == "exec":
        audit(rc.STATE, "dcc_live_exec", workspace=workspace, session_id=data["session_id"])
        script = data["script_path"]
        if script:
            resolved = resolve(rc.STATE, script, workspace=workspace, kind="file")
            filename = resolved.path
            source, st = read_project_bytes_safe(root, resolved.rel_path, max_bytes=2 << 20)
            if st.st_size > 2 << 20:
                raise ValueError("script_too_large")
            code = source.decode("utf-8-sig")
        else:
            code, filename = data["code"], "<bridge>"
        params = dict(code=code, filename=str(filename), args=data["args"])
    else:
        params = dict(action=data["action"], params=data["params"])
        def path_params(item):
            for key in ("output_path", "source_path", "file_path", "filename", "filepath", "asset_path"):
                value = item.get(key)
                if value is None:
                    continue
                if session["dcc"] == "unreal" and key == "asset_path" and value.startswith("/Game/") and ".." not in value:
                    continue
                if key == "asset_path" and data["action"] == "inspect_asset" and "/" not in value and value != "..":
                    continue
                out = key == "output_path"
                if out and not value.lower().endswith(".png"):
                    raise ValueError("invalid_capture_path")
                item[key] = str(resolve(rc.STATE, value, workspace=workspace, allow_missing=out,
                                        need_write=out, kind="file").path)
        path_params(params["params"])
        for view in params["params"].get("views", []):
            if isinstance(view, dict):
                path_params(view)
    ident = uuid.uuid4().hex
    body = ipc.encode(dict(id=ident, method=method, params=params, timeout=timeout))
    # Never use proxy variables, DNS or HTTP redirects for a local editor token.
    started = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", session["port"], timeout=timeout + 2)
    try:
        conn.request("POST", "/rpc", body=body, headers={"Authorization": "Bearer " + session["token"],
                                                         "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("editor_http_" + str(response.status))
        raw = response.read(ipc.LIMIT + 1)
        if len(raw) > ipc.LIMIT:
            raise ValueError("editor_response_too_large")
        msg = json.loads(raw.replace(session["token"].encode(), b"[redacted]"))
        if msg.get("id") != ident:
            raise RuntimeError("editor_response_mismatch")
        return dict(ok=bool(msg["ok"]), result=msg.get("result"), error=msg.get("error"), elapsed_ms=round((time.monotonic()-started)*1000, 1))
    finally:
        conn.close()


START = b"# >>> gemini-bridge-live >>>"
END = b"# <<< gemini-bridge-live <<<"
HEADER = b"# Generated by Gemini Bridge Local 1.3.0\n"
GENERATED_HEADER = re.compile(rb"^# Generated by Gemini Bridge Local \d+\.\d+\.\d+\n")


def _companion_folder(root, dcc):
    if dcc != "unreal":
        return root / ".gemini-bridge"
    from .local_runtime import detect_project_engine

    base = root
    if not any(p.is_file() for p in root.glob("*.uproject")):
        projects = detect_project_engine(root)["details"].get("unreal", [])
        if len(projects) == 1:
            base = root / Path(projects[0]["path"]).parent
    return base / "Content/Python"


def plugin(workspace, dcc, install):
    from . import local_rc as rc
    with snapshots.transaction(rc.STATE):
        return _plugin(rc.STATE, workspace, dcc, install)


def _startup_block(created):
    return (b"\n" + START + b"\n# init-created: " + (b"1" if created else b"0") +
                     b"\nimport runpy as _gb_runpy, os as _gb_os\n"
                     b"_gb_runpy.run_path(_gb_os.path.join(_gb_os.path.dirname(__file__), 'ue_live_companion.py'), run_name='__main__')\n"
                     b"del _gb_runpy, _gb_os\n" + END + b"\n")


def _bootstrap(original):
    text = original or b""
    created = original is None
    if START in text or END in text:
        if text.count(START) != 1 or text.count(END) != 1:
            raise ValueError("ambiguous_bootstrap")
        block = re.search(rb"\n" + START + rb"\n# init-created: ([01])\n.*?\n" + END + rb"\n", text, re.S)
        if not block:
            raise ValueError("foreign_bootstrap")
        created = block[1] == b"1"
        if block.group(0) != _startup_block(created):
            raise ValueError("foreign_bootstrap")
        text = text[:block.start()] + text[block.end():]
    return text, created, START in (original or b"")


def _plugin(state, workspace, dcc, install):
    import shlex
    from .dcc_helpers import helper_path
    from .local_agent_fs import original as read_original
    from .local_snapshots import Change

    root = resolve(state, ".", workspace=workspace, need_exec=True, kind="dir").root
    changes = []
    folder = _companion_folder(root, dcc)
    name = "ue_live_companion.py" if dcc == "unreal" else "blender_live_companion.py"
    companion = resolve(state, folder / name, workspace=workspace, need_exec=True, allow_missing=True, kind="file")
    file = companion.path
    bootstrap = resolve(state, folder / "init_unreal.py", workspace=workspace, need_exec=True,
                        allow_missing=True, kind="file") if dcc == "unreal" else None
    existing, digest = read_original(companion, text=False)
    if existing is not None and not GENERATED_HEADER.match(existing):
        raise ValueError("existing_user_script")
    original, init_digest = read_original(bootstrap, text=False) if bootstrap else (None, None)
    text, created, _ = _bootstrap(original)
    result = dict(status="ok", workspace=workspace, dcc=dcc, installed=install, path=str(file.relative_to(root)))
    if install and dcc == "blender":
        from .local_3d_tools import blender
        try:
            binary = blender()
        except RuntimeError:
            binary = "Blender"
    if install:
        # Bundle the shared pure-Python transport so the installed file is standalone.
        code = HEADER + ("DEFAULT_SESSION_DIR = " + repr(str(state / "dcc-sessions")) + "\n").encode()
        code += helper_path("live_runtime.py").read_bytes() + b"\n" + helper_path(name).read_bytes()
        compile(code, name, "exec")
        changes.append(Change(companion, code, 0o600, expected=digest))
        if bootstrap:
            text += _startup_block(created)
        else:
            result.update(command=shlex.join([binary, "--python", str(file)]),
                          background_command=shlex.join([binary, "--background", "--python", str(file),
                                                         "--", "--bridge-background-loop"]))
    if bootstrap and (original or b"") != text:
        changes.append(Change(bootstrap, None if not text and created else text, expected=init_digest))
    if not install and existing is not None:
        changes.append(Change(companion, expected=digest))
    if changes:
        result.update(snapshots.commit(state, "dcc_install" if install else "dcc_uninstall", changes))
    return result


def status(state, workspace=None):
    import shlex
    from .local_workspaces import list_workspaces
    from .local_3d_tools import blender
    from .local_rc import LOCAL_VERSION
    from .platform_files import open_project_file_read
    sessions=list_sessions(clean=False)["sessions"]
    rows=[]
    for reg in list_workspaces(state,workspace=workspace)["workspaces"]:
        if workspace is None and reg["access"]=="read_only":
            continue
        name=reg["name"]
        row=dict(workspace=name,access=reg["access"])
        try:
            root=resolve(state,".",workspace=name,kind="dir").root
        except (BridgeError,OSError):
            if workspace:
                raise
            continue
        for dcc,file in (("blender","blender_live_companion.py"),("unreal","ue_live_companion.py")):
            path=_companion_folder(root,dcc)/file
            version=command=None
            conflict=False
            needs_repair=False
            try:
                item=resolve(state,path,workspace=name,allow_missing=True,kind="file")
                if item.path!=path or path.is_symlink():
                    raise BridgeError("unsafe_symlink")
                if item.path.exists():
                    with open_project_file_read(root,item.rel_path) as (f,_,_):
                        header=f.readline(256)
                    if GENERATED_HEADER.fullmatch(header):
                        version=header.decode().split()[-1]
                    else:
                        conflict=True
                if dcc=="unreal":
                    from .local_agent_fs import original
                    init = resolve(state,path.parent/"init_unreal.py", workspace=name,allow_missing=True,kind="file")
                    if init.path!=path.parent/"init_unreal.py":
                        raise BridgeError("unsafe_symlink")
                    raw,_ = original(init,text=False)
                    _,_,present = _bootstrap(raw)
                    needs_repair=bool(version and not present)
            except (OSError,ValueError):
                conflict=True
            if dcc=="blender" and version==LOCAL_VERSION:
                try:
                    command=shlex.join([blender(),"--python",str(path)])
                except RuntimeError:
                    pass
            row[dcc]=dict(installed=bool(version),installed_version=version,current_version=LOCAL_VERSION,
                          path=str(path),needs_upgrade=bool(version and version!=LOCAL_VERSION) or needs_repair,
                          needs_repair=needs_repair,
                          user_script_conflict=conflict,command=command,
                          online_sessions=[s for s in sessions if s["workspace"]==name and s["dcc"]==dcc])
        rows.append(row)
    return dict(workspaces=rows)


def launch_blender(state, workspace, file_rel=None, *, dry_run=False):
    import subprocess
    from .local_agent_state import locked, require_active
    from .local_3d_tools import blender
    from .local_modules import require_dcc
    require_dcc(state)
    require_active(state)
    resolve(state,".",workspace=workspace,need_exec=True,kind="dir")
    item=status(state,workspace)["workspaces"][0]["blender"]
    if item["user_script_conflict"]:
        raise BridgeError("existing_user_script")
    if not item["installed"]:
        raise BridgeError("companion_not_installed")
    if item["needs_upgrade"]:
        raise BridgeError("companion_upgrade_required")
    with locked(state,"workspaces.lock",shared=True):
        require_active(state)
        require_dcc(state)
        script=resolve(state,item["path"],workspace=workspace,kind="file",need_exec=True)
        argv=[blender()]
        if file_rel is not None:
            target=resolve(state,file_rel,workspace=workspace,kind="file",need_exec=True)
            if target.path.suffix.lower()!=".blend":
                raise BridgeError("invalid_blend_file")
            argv.append(str(target.path))
        argv+=["--python",str(script.path)]
        result=dict(argv=argv,dry_run=dry_run)
        if not dry_run:
            process=subprocess.Popen(argv,start_new_session=True,stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            result.update(pid=process.pid)
        return result

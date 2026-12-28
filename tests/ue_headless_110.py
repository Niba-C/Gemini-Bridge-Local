"""Required installed-engine probe, separate from viewport/Slate mock tests."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import sys

from acceptance_support import SOURCE
from gemini_bridge.local_runtime import discover_game_toolchains


def main():
    engine = next(item for item in discover_game_toolchains()["unreal"] if item.get("editor_cmd"))
    with tempfile.TemporaryDirectory(prefix="gb110-ue-") as td:
        folder = Path(td).resolve()
        (folder / "Content/Python").mkdir(parents=True)
        (folder / "Config").mkdir()
        proj = folder / "Probe.uproject"
        proj.write_text(json.dumps(dict(FileVersion=3, EngineAssociation=".".join(engine["version"].split(".")[:2]),
                         Plugins=[dict(Name=x,Enabled=True) for x in ["PythonScriptPlugin","EditorScriptingUtilities"]])))
        out = folder / "report.json"
        script = folder/"probe.py"
        companion = SOURCE / "backend/gemini_bridge/dcc_helpers/ue_live_companion.py"
        script.write_text(f"""import json,runpy,unreal,threading,time,http.client
from pathlib import Path
api=runpy.run_path({str(companion)!r},run_name='gb_probe')
symbols=['register_slate_post_tick_callback','unregister_slate_post_tick_callback','EditorAssetLibrary.load_asset','AssetImportTask','SystemLibrary.execute_console_command','AutomationLibrary.take_high_res_screenshot','UnrealEditorSubsystem.get_editor_world','UnrealEditorSubsystem.set_level_viewport_camera_info','LevelEditorSubsystem.set_level_viewport_fov','EditorPythonScripting.set_keep_python_script_alive']
checks={{"companion_compile": bool(compile(Path({str(companion)!r}).read_bytes(), "ue_live_companion.py", "exec"))}}
for name in symbols:
    cur=unreal
    for component in name.split('.'):
        cur=getattr(cur,component,None)
    checks[name]=bool(cur)
# Commandlets have no active editor viewport. Pump the same queue on the
# engine's main thread and verify a real authenticated round trip.
main_thread = threading.get_ident()
live=api["Live"]("unreal",unreal.SystemLibrary.get_engine_version(),Path(__file__).parent,unreal,api["handle"])
box=[]
def submit():
    conn=http.client.HTTPConnection("127.0.0.1",live.server.server_port,timeout=8)
    try:
        req=dict(id="test",method="exec",params=dict(code="import threading;bridge_result=[unreal.SystemLibrary.get_engine_version(),threading.get_ident()]"))
        conn.request("POST","/rpc",json.dumps(req),headers={{"Authorization":"Bearer "+live.token}})
        box.append(json.loads(conn.getresponse().read()))
    finally:
        conn.close()
thread=threading.Thread(target=submit,daemon=True)
thread.start()
try:
    while thread.is_alive():
        live.drain()
        thread.join(.01)
    assert box and box[0]["ok"],box
    version,tid=box[0]["result"]["bridge_result"]
    checks["main_thread_rpc"]=tid==main_thread
    Path({str(out)!r}).write_text(json.dumps(dict(engine=version,checks=checks)))
finally:
    live.close()
""")
        profile = '(version 1)(allow default)(deny network-outbound (remote ip "*:*"))(allow network-outbound (remote ip "localhost:*"))'
        cmd = ["/usr/bin/sandbox-exec","-p",profile,engine["editor_cmd"], str(proj), "-run=pythonscript", "-script=" + str(script),
               "-unattended", "-nop4", "-nosplash", "-nullrhi", "-nosound", "-NoShaderCompile",
               "-NoCrashDialog", "-NoAutoLoadProjects", "-NoAnalytics", "-DisablePlugins=UdpMessaging,TcpMessaging",
               "-NoZenLoader", "-DDC=(Local)", "-LocalDataCachePath=" + str(folder/"DDC"),
               "-UserDir=" + str(folder/"user"), "-abslog=" + str(folder/"probe.log"), "-stdout"]
        clean = dict(GEMINI_BRIDGE_DCC_SESSION_DIR=str(folder/"sessions"), HOME=str(folder), TMPDIR=str(folder), LANG="en_US.UTF-8", LC_ALL="C.UTF-8",
                     PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        with (folder/"stdout.log").open("w") as log:
            proc = subprocess.Popen(cmd,cwd=folder,env=clean,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                code = proc.wait(timeout=120)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid,signal.SIGKILL)
                    proc.wait()
        if code or not out.exists():
            for log in ("stdout.log","probe.log"):
                if (folder/log).exists():
                    print((folder/log).read_text(errors="replace")[-1500:])
            raise RuntimeError("UE probe failed, code " + str(code))
        print(out.read_text())
        report = json.loads(out.read_text())
        if not all(report["checks"].values()) or not report["engine"].startswith(engine["version"]):
            raise RuntimeError("unexpected Unreal compatibility result")


if __name__ == "__main__":
    main()

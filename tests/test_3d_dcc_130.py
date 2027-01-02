"""Real temporary FBX assets, headless Blender and MCP previews."""
import asyncio
import http.client
import json
import os
from pathlib import Path
import py_compile
import runpy
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

from acceptance_support import Installed, ROOT, until, run, call, ipc, observation, png_bytes
from gemini_bridge.local_3d_tools import blender
from gemini_bridge.local_image_tools import png, decode_bmp, sips
import base64
import statistics
from test_mcp_wire_130 import image


class Pipeline(Installed):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.cli("module","enable","dcc_3d")
        run(blender(), "-b", "--factory-startup", "--disable-autoexec", "--python-exit-code", "1",
            "-P", ROOT / "blender_fixture_130.py", "--", cls.proj,
            env=dict(cls.env, XDG_CACHE_HOME=str(cls.tmp/"cache")),cwd=cls.tmp)

    def inspect(self, name, ref=True):
        return self.rpc("inspect_3d", workspace="demo", asset_path=name,
                        ref_asset_path="rigged_block.fbx" if ref else None)

    def test_01_base(self):
        async def check():
            async with self.session() as session:
                return await call(session,"inspect_3d_asset",workspace="demo",asset_path="rigged_block.fbx")
        data = asyncio.run(check())
        asset = data["asset"]
        self.assertAlmostEqual(asset["world_bbox"]["size"][2], 1.7, places=3)
        self.assertEqual(asset["bone_count"], 4)
        self.assertEqual(asset["unweighted_vertices"], 0)
        self.assertEqual(asset["empty_material_slots"], 0)
        self.assertFalse(asset["scale_warnings"])
        observation(blender=data["blender_version"], height=asset["world_bbox"]["size"][2], bones=asset["bone_count"])

    def test_02_gap(self):
        data = self.inspect("overlap.fbx")
        self.assertEqual(data["asset"]["unweighted_vertices"], 12)
        self.assertGreaterEqual(data["asset"]["empty_material_slots"], 1)
        sample = data["comparison"]["surface_gap_sample"]
        self.assertGreater(sample["inside_ref_ratio"], 0)
        print("inside_ref_ratio", sample["inside_ref_ratio"])

    def test_03_same_topology(self):
        comparison = self.inspect("sculpted_same_topo.fbx")["comparison"]
        self.assertTrue(comparison["vertex_count_match"])
        self.assertTrue(comparison["topology_signature_match"])
        self.assertTrue(comparison["uv_layer_match"])
        self.assertGreater(comparison["max_vertex_delta"], .001)

    def test_04_different_topology(self):
        comparison = self.inspect("sculpted_diff_topo.fbx")["comparison"]
        self.assertFalse(comparison["vertex_count_match"])
        self.assertFalse(comparison["topology_signature_match"])

    def test_05_preview(self):
        async def check():
            async with self.session() as session:
                return image(await session.call_tool("render_3d_preview",dict(workspace="demo",asset_path="rigged_block.fbx",
                    views=["front","back","left","right"], output_path="renders/base.png")))
        meta, data = asyncio.run(check())
        self.assertLess(len(data), 2_000_000)
        self.assertEqual(data, (self.proj/"renders/base.png").read_bytes())
        self.assertEqual(len(meta["frames"]), 4)
        self.assertTrue(all(f["variance"] > .000001 for f in meta["frames"]))
        sips("-s","format","bmp",self.proj/"renders/base.png","--out",self.tmp/"base.bmp")
        w, rows = decode_bmp((self.tmp/"base.bmp").read_bytes())
        deviation = statistics.pstdev([v for row in rows[60:460:8] for v in row[150:1440:9]])
        self.assertGreater(deviation, 5)
        observation(render_engine=meta["render_engine"],sheet=[w,len(rows)],std=round(deviation,2),retry_cpu=meta["retried_cpu"])

    def test_06_overlay(self):
        data = self.rpc("render_3d", workspace="demo", asset_path="overlap.fbx", ref_asset_path="rigged_block.fbx",
                        views=["iso","top","closeup_top"], resolution=320)
        self.assertTrue(data["reference"])
        self.assertTrue(base64.b64decode(data["image_base64"]).startswith(b"\x89PNG"))
        self.assertTrue(all(f["variance"] > 1e-6 for f in data["frames"]))
        print("overlay",data["render_engine"], [round(f["variance"],5) for f in data["frames"]])

    def test_07_overscaled(self):
        asset = self.inspect("overscaled.fbx", False)["asset"]
        self.assertAlmostEqual(asset["world_bbox"]["size"][2], 170, places=2)
        self.assertIn("possible_centimeter_or_100x_scale", asset["scale_warnings"])

    def test_08_import_formats(self):
        for ext in ("blend","obj","glb","gltf","usd","usda","usdc","usdz"):
            file = "sample." + ext
            before = (self.proj/file).read_bytes()
            self.assertEqual(self.inspect(file, False)["asset"]["mesh_count"],1)
            self.assertEqual(before, (self.proj/file).read_bytes())


    def test_09_shading(self):
        for shading in ("material", "wireframe"):
            data = self.rpc("render_3d", workspace="demo", asset_path="sample.blend", shading=shading,
                            views=["iso"], resolution=256)
            self.assertGreater(data["frames"][0]["variance"], 1e-7)


    def test_10_absolute_and_sheet(self):
        absolute = str(self.proj/"rigged_block.fbx")
        self.assertTrue(self.rpc("inspect_3d_asset",asset_path=absolute)["asset"]["mesh_count"])
        for i in (1,2):
            (self.proj/f"tile{i}.png").write_bytes(png_bytes(100+10*i,60))
        async def check():
            async with self.session(sandbox=True) as s:
                return image(await s.call_tool("compose_contact_sheet",
                    dict(image_paths=[str(self.proj/"tile1.png"),"tile2.png"], output_path="output/sheet.png", tile_size=128)))
        info, raw = asyncio.run(check())
        self.assertEqual(info["count"], 2)
        self.assertEqual(raw,(self.proj/"output/sheet.png").read_bytes())
        self.assertTrue(info["snapshot_id"])
        observation(contact_sheet_bytes=len(raw), sandbox_transport=info["transport"])

    def test_11_module_and_read_only(self):
        self.cli("module","disable","dcc_3d")
        try:
            for op in ("inspect_3d_asset","render_3d_preview","compose_contact_sheet","dcc_sessions","dcc_live_action","dcc_live_exec"):
                with self.assertRaisesRegex(ValueError, "module_disabled"):
                    self.rpc(op)
        finally:
            self.cli("module","enable","dcc_3d")
        self.cli("workspace","set-access","demo","read_only")
        try:
            self.assertTrue(self.rpc("inspect_3d_asset",asset_path="sample.blend")["asset"]["mesh_count"])
            with self.assertRaisesRegex(ValueError, "workspace_read_only"):
                self.rpc("render_3d_preview", asset_path="sample.blend")
        finally:
            self.cli("workspace","set-access","demo","workspace")
        with self.assertRaisesRegex(ValueError, "path_outside_workspaces"):
            self.rpc("inspect_3d_asset", asset_path=str(self.tmp/"outside.fbx"))
        with self.assertRaisesRegex(ValueError, "sensitive_path_blocked"):
            self.rpc("compose_contact_sheet", image_paths=[".env"])

def editor_http(session, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", session["port"], timeout=4)
    try:
        conn.request(method, "/health" if method == "GET" else "/rpc", headers={"Authorization":"Bearer incorrect"})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


class MockUnreal(types.ModuleType):
    def __init__(self, project):
        super().__init__("unreal")
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self.game, daemon=True)
        self.ticks = {}
        self.calls = []
        self.command = ""
        self.location, self.rotation = [1,2,3], [0,0,0]
        self.Paths = types.SimpleNamespace(project_dir=lambda: str(project), convert_relative_path_to_full=str)
        self.SystemLibrary = self.EditorLevelLibrary = self.EditorAssetLibrary = self.AssetToolsHelpers = self
        self.AutomationLibrary = self.AssetRegistryHelpers = self
        self.AssetRegistryDependencyOptions = types.SimpleNamespace
        self.AssetImportTask = types.SimpleNamespace
        self.Vector = lambda *v: list(v)
        self.Rotator = lambda pitch, yaw, roll: [pitch, yaw, roll]
        self.project = project

    def register_slate_post_tick_callback(self, fn):
        self.ticks[fn] = fn
        return fn

    def unregister_slate_post_tick_callback(self, handle):
        self.ticks.pop(handle)

    def game(self):
        try:
            for _ in range(2):
                runpy.run_path(str(self.project / "Content/Python/init_unreal.py"), run_name="__main__")
            self.ready.set()
            while not self.stop.wait(.02):
                for cb in list(self.ticks.values()):
                    cb(.02)
        finally:
            if hasattr(self, "_gemini_bridge_close"):
                self._gemini_bridge_close()

    def check(self):
        self.calls.append(threading.get_ident())
        assert threading.current_thread() == self.thread

    def get_engine_version(self):
        self.check()
        return "5.9-Mock"

    def get_editor_world(self):
        self.check()
        return types.SimpleNamespace(get_name=lambda: "Map")

    def is_compiling_shaders(self):
        self.check()
        return False

    def get_selected_level_actors(self):
        self.check()
        return [types.SimpleNamespace(get_actor_label=lambda: "TestActor")]

    def get_game_world(self):
        return None

    def get_level_viewport_camera_info(self):
        return self.location, self.rotation

    def set_level_viewport_camera_info(self, loc, rot):
        self.check()
        self.location, self.rotation = loc, rot

    def execute_console_command(self, world, cmd):
        self.check()
        self.command = cmd

    def take_high_res_screenshot(self, w, h, path):
        self.check()
        def tick():
            self.check()
            data = png(w, [b"\x45\x77\x88"*w]*h)
            Path(path).write_bytes(data[:-12])
            threading.Timer(.10, lambda: Path(path).write_bytes(data)).start()
            return True
        return types.SimpleNamespace(is_task_done=tick, is_valid_task=lambda:True)

    def load_asset(self, path):
        self.check()
        return types.SimpleNamespace(get_name=lambda:"Asset", get_class=lambda:types.SimpleNamespace(get_name=lambda:"StaticMesh"),
                  get_bounding_box=lambda:types.SimpleNamespace(min=[0,0,0],max=[1,1,1]),
                  static_materials=["Surface"],get_num_lods=lambda:2)

    def get_asset_registry(self):
        return self

    def get_dependencies(self, path, options):
        self.check()
        return ["/Game/Materials/Base"]

    def get_asset_tools(self):
        return self

    def import_asset_tasks(self, tasks):
        self.check()
        for task in tasks:
            assert task.replace_existing and task.automated
            task.imported_object_paths = [task.destination_path + "/" + task.destination_name]


class LiveDCC(Installed):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.cli("module","enable","dcc_3d")

    def plugin(self, engine, action="install-plugin"):
        return self.cli("dcc", action, "--workspace","demo", "--dcc",engine)

    def record(self):
        files = list((self.state/"dcc-sessions").glob("*.json"))
        if files:
            self.assertEqual(files[0].stat().st_mode & 0o777, 0o600)
            return json.loads(files[0].read_text())

    def test_01_blender_live(self):
        install = self.plugin("blender")
        log = self.tmp / "blender.log"
        with log.open("w") as dest:
            p = subprocess.Popen([blender(), "--background", "--factory-startup", "--disable-autoexec",
                       "--python-exit-code", "1", "--python", self.proj/install["path"], "--", "--bridge-background-loop"],
                       cwd=self.proj, stdout=dest, stderr=subprocess.STDOUT,
                       env=dict(self.env, GEMINI_BRIDGE_DCC_SESSION_DIR=str(self.state/"dcc-sessions")))
        try:
            rec = until(lambda: self.record() or (p.poll() is not None))
            self.assertIsInstance(rec,dict,log.read_text()[-1400:])
            self.assertEqual(editor_http(rec, "POST")[0],401)
            self.assertEqual(editor_http(rec)[1]["dcc"], "blender")
            async def check():
                async with self.session(sandbox=True) as s:
                    sessions = await call(s, "dcc_sessions", workspace="demo")
                    self.assertNotIn("token", str(sessions))
                    self.assertNotIn(rec["token"], str(sessions))
                    item, = sessions["sessions"]
                    self.assertEqual(item["pid"], p.pid)
                    ident = item["session_id"]
                    async def action(name, **kwargs):
                        data = await call(s,"dcc_live_action",session_id=ident,action=name,params=kwargs)
                        self.assertEqual(data["transport"],"file_queue")
                        self.assertTrue(data["ok"],data)
                        return data["result"]
                    self.assertIn("scene",await action("ping"))
                    state = await action("get_state")
                    self.assertGreater(state["object_count"],0)
                    self.assertTrue({"active_object","frame_current","render_engine"} <= state.keys())
                    self.assertTrue(self.cli("dcc","status","--workspace","demo")["workspaces"][0]["blender"]["online_sessions"])
                    self.cli("workspace","set-access","demo","read_write")
                    try:
                        for tool,kwargs in [("dcc_live_exec",dict(code="pass")),("dcc_live_action",dict(action="get_state"))]:
                            denied=await s.call_tool(tool,dict(session_id=ident,**kwargs))
                            self.assertEqual(denied.structuredContent["error"],"workspace_exec_disabled")
                    finally:
                        self.cli("workspace","set-access","demo","workspace")
                    cam = await action("set_viewport_camera", location=[4,-4,3],look_at=[0,0,0],fov=45)
                    self.assertAlmostEqual(cam["fov"],45,places=3)
                    data = await call(s,"dcc_live_exec",session_id=ident,
                        code="import bpy\nbpy.ops.mesh.primitive_cube_add()\nbridge_result=bpy.context.object.name")
                    obj = await action("inspect_asset", object_name=data["result"]["bridge_result"])
                    self.assertEqual(obj["vertices"],8)
                    self.assertIn("engine",await action("console_command",command="render_info"))
                    frames = (await action("capture_viewport",width=160,height=96,output_path="frame.png"))["frames"]
                    self.assertTrue(Path(frames[0]["path"]).read_bytes().startswith(b"\x89PNG"))
                    self.assertIn("image", await action("reimport_asset", asset_path="frame.png"))
                    (self.proj/"example.py").write_text("print('called')\nbridge_result=[bridge_args['n'], __file__]")
                    res = await call(s,"dcc_live_exec",session_id=ident,script_path=str(self.proj/"example.py"),args={"n":7})
                    self.assertEqual(res["result"]["bridge_result"], [7,str(self.proj/"example.py")])
                    self.assertEqual(res["result"]["stdout"].strip(),"called")
                    failure = await call(s,"dcc_live_exec",session_id=ident,code="raise ValueError('deliberate')")
                    self.assertFalse(failure["ok"])
                    self.assertIn("ValueError: deliberate",failure["error"]["traceback"])
                    self.cli("module","disable","dcc_3d")
                    try:
                        blocked = await s.call_tool("dcc_live_exec",dict(session_id=ident,code="pass"))
                        self.assertTrue(blocked.isError)
                        self.assertIn("module_disabled",str(blocked.content))
                    finally:
                        self.cli("module","enable","dcc_3d")
            asyncio.run(check())
        except BaseException:
            print(log.read_text()[-1800:])
            raise
        finally:
            p.terminate()
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            self.plugin("blender","uninstall-plugin")
        self.assertFalse(self.rpc("dcc_sessions")["sessions"])
        self.assertFalse(self.record())
        observation(blender_live=True, authenticated=True, script_exec=True, capture=True)
        self.assertNotIn(rec["token"],(self.state/"logs/daemon.log").read_text())

    def test_02_ue_markers(self):
        init = self.proj/"Content/Python/init_unreal.py"
        init.parent.mkdir(exist_ok=True,parents=True)
        original = b"# owner file\r\nX = 3"
        init.write_bytes(original)
        self.plugin("unreal")
        once = init.read_bytes()
        self.plugin("unreal")
        self.assertEqual(init.read_bytes(),once)
        self.assertEqual(once.count(b"# >>> gemini-bridge-live >>>"),1)
        self.assertTrue(once.startswith(original))
        self.plugin("unreal","uninstall-plugin")
        self.assertEqual(init.read_bytes(), original)
        init.unlink()

    def test_03_ue_mock(self):
        self.plugin("unreal")
        mock = MockUnreal(self.proj)
        with patch.dict(sys.modules,unreal=mock):
            mock.thread.start()
            try:
                self.assertTrue(mock.ready.wait(6))
                self.assertEqual(len(mock.ticks),1)
                rec = until(self.record)
                self.assertEqual(editor_http(rec)[1]["engine_version"],"5.9-Mock")
                self.assertEqual(editor_http(rec,"POST")[0],401)
                item, = self.rpc("dcc_sessions")["sessions"]
                self.assertNotIn("token",item)
                def invoke(**kwargs):
                    return self.rpc("dcc_live_action" if "action" in kwargs else "dcc_live_exec",session_id=item["session_id"],timeout_seconds=5,**kwargs)
                def action(name, **kwargs):
                    data = invoke(action=name,params=kwargs)
                    self.assertTrue(data["ok"],data)
                    return data["result"]
                self.assertEqual(action("ping")["level"], "Map")
                self.assertEqual(action("get_state")["selected"],["TestActor"])
                self.assertEqual(action("get_state")["selected_count"],1)
                events=[]
                class Transaction:
                    def __init__(self,label):
                        self.label=label
                    def __enter__(self):
                        events.append(("enter",self.label))
                    def __exit__(self,*args):
                        events.append(("exit",args[0] is not None))
                mock.ScopedEditorTransaction=Transaction
                self.assertTrue(invoke(code="pass",args={"_undo_label":"A"*99})["ok"])
                self.assertTrue(invoke(code="pass",args={"_no_undo":True})["ok"])
                self.assertEqual(events,[("enter","A"*80),("exit",False)])
                action("set_viewport_camera",location=[2,3,4],rotation=[-15,90,0],fov=60)
                self.assertEqual(mock.location,[2,3,4])
                frames = action("capture_viewport",views=[{},dict(location=[1,6,4],rotation=[0,3,1])],
                                width=64,height=48,output_path="test.png")["frames"]
                self.assertEqual(len(frames),2)
                self.assertTrue(all(Path(x["path"]).read_bytes()[-8:-4] == b"IEND" for x in frames))
                observation(unreal="mock_viewport", delayed_png_iend=len(frames))
                (self.proj/"source.fbx").write_bytes(b"mock input")
                self.assertTrue(action("reimport_asset",asset_path="/Game/Asset",source_path="source.fbx")["reimported"])
                asset = action("inspect_asset",asset_path="/Game/Asset")
                self.assertEqual((asset["type"],asset["lod_count"],asset["dependencies"]),("StaticMesh",2,["/Game/Materials/Base"]))
                action("console_command",command="stat fps")
                self.assertEqual(mock.command,"stat fps")
                result = invoke(code="import threading\nprint('ok')\nbridge_result=[threading.get_ident(), bridge_args['k']]",args={"k":8})
                self.assertEqual(result["result"]["bridge_result"], [mock.thread.ident,8])
                self.assertEqual(set(mock.calls),{mock.thread.ident})
                failure = invoke(code="raise RuntimeError('deliberate')")
                self.assertFalse(failure["ok"])
                self.assertIn("RuntimeError: deliberate", failure["error"]["traceback"])
                self.assertEqual(events[-1],("exit",True))
                observation(ue_transaction_probe=len(events)//2,no_undo=True)
            finally:
                mock.stop.set()
                mock.thread.join(timeout=5)
                self.plugin("unreal","uninstall-plugin")
        self.assertFalse(mock.ticks)
        self.assertFalse(mock.thread.is_alive())
        self.assertFalse(self.record())
        self.assertFalse((self.proj/"Content/Python/init_unreal.py").exists())

    def test_04_compile_and_stale_session(self):
        py_compile.compile(str(ROOT/"src/backend/gemini_bridge/dcc_helpers/ue_live_companion.py"),
                           str(self.tmp/"ue.pyc"),doraise=True)
        from gemini_bridge.local_host_policy import save
        p = self.state/"dcc-sessions/stale.json"
        save(p,dict(pid=os.getpid(),heartbeat_at=time.time()-31))
        self.assertFalse(self.rpc("dcc_sessions")["sessions"])
        self.assertFalse(p.exists())
        save(p,dict(pid=999999,heartbeat_at=time.time()))
        self.assertFalse(self.rpc("dcc_sessions")["sessions"])
        self.assertFalse(p.exists())


    def test_ue_rewrite_between_stat_and_read(self):
        from acceptance_support import SOURCE
        helper=SOURCE/"backend/gemini_bridge/dcc_helpers/ue_live_companion.py"
        dest=self.proj/"racing.png"
        complete=png_bytes(64,48)
        mock=types.ModuleType("unreal")
        def screenshot(*args):
            dest.write_bytes(complete[:-12])
            return None
        mock.AutomationLibrary=types.SimpleNamespace(take_high_res_screenshot=screenshot)
        with patch.dict(sys.modules,unreal=mock):
            api=runpy.run_path(str(helper),run_name="gb_test")
            worker=api["capture"](dict(output_path=str(dest),width=64,height=48),self.proj)
            real=Path.open
            def interrupt(path,mode="r",*args,**kwargs):
                if path==dest and mode=="rb":
                    with real(path,"wb"):
                        pass
                return real(path,mode,*args,**kwargs)
            with patch.object(Path,"open",interrupt):
                next(worker)
            dest.write_bytes(complete[:-12])
            next(worker)
            dest.write_bytes(complete)
            with self.assertRaises(StopIteration) as done:
                next(worker)
            self.assertEqual(done.exception.value["frames"],[dict(path=str(dest),width=64,height=48)])
        observation(ue_rewrite_before_read=True,waited_for_complete_png=True)


class CompanionPaths(Installed):
    """Use actual owner CLI calls in a fresh synthetic registration for each test."""
    def setUp(self):
        self.root = self.tmp/self._testMethodName
        self.root.mkdir()
        self.cli("module", "enable", "dcc_3d")
        self.cli("workspace", "add", self.root, "--name", "sample", "--access", "workspace")
        self.addCleanup(self.cli, "workspace", "remove", "sample")

    def change(self, dcc="unreal", *, install=True, check=True):
        return self.cli("dcc", "install-plugin" if install else "uninstall-plugin",
                        "--workspace", "sample", "--dcc", dcc, check=check)

    def test_upgrade_v090_in_place(self):
        file = self.root/".gemini-bridge/blender_live_companion.py"
        file.parent.mkdir()
        old = b"# Generated by Gemini Bridge Local 0.9.0\n# old companion\n"
        file.write_bytes(old)
        reply = self.change("blender")
        self.assertEqual(self.root/reply["path"], file)
        self.assertTrue(file.read_bytes().startswith(b"# Generated by Gemini Bridge Local 1.3.0\n"))
        self.assertIn(str(self.state/"dcc-sessions"), file.read_text())
        self.cli("snapshot", "rollback", reply["snapshot_id"])
        self.assertEqual(file.read_bytes(), old)
        self.change("blender", install=False)
        self.assertFalse(file.exists())

    def test_refuse_user_script_and_invalid_headers(self):
        file = self.root/"Content/Python/ue_live_companion.py"
        file.parent.mkdir(parents=True)
        for content in (b"print('owner code')\n",
                        b"# owner\n# Generated by Gemini Bridge Local 0.9.0\n",
                        b"# Generated by Gemini Bridge Local 0x9x0\n",
                        b"# Generated by Gemini Bridge Local 0.9.0-custom\n"):
            file.write_bytes(content)
            for install in (True, False):
                reply = self.change(install=install, check=False)
                self.assertEqual(reply["error"], "existing_user_script")
                self.assertEqual(file.read_bytes(), content)
                self.assertFalse(file.with_name("init_unreal.py").exists())

    def test_nested_unreal_install_upgrade_uninstall(self):
        base = self.root/"one/two/三 levels"
        folder = base/"Content/Python"
        folder.mkdir(parents=True)
        (base/"Game.uproject").write_text("{}")
        init = folder/"init_unreal.py"
        user = b"# keep my bootstrap\r\nvalue = 1"
        init.write_bytes(user)
        companion = folder/"ue_live_companion.py"
        installed = self.change()
        self.assertEqual(self.root/installed["path"], companion)
        self.assertTrue(companion.exists())
        self.assertFalse((self.root/"Content").exists())
        first = init.read_bytes()
        self.assertEqual(first.count(b"# >>> gemini-bridge-live >>>"), 1)
        companion.write_bytes(b"# Generated by Gemini Bridge Local 0.9.0\n# old\n")
        upgraded = self.change()
        self.assertEqual(upgraded["path"], installed["path"])
        self.assertTrue(companion.read_bytes().startswith(b"# Generated by Gemini Bridge Local 1.3.0\n"))
        self.assertEqual(init.read_bytes(), first)
        removed = self.change(install=False)
        self.assertEqual(removed["path"], installed["path"])
        self.assertFalse(companion.exists())
        self.assertEqual(init.read_bytes(), user)
        self.assertFalse((self.root/"Content").exists())
        observation(unreal_nested_depth=3, upgraded_from="0.9.0", owner_bootstrap_restored=True)

    def test_unreal_ambiguous_root_and_depth_limit(self):
        for rel in ("a/b/c/d/too-deep.uproject", "root.uproject", "one/first.uproject", "two/second.uproject"):
            project = self.root/rel
            project.parent.mkdir(exist_ok=True, parents=True)
            project.write_text("{}")
            if rel.startswith("two/"):
                (self.root/"root.uproject").unlink()
            with self.subTest(rel=rel):
                result = self.change()
                self.assertEqual(result["path"], "Content/Python/ue_live_companion.py")
                self.assertTrue((self.root/result["path"]).is_file())
                self.change(install=False)
                self.assertFalse((self.root/result["path"]).exists())



    def test_status_launch_and_upgrade(self):
        def status():
            return self.cli("dcc","status","--workspace","sample")["workspaces"][0]["blender"]
        def launch(file,check=True):
            return self.cli("dcc","launch-blender","--workspace","sample","--dry-run","--file",file,check=check)
        self.assertFalse(status()["installed"])
        path=Path(status()["path"])
        path.parent.mkdir()
        path.write_text("# custom")
        self.assertTrue(status()["user_script_conflict"])
        self.assertEqual(launch("test.blend",False)["error"],"existing_user_script")
        path.write_text("# Generated by Gemini Bridge Local 1.0.0\n# old\n")
        self.assertEqual(status()["installed_version"],"1.0.0")
        self.assertTrue(status()["needs_upgrade"])
        self.assertIsNone(status()["command"])
        self.assertEqual(launch("test.blend",False)["error"],"companion_upgrade_required")
        self.change("blender")
        self.assertEqual(status()["installed_version"],"1.3.0")
        self.assertFalse(status()["needs_upgrade"])
        asset = self.root/"space ; name.blend"
        asset.touch()
        self.assertEqual(launch(asset.name)["argv"],[blender(),str(asset),"--python",str(path)])
        self.assertIn("error",launch("../outside.blend",False))
        self.cli("workspace","set-access","sample","read_write")
        self.assertEqual(launch(asset.name,False)["error"],"workspace_exec_disabled")
        self.assertEqual(self.change("blender",check=False)["error"],"workspace_exec_disabled")
        observation(blender_launch="argv verified without GUI", upgraded_from="1.0.0")

    def test_undo_probe(self):
        from gemini_bridge.dcc_helpers.live_runtime import execute
        bpy=types.ModuleType("bpy")
        bpy.app=types.SimpleNamespace(background=False)
        trace=[]
        bpy.ops=types.SimpleNamespace(ed=types.SimpleNamespace(undo_push=lambda message: trace.append(message)))
        execute(dict(code="bridge_result=3",args={"label":"demo"}),bpy)
        execute(dict(code="pass",args={"_no_undo":True}),bpy)
        bpy.app.background=True
        execute(dict(code="pass"),bpy)
        self.assertEqual(trace,["demo"])
        observation(blender_undo_probe=len(trace))

    def test_sheet_diff(self):
        for name,color in [("a",(0,0,0)),("b",(255,0,0))]:
            (self.root/(name+".png")).write_bytes(png(128,[bytes(color)*128]*128))
        self.cli("workspace","set-access","sample","read_write")
        reply=self.rpc("compose_contact_sheet",image_paths=["a.png","b.png"],tile_size=128,
                       workspace="sample",labels=["Before","After"],diff_highlight=True)
        raw=base64.b64decode(reply["image_base64"])
        self.assertEqual(reply["labels"],["Before","After","Difference"])
        self.assertEqual((reply["count"],reply["cols"]),(3,3))
        self.assertAlmostEqual(reply["diff_stats"]["mean_abs_diff"],85,delta=1)
        self.assertEqual(reply["diff_stats"]["changed_pixel_ratio"],1)
        path=self.root/"diff.png"
        path.write_bytes(raw)
        bmp=path.with_suffix(".bmp")
        sips("-s","format","bmp",path,"--out",bmp)
        w,rows=decode_bmp(bmp.read_bytes())
        self.assertEqual(w,432)
        self.assertGreater(rows[60][3*350],200)
        observation(tiles=3,**reply["diff_stats"])



    def test_unreal_bootstrap_integrity(self):
        def status():
            return self.cli("dcc","status","--workspace","sample")["workspaces"][0]["unreal"]
        snap=self.change()
        self.assertFalse(status()["needs_upgrade"])
        init=self.root/"Content/Python/init_unreal.py"
        self.cli("snapshot","rollback",snap["snapshot_id"],"--path","Content/Python/init_unreal.py")
        self.assertFalse(init.exists())
        self.assertTrue(status()["needs_repair"])
        self.change()
        self.assertFalse(status()["needs_repair"])
        expected=init.read_bytes()
        custom=expected.replace(b"del _gb_runpy, _gb_os",b"pass")
        self.assertNotEqual(custom,expected)
        init.write_bytes(custom)
        self.assertTrue(status()["user_script_conflict"])
        for install in (False,True):
            self.assertEqual(self.change(install=install,check=False)["error"],"foreign_bootstrap")
            self.assertEqual(init.read_bytes(),custom)
        init.write_bytes(expected*2)
        self.assertTrue(status()["user_script_conflict"])
        init.write_text("# >>> gemini-bridge-live >>>\n")
        self.assertTrue(status()["user_script_conflict"])

    def test_label_raster(self):
        (self.root/"same.png").write_bytes(png_bytes(128,128))
        reply=self.rpc("compose_contact_sheet",workspace="sample",image_paths=["same.png","same.png"],
                       labels=["修改前","修改后"],cols=2,tile_size=128)
        image_path=self.root/"result.png"
        image_path.write_bytes(base64.b64decode(reply["image_base64"]))
        dest=image_path.with_suffix(".bmp")
        sips("-s","format","bmp",image_path,"--out",dest)
        w,rows=decode_bmp(dest.read_bytes())
        a,b=[b"".join(row[3*x:3*(x+128)] for row in rows[140:168]) for x in (12,152)]
        self.assertGreater(sum(l!=r for l,r in zip(a,b)),10)
        self.assertGreater(max(a),160)
        observation(chinese_label_pixels_different=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

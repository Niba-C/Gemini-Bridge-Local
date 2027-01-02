"""Tier 4. Real pinned MCP client, installed launchers, alternate Seatbelt transports."""
import asyncio
import base64
from hashlib import sha256
import time

from acceptance_support import *
from gemini_bridge import local_image_tools as images

READ = set("workspace_info list_dir find_files grep_search read_file git_read check_session".split())
WRITE = set("edit_file write_file apply_patch manage_files rollback_change run_command control_session".split())
DCC = set("inspect_3d_asset render_3d_preview compose_contact_sheet dcc_sessions dcc_live_action dcc_live_exec".split())


def image(reply):
    meta = decode(reply)
    assert len(reply.content) == 2 and reply.content[0].type == "text" and reply.content[1].type == "image"
    assert reply.content[1].mimeType == "image/png" and "image_base64" not in meta
    raw = base64.b64decode(reply.content[1].data, validate=True)
    assert raw.startswith(images.PNG) and raw.endswith(b"\0\0\0\0IEND\xaeB\x60\x82")
    return meta, raw


class MCPWire(Installed):
    async def catalog(self, session, dcc=False):
        listed = (await session.list_tools()).tools
        mapping = {tool.name:tool for tool in listed}
        expected = READ | WRITE | (DCC if dcc else set())
        self.assertEqual(set(mapping), expected)
        self.assertEqual(len(listed), len(expected))
        for name, tool in mapping.items():
            hints = tool.annotations
            self.assertEqual(hints.readOnlyHint, name in READ | {"inspect_3d_asset","dcc_sessions"})
            self.assertEqual(hints.destructiveHint, name in WRITE | {"dcc_live_action","dcc_live_exec"})
            self.assertEqual(hints.openWorldHint, name in {"run_command","control_session","dcc_live_action","dcc_live_exec"})
            self.assertIs(tool.inputSchema["additionalProperties"], False)
            self.assertNotIn("project",tool.inputSchema["properties"])
        run_schema = mapping["run_command"].inputSchema["properties"]
        self.assertFalse(run_schema["track_artifacts"]["default"])
        self.assertEqual((run_schema["wait_seconds"]["default"], run_schema["timeout_seconds"]["default"]), (15.0,600))

    async def flow(self, sandbox):
        channel = "file_queue" if sandbox else "uds"
        file = "wire-"+str(sandbox)
        async with self.session(sandbox=sandbox) as session:
            await self.catalog(session)
            info = await call(session,"workspace_info")
            self.assertEqual(info["daemon"]["transport_available"],channel)
            self.assertEqual(info["workspaces"][0]["name"],"demo")
            created = await call(session,"write_file",path=file,content="start\n",mode="create")
            self.assertEqual(created["transport"],channel)
            read = await call(session,"read_file",path=str(self.proj/file))
            self.assertEqual(read["sha256"],sha256(b"start\n").hexdigest())
            await call(session,"edit_file",workspace="demo",path=file,edits=[dict(old_text="start",new_text="middle")])
            patch = f"*** Begin Patch\n*** Update File: {file}\n@@\n-middle\n+finish\n*** End Patch"
            update = await call(session,"apply_patch",patch=patch)
            result = await call(session,"run_command",argv=["/bin/cat",file])
            poll = await call(session,"check_session",session_id=result["session_id"])
            self.assertEqual((poll["exit_code"],poll["output"]),(0,"finish\n"))
            undone = await call(session,"rollback_change",snapshot_id=update["snapshot_id"])
            self.assertEqual(undone["rollback_of"],update["snapshot_id"])
            self.assertEqual((self.proj/file).read_text(),"middle\n")
            (self.proj/"pixel.png").write_bytes(png_bytes())
            meta, raw = image(await session.call_tool("read_file",dict(path="pixel.png")))
            self.assertEqual(meta["kind"],"image")
            self.assertEqual(raw,png_bytes())
            self.assertTrue((await call(session,"list_dir"))["entries"])
            self.assertTrue((await call(session,"find_files",pattern=file))["files"])
            self.assertTrue((await call(session,"grep_search",query="middle"))["matches"])
            made = await call(session,"manage_files",path="dir-"+file,action="mkdir")
            self.assertTrue(made["snapshot_id"])
            observation(mcp="stdio", sandbox=sandbox, transport=channel, core=14,
                        readonly=7, destructive=7, round_trip=True, image_bytes=len(raw))

    def test_01_default(self):
        asyncio.run(self.flow(None))

    def test_02_sandbox_uds(self):
        asyncio.run(self.flow(False))

    def test_03_sandbox_queue(self):
        asyncio.run(self.flow(True))

    def test_04_module_reconnect(self):
        async def check():
            async with self.session() as session:
                await self.catalog(session)
                self.cli("module","enable","dcc_3d")
                await self.catalog(session, True)
            async with self.session(sandbox=True) as enabled:
                await self.catalog(enabled, True)
                self.assertEqual((await call(enabled,"dcc_sessions"))["sessions"], [])
                self.cli("module","disable","dcc_3d")
                rejected = await enabled.call_tool("dcc_sessions",{})
                self.assertTrue(rejected.isError)
                self.assertIn("module_disabled",rejected.content[0].text)
            async with self.session() as fresh:
                await self.catalog(fresh)
            observation(catalog_reconnect=[14,20,14], disabled_existing_connection="denied")
        asyncio.run(check())

    def test_05_disconnect_persistence(self):
        async def check():
            async with self.session(sandbox=True) as session:
                r = await call(session,"run_command",argv=["/bin/sleep","60"],wait_seconds=.1,is_daemon=True)
            self.assertTrue(ipc.alive_pid(r["pid"]))
            async with self.session() as client:
                poll = await call(client,"check_session",session_id=r["session_id"])
                self.assertTrue(poll["running_in_background"])
                ended = await call(client,"control_session",session_id=r["session_id"],action="kill")
                self.assertEqual(ended["status"],"cancelled")
            self.assertFalse(ipc.alive_pid(r["pid"]))
        asyncio.run(check())

    def test_06_strict_and_errors(self):
        async def check():
            async with self.session() as s:
                for name, args in [("run_command",dict(command="true",argv=["/bin/true"])),
                                   ("run_command",dict(command="true",pty="true")),
                                   ("run_command",dict(command="true",wait_seconds=61)),
                                   ("read_file",dict(path="x",project="demo")), ("list_dir", dict(max_depth=True)),
                                   ("write_file",dict(path="extra",content="x",ignored=1)),
                                   ("edit_file",dict(path="extra",edits=[dict(old_text="a",new_text="x",extra=2)]))]:
                    r = await s.call_tool(name,args)
                    self.assertTrue(r.isError, (name,args))
                    self.assertEqual(json.loads(r.content[0].text)["error"], "invalid_arguments")
                r = await s.call_tool("read_file",dict(path=".env"))
                self.assertTrue(r.isError)
                self.assertEqual(r.structuredContent["error"],"sensitive_path_blocked")
                await call(s, "workspace_info")
            self.assertFalse((self.proj/"extra").exists())
        asyncio.run(check())

    def test_07_pdf_image_content(self):
        async def check():
            (self.proj/"two.pdf").write_bytes(pdf_bytes())
            async with self.session(sandbox=True) as session:
                text = await call(session,"read_file",path="two.pdf",pdf_start_page=2)
                self.assertIn("Second page 42",text["content"])
                meta,raw = image(await session.call_tool("read_file",dict(path="two.pdf",pdf_render_page=1)))
                self.assertEqual((meta["page"],meta["pages"]),(1,2))
                observation(pdf_over_queue=True, png_bytes=len(raw))
        asyncio.run(check())

    def test_08_heredoc_and_private_trash_through_queue(self):
        async def check():
            async with self.session(sandbox=True) as s:
                script = ("# don't drop the next command\npython3 - <<'PY'\n"
                          "# don't tokenize a Python comment\nprint(\"don't break\")\nPY")
                command = await call(s, "run_command", command=script)
                self.assertEqual((command["output"], command["exit_code"]), ("don't break\n", 0))
                made = await call(s, "write_file", path="rollback.txt", content=command["output"], mode="create")
                reply = await call(s, "rollback_change", snapshot_id=made["snapshot_id"])
                self.assertEqual(reply["trash_fallback"], "bridge_trash")
                self.assertEqual(reply["transport"], "file_queue")
                self.assertFalse((self.proj/"rollback.txt").exists())
                self.assertEqual(Path(reply["trashed_path"]).read_text(), command["output"])
                await call(s, "rollback_change", snapshot_id=reply["snapshot_id"])
                read = await call(s, "read_file", path="rollback.txt")
                self.assertEqual(read["content"], command["output"])
                observation(mcp="stdio", transport="file_queue", heredoc=True,
                            trash_fallback=reply["trash_fallback"], reverse_rollback=True)
        trash = Path(self.env["HOME"])/".Trash"
        trash.mkdir(mode=0o700, exist_ok=True)
        trash.chmod(0o500)
        try:
            asyncio.run(check())
        finally:
            trash.chmod(0o700)

    def test_10_local_build_and_fix_through_queue(self):
        """A real offline CMake build and npm test, using only MCP for source changes."""
        folder = self.proj/"small app"
        folder.mkdir()
        run("/usr/bin/git","init","-q",folder,env=self.env,cwd=self.tmp)
        async def exercise():
            async with self.session(sandbox=True) as s:
                async def command(*argv, background=False):
                    r = await call(s,"run_command",argv=list(argv),cwd=str(folder),workspace="demo",
                                   wait_seconds=0 if background else 15, timeout_seconds=60,
                                   env={"CLANG_MODULE_CACHE_PATH":str(folder/"clang-cache"),
                                        "npm_config_offline":"true","npm_config_update_notifier":"false"})
                    self.assertEqual(r["transport"],"file_queue")
                    deadline = time.monotonic()+65
                    while r["status"] == "running" and time.monotonic() < deadline:
                        await asyncio.sleep(.15)
                        r = await call(s,"check_session",session_id=r["session_id"])
                    self.assertNotEqual(r["status"],"running")
                    return r
                def filename(name):
                    return str(folder/name)
                initial = """*** Begin Patch
*** Add File: small app/CMakeLists.txt
+cmake_minimum_required(VERSION 3.16)
+project(Probe LANGUAGES CXX)
+add_executable(probe main.cpp)
*** Add File: small app/main.cpp
+int main() { return 6 * 7 == 41 ? 0 : 1; }
*** Add File: small app/package.json
+{"private":true,"scripts":{"test":"node check.js"}}
*** Add File: small app/check.js
+const {spawnSync} = require("node:child_process");
+const result = spawnSync("./build/probe");
+process.exit(result.status ?? 2);
*** End Patch"""
                added = await call(s, "apply_patch", patch=initial)
                self.assertEqual(len(added["files"]),4)
                self.assertEqual((await command("git","add","main.cpp"))["exit_code"],0)
                ver = await command("uv","--version")
                self.assertEqual(ver["exit_code"],0,ver)
                node = await command("node","--version")
                self.assertEqual(node["exit_code"],0,node)
                configure = await command("cmake","-S",".","-B","build",background=True)
                self.assertEqual(configure["exit_code"],0,configure)
                build = await command("cmake","--build","build")
                self.assertEqual(build["exit_code"],0,build)
                failed = await command("npm","--offline","test")
                self.assertEqual(failed["exit_code"],1,failed)
                before = await call(s,"read_file",path=filename("main.cpp"))
                fix = await call(s,"edit_file",path=filename("main.cpp"),expected_sha256=before["sha256"],
                                 old_text="== 41",new_text="== 42")
                diff = await call(s,"git_read",action="diff",path=str(folder),args=["--","main.cpp"])
                self.assertIn("+int main() { return 6 * 7 == 42",diff["stdout"])
                # The system Make can treat a same-second source and object as equal.
                rebuilt=await command("cmake","--build","build","--clean-first")
                self.assertEqual(rebuilt["exit_code"],0,rebuilt)
                self.assertIn("main.cpp",rebuilt["output"])
                passed = await command("npm","--offline","test",background=True)
                self.assertEqual(passed["exit_code"],0,passed)
                await call(s,"rollback_change",snapshot_id=fix["snapshot_id"])
                restored = await call(s,"read_file",path=filename("main.cpp"))
                self.assertEqual(restored["sha256"],before["sha256"])
                observation(transport="file_queue",node=node["output"].strip(),uv=ver["output"].strip(),
                            cmake=True,npm_test=[failed["exit_code"],passed["exit_code"]],restored=True)
        asyncio.run(exercise())

    def test_09_explicit_legacy_mode_is_separate(self):
        previous = self.state/"enabled"
        marker = previous.read_bytes()
        for exe in (self.bridge, self.prefix/"gemini"):
            result = subprocess.run([exe, "--legacy-v090"], cwd=self.tmp, env=self.env,
                                    capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"workspace_status",result.stdout)
        async def inspect():
            async with self.session() as current:
                await self.catalog(current)
                self.assertEqual(len((await call(current,"workspace_info"))["workspaces"]),1)
        asyncio.run(inspect())
        self.assertEqual(previous.read_bytes(),marker)
        self.assertTrue(self.cli("doctor")["ready"])

    def test_08_stdout_and_log_filter(self):
        proc = subprocess.Popen([self.prefix/"gemini"], stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,cwd=self.tmp,env=self.env,text=True)
        try:
            proc.stdin.write(json.dumps(dict(jsonrpc="2.0",id=1,method="initialize",
                params=dict(protocolVersion="2025-06-18",capabilities={},clientInfo=dict(name="local",version="1"))))+"\n")
            proc.stdin.flush()
            response = json.loads(proc.stdout.readline())
            self.assertIn("Gemini Bridge Local 1.3.0",response["result"]["instructions"])
            self.assertNotIn("prepare_project_changes",str(response))
            out, err = proc.communicate("bad-wire-secret-100\n",timeout=15)
            for line in out.splitlines():
                self.assertEqual(json.loads(line)["jsonrpc"],"2.0")
            self.assertNotIn("bad-wire-secret-100",err+(self.state/"logs/stdio.log").read_text())
            self.assertEqual(proc.returncode,0,err)
            self.assertEqual((self.state/"logs/stdio.log").stat().st_mode & 0o777,0o600)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()



    def test_11_dynamic_notification(self):
        async def exercise():
            queue=asyncio.Queue()
            async def handler(message):
                if getattr(getattr(message,"root",None),"method",None)=="notifications/tools/list_changed":
                    await queue.put(True)
            async with self.session(message_handler=handler) as s:
                await self.catalog(s)
                for enabled in (True,False):
                    self.cli("module","enable" if enabled else "disable","dcc_3d")
                    if not enabled:
                        await self.catalog(s,enabled)
                    self.assertTrue(await asyncio.wait_for(queue.get(),timeout=5))
                    await self.catalog(s,enabled)
            observation(one_connection=[14,20,14],notifications=2)
        try:
            asyncio.run(exercise())
        finally:
            self.cli("module","disable","dcc_3d")

    def test_12_activity_and_resume(self):
        async def exercise():
            async with self.session(sandbox=True) as s:
                await self.catalog(s)
                item=await call(s,"write_file",path="resumable",content="do-not-record-me",request_id="resume001")
                command=await call(s,"run_command",command="echo resumed",request_id="resume002")
                failed=await s.call_tool("read_file",dict(path=".env"))
                self.assertTrue(failed.isError)
                invalid=await s.call_tool("run_command",dict(command="echo x",wait_seconds=90))
                self.assertTrue(invalid.structuredContent["reasons"])
                current=self.cli("activity","--limit","100")
                records=current["activity"]
                self.assertNotIn("do-not-record-me",str(current))
                self.assertFalse(records[0]["ok"])
                self.assertEqual(records[0]["error"],"sensitive_path_blocked")
                self.assertGreaterEqual(records[0]["elapsed_ms"],0)
                written=next(x for x in records if x["tool"]=="write_file")
                ident=written["client_session_id"]
                self.assertTrue(ident)
                self.assertEqual(written["workspace"],"demo")
                self.assertEqual(ident,self.cli("snapshot","show",item["snapshot_id"])["client_session_id"])
                self.assertEqual(self.cli("doctor")["client_activity"]["last_tool"],"read_file")
            async with self.session() as s:
                info=await call(s,"workspace_info")
                self.assertNotEqual(info["client_activity"]["last_client_session_id"],ident)
                self.assertEqual(info["recent_sessions"][0]["session_id"],command["session_id"])
                self.assertLessEqual(len(info["recent_sessions"]),3)
                self.assertTrue((await call(s,"run_command",command="echo resumed",request_id="resume002"))["replayed"])
            observation(activity=True,client_rotation=True,cross_transport_replay=True)
        asyncio.run(exercise())



    def test_13_scope_and_failed_commands(self):
        folder=self.tmp/"extra"
        folder.mkdir()
        self.cli("workspace","add",folder,"--name","extra","--access","workspace")
        async def check():
            async with self.session() as s:
                await call(s,"write_file",path=str(folder/"file"),content="test")
                await call(s,"grep_search",path=str(folder),query="test")
                self.assertTrue((await s.call_tool("read_file",dict(path=str(folder/"missing")))).isError)
                self.assertEqual((await call(s,"run_command",cwd=str(folder),command="exit 6"))["exit_code"],6)
                rows=self.cli("activity","--limit","4")["activity"]
                self.assertEqual([r["workspace"] for r in rows],["extra"]*4)
                self.assertFalse(rows[0]["ok"])
                self.assertEqual(rows[0]["error"],"command_failed")
                missing_bin = await s.call_tool("run_command",dict(argv=["X"*150]))
                self.assertTrue(missing_bin.isError or decode(missing_bin)["status"] == "failed")
                self.assertLessEqual(len(self.cli("activity","--limit","1")["activity"][0]["target"]),120)
        try:
            asyncio.run(check())
        finally:
            self.cli("workspace","remove","extra")

    def test_15_sandbox_elevation_schema_and_ticket_flow(self):
        async def check():
            async with self.session() as s:
                listing = await s.list_tools()
                by_name = {t.name: t for t in listing.tools}
                self.assertEqual(len(by_name), 14)
                run_props = by_name["run_command"].inputSchema["properties"]
                self.assertNotIn("dangerouslyDisableSandbox", run_props)
                self.assertIn("elevation", run_props)
                self.assertIn("approval_ticket_id", run_props)
                self.assertIn("ticket_id", by_name["check_session"].inputSchema["properties"])
                blocked = await call(s, "run_command", argv=["/usr/bin/curl", "-sS", "--max-time", "5", "https://registry.npmjs.org/"])
                self.assertEqual(blocked["status"], "sandbox_blocked")
                self.assertEqual(blocked["suggested_elevation"]["target"], "pkg_js")
                # Check approval CLI list is empty before requesting.
                self.assertEqual(self.cli("approval", "list", "--pending-only")["approvals"], [])
                # Submit elevation and approve via owner CLI while MCP call waits synchronously.
                async def approve_soon():
                    for _ in range(100):
                        rows = self.cli("approval", "list", "--pending-only")["approvals"]
                        if rows:
                            self.cli("approval", "approve", rows[0]["ticket_id"], "--mode", "once")
                            return rows[0]["ticket_id"]
                        await asyncio.sleep(0.05)
                    raise AssertionError("No approval ticket appeared")
                elev_task = asyncio.create_task(call(
                    s, "run_command", command="echo mcp_elev_ok",
                    elevation={"scope_type": "preset", "target": "pkg_js", "reason": "test mcp approval"},
                ))
                tid = await approve_soon()
                elev_res = await elev_task
                self.assertEqual((elev_res["status"], elev_res["sandbox_level"], elev_res["output"].strip()),
                                 ("succeeded", "L2", "mcp_elev_ok"))
                self.assertEqual((await call(s, "check_session", ticket_id=tid))["status"], "consumed")

                # Timeout returns pending_approval well under client timeout, recoverable via check_session().
                reuse_elev = {"scope_type": "preset", "target": "pkg_js", "reason": "test mcp reuse"}
                t0 = time.monotonic()
                pending = await call(s, "run_command", command="echo mcp_reuse_ok", elevation=reuse_elev)
                elapsed = time.monotonic() - t0
                self.assertEqual(pending["status"], "pending_approval")
                self.assertLess(elapsed, 13.0)
                rtid = pending["ticket_id"]
                listed = await call(s, "check_session")
                self.assertTrue(any(row["ticket_id"] == rtid for row in listed["approvals"]))

                async def approve_delayed():
                    await asyncio.sleep(0.25)
                    await asyncio.to_thread(self.cli, "approval", "approve", rtid, "--mode", "once")

                t_poll = time.monotonic()
                poll_task = asyncio.create_task(call(s, "check_session", ticket_id=rtid, wait_seconds=5))
                await approve_delayed()
                polled = await poll_task
                self.assertLess(time.monotonic() - t_poll, 3.0)
                self.assertEqual(polled["status"], "approved")
                self.assertFalse(polled["timed_out_waiting"])

                rejected = await s.call_tool(
                    "run_command",
                    dict(command="echo mcp_reuse_ok", elevation=reuse_elev, approval_ticket_id=rtid),
                )
                self.assertTrue(rejected.isError)
                err_body = json.loads(rejected.content[0].text)
                self.assertEqual(err_body["error"], "invalid_arguments")
                self.assertIn("not both", " ".join(err_body.get("reasons", [])))

                reused = await call(s, "run_command", command="echo mcp_reuse_ok", elevation=reuse_elev)
                self.assertEqual((reused["status"], reused["sandbox_level"], reused["output"].strip()),
                                 ("succeeded", "L2", "mcp_reuse_ok"))
        asyncio.run(check())

    def test_16_remote_module_annotations_and_hot_reload(self):
        async def check():
            queue = asyncio.Queue()
            async def handler(message):
                if getattr(getattr(message, "root", None), "method", None) == "notifications/tools/list_changed":
                    await queue.put(True)
            async with self.session(message_handler=handler) as s:
                initial = {t.name for t in (await s.list_tools()).tools}
                self.assertEqual(len(initial), 14)
                self.assertNotIn("remote_exec", initial)
                self.cli("module", "enable", "remote")
                self.assertTrue(await asyncio.wait_for(queue.get(), timeout=5))
                with_rem = {t.name: t for t in (await s.list_tools()).tools}
                self.assertEqual(len(with_rem), 20)
                self.assertNotIn("remote_exec", with_rem)
                for ro in ("remote_status", "remote_list_dir", "remote_http_get"):
                    ann = with_rem[ro].annotations
                    self.assertTrue(ann.readOnlyHint)
                    self.assertFalse(ann.destructiveHint)
                    self.assertTrue(ann.idempotentHint)
                    self.assertFalse(ann.openWorldHint)
                for rw in ("remote_http_action", "remote_transfer", "remote_run_task"):
                    ann = with_rem[rw].annotations
                    self.assertFalse(ann.readOnlyHint)
                    self.assertFalse(ann.destructiveHint)
                    self.assertFalse(ann.openWorldHint)
                self.cli("module", "enable", "dcc_3d")
                self.assertTrue(await asyncio.wait_for(queue.get(), timeout=5))
                with_both = {t.name for t in (await s.list_tools()).tools}
                self.assertEqual(len(with_both), 26)
                res = await call(s, "remote_status")
                self.assertEqual(res["hosts"], [])
                self.cli("module", "disable", "remote")
                self.assertTrue(await asyncio.wait_for(queue.get(), timeout=5))
                denied = await s.call_tool("remote_status", {})
                self.assertTrue(denied.isError)
                self.assertIn("module_disabled", denied.content[0].text)
                self.cli("module", "disable", "dcc_3d")
            observation(remote_hot_reload=[14, 20, 26, 20], remote_exec_absent=True)
        try:
            asyncio.run(check())
        finally:
            self.cli("module", "disable", "remote")
            self.cli("module", "disable", "dcc_3d")


if __name__ == "__main__":
    unittest.main(verbosity=2)

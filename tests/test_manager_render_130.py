"""Exercise the signed app and render seven views using an isolated CLI installation."""
import pwd
import shlex

from acceptance_support import *
from setup_v130_upgrade import APP, BINARY, verify_app


class ManagerRender(Installed):
    discoverable = True

    def test_signed_app_startup(self):
        # Exercise the actual release entry point. The offscreen harness has a different @main.
        copy = self.tmp / APP.name
        run("/usr/bin/ditto", APP, copy)
        self.assertEqual(verify_app(copy), verify_app(APP, checksum=True))
        record = run("/usr/bin/xcrun", "dwarfdump", "--uuid", copy/BINARY).stdout
        self.assertRegex(record, r"^UUID: [a-fA-F0-9-]{36} \(arm64\)")
        self.assertNotIn("00000000-0000-0000-0000-000000000000", record)
        # Verify NSLocalNetworkUsageDescription is present in the release Info.plist.
        import plistlib
        plist = plistlib.loads((copy/"Contents/Info.plist").read_bytes())
        self.assertTrue(plist.get("NSLocalNetworkUsageDescription"))
        env = dict(self.env, CFFIXED_USER_HOME=self.env["HOME"])
        share = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/share"
        profile = ('(version 1)(allow default)(deny file-read* (literal ' +
                   json.dumps(str(share)) + '))')
        self.cli("module", "disable", "dcc_3d")
        log = self.tmp / "manager-calls"
        log.touch(mode=0o600)
        # Log only successful calls through the temporary CLI, including the activity
        # query made once the app has decoded the live daemon's doctor response.
        real = self.bridge.with_suffix(".real")
        self.bridge.rename(real)
        try:
            self.bridge.write_text('#!/bin/sh\n"$0.real" "$@" || exit $?\n'
                                   'printf "%s\\n" "$2" >> ' + shlex.quote(str(log)) + '\n')
            self.bridge.chmod(0o700)
            required = {"doctor", "workspace", "client-config", "snapshot", "activity", "session"}
            with (self.tmp/"manager-stderr").open("w+") as err:
                proc = subprocess.Popen(["/usr/bin/sandbox-exec", "-p", profile, copy/BINARY,
                                         "-ApplePersistenceIgnoreState", "YES"],
                                        env=env, cwd=self.tmp, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=err)
                try:
                    deadline = time.monotonic() + 25
                    while proc.poll() is None and time.monotonic() < deadline:
                        if required <= set(log.read_text().splitlines()):
                            break
                        time.sleep(.1)
                    calls = set(log.read_text().splitlines())
                    err.seek(0)
                    diagnostic = err.read()[-1000:]
                    self.assertIsNone(proc.poll(), diagnostic)
                    self.assertFalse(required - calls, (required - calls, diagnostic))
                    observation(signed_app_started=True, uuid=record.split()[1], cli=sorted(calls))
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
        finally:
            real.replace(self.bridge)

    def test_render(self):
        import asyncio
        async def contact():
            async with self.session() as s:
                await s.list_tools()
                await call(s, "list_dir",workspace="demo")
                await call(s, "workspace_info")
        asyncio.run(contact())
        base = ROOT/"manager-app"
        binary = self.tmp/"ManagerRenderTests"
        run("/usr/bin/xcrun","swiftc","-target","arm64-apple-macosx14.0","-module-cache-path",self.tmp/"swift",
            "-parse-as-library","-D","MANAGER_RENDER_TEST","-framework","SwiftUI","-framework","AppKit",
            *sorted((base/"Sources").glob("*.swift")),base/"Tests/ManagerRenderTests.swift","-o",binary)
        (self.proj/"pyproject.toml").touch()
        self.cli("module","enable","dcc_3d")
        self.cli("workspace","set-label","demo","临时开发项目")
        self.rpc("write_file",path="src/hello.py",content="print(6*7)\n")
        self.rpc("edit_file",path="src/hello.py",old_text="6*7",new_text="7*6")
        trash = Path(self.env["HOME"])/".Trash"
        trash.mkdir(mode=0o500)
        try:
            (self.proj/"old.txt").write_text("retired\n")
            moved = self.rpc("manage_files", action="delete", path="old.txt")
            self.assertEqual(moved["trash_fallback"], "bridge_trash")
        finally:
            trash.chmod(0o700)
        self.job(argv=["/bin/echo","Build passed"])
        self.job(command="printf 'ready\\n'; sleep 45", wait_seconds=.15, is_daemon=True, pty=True)
        # Seed a pending L2 approval ticket FIRST (before granting L3, which covers all scopes).
        import threading
        ap_done = threading.Event()
        def hold_ticket():
            try:
                self.rpc("run_command", command="npm install left-pad", elevation={
                    "scope_type": "preset", "target": "pkg_js", "reason": "安装构建依赖"
                })
            except Exception:
                pass
            finally:
                ap_done.set()
        threading.Thread(target=hold_ticket, daemon=True).start()
        until(lambda: len(self.cli("approval", "list", "--pending-only")["approvals"]) == 1)
        l3_lease = self.cli("sandbox", "grant", "demo", "--scope-type", "unsandboxed",
                            "--target", "host_unsandboxed", "--ttl-minutes", "10")
        self.cli("module", "enable", "remote")
        self.cli("remote", "keygen", "win4090")
        from gemini_bridge.remote_helpers import setup_scripts
        pair_code = setup_scripts.encode_pairing_code({
            "v": 1, "host_id": "win4090", "os_family": "windows", "port": 22,
            "host_key_sha256": "SHA256:" + "A" * 43, "addresses": ["172.20.10.5"],
        })
        self.cli("remote", "pair", pair_code, "--cidr", "172.20.10.0/28", "--display-name", "RTX 4090 Workstation")
        target = Path(os.environ.get("GB_RENDER_OUTPUT",str(self.tmp/"views")))
        target.mkdir(mode=0o700, exist_ok=True)
        try:
            result = run(binary,self.tmp/"home",target,env=self.env,cwd=self.tmp)
        finally:
            for row in self.cli("approval", "list", "--pending-only")["approvals"]:
                self.cli("approval", "deny", row["ticket_id"], "--no-lock-session")
            self.cli("sandbox", "revoke-all")
            self.cli("remote", "remove", "win4090", "--delete-keys")
            self.cli("module", "disable", "remote")
            ap_done.wait(timeout=3)
        self.assertIn("ALL PASSED (8 checks)",result.stdout)
        views=sorted(target.glob("*.png"))
        self.assertEqual(len(views),8)
        import struct
        sizes={}
        for view in views:
            raw=view.read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
            w,h=struct.unpack(">II",raw[16:24])
            self.assertGreaterEqual(w,370 if view.stem=="菜单栏" else 850)
            self.assertGreaterEqual(h,365 if view.stem=="菜单栏" else 680)
            sizes[view.stem]=[w,h]
        observation(offscreen_pixels=sizes)
        print("\n"+result.stdout.strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)

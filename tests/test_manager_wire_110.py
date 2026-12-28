"""Tier 6. Compile the shipping Swift client and run against a clean installation."""
from acceptance_support import *


class ManagerWire(Installed):
    def test_swift_cli(self):
        import asyncio
        async def contact():
            async with self.session() as s:
                await s.list_tools()
                await call(s, "list_dir",workspace="demo")
                await call(s, "workspace_info")
        asyncio.run(contact())
        base = ROOT/"manager-app"
        binary = self.tmp/"ManagerWireTests"
        run("/usr/bin/xcrun","swiftc","-target","arm64-apple-macosx14.0","-module-cache-path",self.tmp/"swift",
            "-parse-as-library",base/"Sources/ManagerCore.swift",base/"Sources/BridgeCLI.swift",
            base/"Tests/ManagerWireTests.swift","-o",binary)
        (self.proj/"pyproject.toml").touch()
        file = self.proj/"file.txt"
        file.write_text("previous")
        snap = self.rpc("write_file",path="file.txt",content="bridge")
        file.write_text("external")
        second = self.tmp/"another workspace"
        second.mkdir()
        active = self.job(command="echo visible; sleep 120",wait_seconds=.25,is_daemon=True,pty=True)
        trash = Path(self.env["HOME"])/".Trash"
        trash.mkdir(mode=0o500)
        try:
            result = run(binary,self.bridge,active["session_id"],snap["snapshot_id"],second,env=self.env,cwd=self.tmp)
        finally:
            trash.chmod(0o700)
        self.assertIn("ALL PASSED",result.stdout)
        self.assertEqual(file.read_text(),"previous")
        self.assertFalse(ipc.alive_pid(active["pid"]))
        print("\n"+result.stdout.strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)

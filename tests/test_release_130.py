"""Tier 7. Clean, network-denied archive install, actual Aqua lifecycle, deterministic release and migration."""
from hashlib import sha256
import plistlib
import stat
import zipfile

from acceptance_support import *
from setup_v130_upgrade import (APP, ZIP, BASE, DIST, NAME, LABEL, INSTALLED_APP,
                                verify_app, verified_zip)

SETUP = BASE / "setup_v130_upgrade.py"
NO_NETWORK = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"]
LOCK_HASH = "68a8a9b41220d30b9fbd983b37add4ee25be32210f1d8c42df8261ac54f1ff1b"


def fingerprint(root):
    return [(str(f.relative_to(root)), f.lstat().st_mtime_ns, f.lstat().st_mode,
             sha256(f.read_bytes()).hexdigest() if f.is_file() and not f.is_symlink() else "")
            for f in sorted(root.rglob("*"))]


class Release(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self, "release")
        self.env = isolated_env(self.tmp)
        self.home = Path(self.env["HOME"])
        self.env["UV_CACHE_DIR"] = str(self.tmp/"empty-cache")
        self.prefix = self.tmp/"install"
        self.bridge = self.prefix/"bridge"
        self.state = self.prefix/"state"
        self.work = self.tmp/"workspace"
        self.work.mkdir()

    def extract(self):
        with zipfile.ZipFile(ZIP) as archive:
            archive.extractall(self.tmp)
        self.source = self.tmp / NAME
        self.installer = self.source/"scripts/install-local.py"

    def install(self, prefix=None, check=True):
        return run(*NO_NETWORK, sys.executable, "-IB", self.installer, "--offline",
                   "--prefix", prefix or self.prefix, env=self.env, cwd=self.tmp, check=check)

    def cli(self, *args, check=True):
        return json.loads(run(self.bridge,*args,"--json",env=self.env,cwd=self.tmp,check=check).stdout)

    def legacy(self):
        root = self.home/".local/share/gemini-bridge-local-v0.9.0"
        state = root/"state"
        state.mkdir(parents=True,mode=0o700)
        (root/".local-rc").write_text("gemini-bridge-local/0.9.0/1\n")
        projects = {}
        for name in ("trusted", "reference"):
            path = self.tmp/name
            path.mkdir()
            projects[name] = dict(root=str(path), editable=name=="trusted",
                                  root_identity=[path.stat().st_dev,path.stat().st_ino])
        storage.save(state/"workspace-mode.json",dict(version="0.9.0",format=1,personal_projects=projects,
                                                      default_project="reference"))
        storage.save(state/"projects.json",dict(default=None,projects={}))
        return root

    def test_two_reproducible_packages(self):
        expected = verified_zip()
        verify_app(APP,checksum=True)
        run("/usr/bin/shasum","-a","256","-c","SHA256SUMS",cwd=DIST,env=self.env)
        for i in range(2):
            out = self.tmp/f"repeat{i}"
            run(sys.executable,"-IB",BASE/"package_130.py","--dist",out,"--app-source",APP,
                cwd=self.tmp,env=self.env)
            self.assertEqual(verified_zip(out/ZIP.name), expected)
            self.assertEqual((out/ZIP.name).read_bytes(),ZIP.read_bytes())
            self.assertEqual((out/"SHA256SUMS").read_bytes(),(DIST/"SHA256SUMS").read_bytes())
        observation(reproducible=True, builds_compared=3, zip_sha256=expected)

    def test_manifest_and_redlines(self):
        self.extract()
        manifest = self.source/"SHA256SUMS"
        count = len(manifest.read_text().splitlines())
        self.assertLessEqual(count,512)
        self.assertLessEqual(manifest.stat().st_size,131072)
        run("/usr/bin/shasum","-a","256","-c","SHA256SUMS",cwd=self.source)
        lock = self.source/"scripts/requirements-local.txt"
        self.assertEqual(sha256(lock.read_bytes()).hexdigest(), LOCK_HASH)
        self.assertEqual(lock.read_bytes(),(ROOT/"src/scripts/requirements-local.txt").read_bytes())
        self.assertIn(b"asyncssh==2.26.0", lock.read_bytes())
        self.assertTrue((self.source / "docs/RELEASE-1.3.0.md").exists())
        self.assertTrue((self.source / "offline/cache-000.bin").exists())
        skill = (self.source / "skills/gemini-bridge-local-v130/SKILL.md").read_text()
        self.assertTrue(80 <= len(skill.splitlines()) <= 160)
        from gemini_bridge.local_agent_tools import CORE, DCC, REMOTE
        for name in CORE.keys() | DCC.keys() | REMOTE.keys():
            self.assertIn(name, skill)
        for token in ("prepare_project_changes", "apply_project_change", "run_project_check", "run_project_task",
                      "dangerouslyDisableSandbox"):
            self.assertNotIn(token, skill)
        modules = self.source / "backend/gemini_bridge"
        for name in ("service.py", "owner_auth.py", "native_host.py", "desktop_ui.py"):
            self.assertFalse((modules / name).exists())
        for file in [*modules.rglob("*.py"), *(ROOT / "manager-app/Sources").glob("*.swift")]:
            data = file.read_text()
            self.assertNotIn(str(Path.home()) + "/", data)
            self.assertNotIn("trycloudflare.com", data)
            self.assertNotIn("cloudflared", data)
        observation(manifest_entries=count, manifest_bytes=manifest.stat().st_size,
                    lock_sha256=LOCK_HASH, skill_lines=len(skill.splitlines()),
                    zip_bytes=ZIP.stat().st_size)

    def test_tampered_release(self):
        self.extract()
        extra = self.source/"backend/gemini_bridge/extra.py"
        extra.write_text("pass\n")
        self.assertNotEqual(self.install(check=False).returncode,0)
        self.assertFalse(self.prefix.exists())
        extra.unlink()
        part = self.source/"offline/cache-000.bin"
        part.write_bytes(part.read_bytes()[:-1])
        self.assertNotEqual(self.install(check=False).returncode,0)
        self.assertFalse(self.prefix.exists())

    def test_offline_clean_and_state_permissions(self):
        self.extract()
        self.install()
        self.assertFalse(Path(self.env["UV_CACHE_DIR"]).exists())
        self.assertFalse(self.cli("doctor")["enabled"])
        self.assertEqual(self.cli("doctor")["version"],"1.3.0")
        self.assertEqual(self.cli("module","list")["modules"], {"core":True,"dcc_3d":False,"remote":False})
        self.assertEqual(self.cli("client-config")["gemini"],str(self.prefix/"gemini"))
        py = self.prefix/"runtime/bin/python"
        fields = json.loads(run(*NO_NETWORK,py,"-IB","-c",
            "from gemini_bridge import local_rc as r; r.check_install(); import importlib.metadata as m,json;"
            "print(json.dumps({x.metadata['Name'].lower():x.version for x in m.distributions()}))",
            cwd=self.tmp,env=self.env).stdout)
        self.assertEqual(len(fields),31)
        self.assertEqual(fields["mcp"],"1.30.0")
        self.assertEqual(fields["asyncssh"],"2.26.0")
        self.assertNotIn("pillow",fields)
        self.cli("network-env","set","NO_PROXY=localhost")
        for name in (*state_api.DIRS,*state_api.PLAIN,*state_api.DOCUMENTS,"network-env.json"):
            path = self.state/name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o700 if path.is_dir() else 0o600)
            path.chmod(0o750 if path.is_dir() else 0o640)
            try:
                self.assertEqual(self.cli("doctor",check=False)["status"],"rejected")
            finally:
                path.chmod(0o700 if path.is_dir() else 0o600)
        self.assertFalse(self.cli("doctor")["enabled"])
        self.assertNotEqual(self.install(check=False).returncode,0)
        external = self.tmp/"online"
        denied = run(*NO_NETWORK,sys.executable,"-IB",self.installer,"--online","--prefix",external,
                     env=self.env,cwd=self.tmp,check=False)
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("unrecognized arguments", denied.stderr)
        self.assertFalse(external.exists())
        observation(network="sandbox-exec deny network*", installed_distributions=len(fields),
                    private_paths_checked=1+len(state_api.DIRS+state_api.PLAIN+state_api.DOCUMENTS))

    def test_legacy_target_blocked(self):
        self.extract()
        legacy = self.legacy()
        initial = fingerprint(legacy)
        for path in (legacy, legacy/"nested",self.tmp/"gemini-bridge-local-v0.8.1"):
            self.assertNotEqual(self.install(path,check=False).returncode,0)
        self.assertEqual(fingerprint(legacy),initial)
        self.assertFalse((self.tmp/"gemini-bridge-local-v0.8.1").exists())

    def test_dry_run_and_full_synthetic_upgrade(self):
        old = self.legacy()
        previous = self.home/"Applications/Gemini Bridge Manager.app"
        previous.mkdir(parents=True)
        (previous/"untouched").write_text("original")
        before = fingerprint(self.tmp)
        args = ["--import-from-v090","--enable-dcc-3d","--workspace",f"extra={self.work}"]
        def setup(*options):
            return json.loads(run(*NO_NETWORK,sys.executable,"-IB",SETUP,*options,cwd=self.tmp,env=self.env).stdout)
        self.assertTrue(setup("--dry-run","--skip-app")["dry_run"])
        preview = setup("--dry-run",*args)
        self.assertEqual(preview["default"], "reference")
        self.assertEqual(preview["workspaces"][0]["access"],"workspace")
        self.assertEqual(preview["workspaces"][1]["access"],"read_only")
        self.assertEqual(fingerprint(self.tmp),before)
        legacy_signature, manager_signature = fingerprint(old), fingerprint(previous)
        result = setup(*args)
        self.assertTrue(result["doctor"]["enabled"])
        self.assertEqual(result["doctor"]["workspace_count"],3)
        self.assertEqual(result["doctor"]["default"],"reference")
        self.assertTrue(result["doctor"]["modules"]["dcc_3d"])
        updated = self.home/"Applications"/INSTALLED_APP
        verify_app(updated)
        self.assertEqual(fingerprint(old),legacy_signature)
        self.assertEqual(fingerprint(previous),manager_signature)
        observation(dry_run_writes=0, coexistence=True, migrated=2, old_prefix_unchanged=True,
                    previous_app_unchanged=True)

    def test_aqua_install_start_restart_stop_uninstall(self):
        self.extract()
        self.install()
        self.cli("workspace","add",self.work,"--access","workspace","--name","test")
        self.cli("enable")
        label = LABEL+".test."+uuid.uuid4().hex[:16]
        plist = self.home/"Library/LaunchAgents"/(label+".plist")
        service = f"gui/{os.getuid()}/{label}"
        def agent(action):
            try:
                return self.cli("daemon",action,"--label",label)
            except Exception:
                print((self.state/"logs/daemon.log").read_text(errors="replace")[-1800:])
                service_info = run("/bin/launchctl","print",service,check=False,env=self.env)
                print("launchctl", service_info.returncode, [x.strip() for x in service_info.stdout.splitlines()
                      if any(k in x for k in ("state =", "last exit code", "runs =", "minimum runtime", "pid ="))])
                raise
        def loaded():
            return run("/bin/launchctl","print",service,check=False,env=self.env).returncode == 0
        self.assertFalse(loaded())
        try:
            self.assertTrue(agent("install")["installed"])
            self.assertEqual(plistlib.loads(plist.read_bytes())["Label"],label)
            self.assertEqual(plist.stat().st_mode & 0o777,0o600)
            status = agent("start")
            self.assertTrue(status["aqua_session"])
            self.assertTrue(status["alive"] and loaded())
            self.assertTrue(self.cli("doctor")["ready"])
            client = ipc.DaemonClient(self.state)
            self.assertEqual(client.request("run_command",dict(command="echo aqua"))["output"],"aqua\n")
            self.assertEqual(client.request("run_command",dict(argv=["/usr/bin/printenv","HOME"]))["output"].strip(),
                             str(self.home))
            # Deny writes in the isolated HOME, never probe or alter the user's Trash.
            trash = self.home/".Trash"
            trash.mkdir(mode=0o500)
            try:
                for operation in ("manage_files", "apply_patch", "rollback_change"):
                    created = client.request("write_file", dict(path="aqua.txt", content=operation))
                    args = {"manage_files": dict(action="delete", path="aqua.txt"),
                            "apply_patch": dict(patch="*** Begin Patch\n*** Delete File: aqua.txt\n*** End Patch"),
                            "rollback_change": dict(snapshot_id=created["snapshot_id"])}
                    moved = client.request(operation, args[operation])
                    self.assertEqual(moved["trash_fallback"], "bridge_trash")
                    private_item = Path(moved["trashed_path"])
                    self.assertTrue(private_item.is_relative_to(self.state/"snapshots/trash"))
                    self.assertEqual(private_item.read_text(), operation)
                    self.assertFalse((self.work/"aqua.txt").exists())
                self.assertTrue(self.cli("doctor")["ready"])
                self.assertFalse(list(trash.iterdir()))
                observation(aqua_trash="isolated HOME mode 0500", fallback="bridge_trash",
                            operations=["manage_files","apply_patch","rollback_change"])
            finally:
                trash.chmod(0o700)
            pid = status["pid"]
            changed = agent("restart")
            self.assertTrue(changed["alive"])
            self.assertNotEqual(changed["pid"],pid)
            self.assertFalse(agent("stop")["alive"])
            until(lambda: not loaded())
            self.assertFalse(agent("uninstall")["installed"])
            self.assertFalse(plist.exists())
            self.assertFalse(ipc.socket_path(self.state).exists())
            observation(launchagent="Aqua", restarted=True, unique_test_label=True, unloaded=True)
        finally:
            if loaded():
                run("/bin/launchctl","bootout",service,env=self.env,check=False)
                until(lambda: not loaded())



    def test_v100_upgrade_aqua(self):
        old=self.home/".local/share/gemini-bridge-local-v1.0.0"
        prior=old/"state"
        prior.mkdir(parents=True,mode=0o700)
        (old/".local-rc").write_text("gemini-bridge-local/1.0.0/1\n")
        storage.save(prior/"workspace-mode.json",dict(version="1.0.0",installation="old"))
        row=dict(name="dev",root=str(self.work),access="workspace",label="开发目录",root_identity=ws.identity(self.work))
        storage.save(prior/"workspaces.json",dict(installation="old",workspaces={"dev":row},default="dev",format=1))
        before=fingerprint(old)
        cmd=[sys.executable,"-IB",SETUP,"--import-from-v100","--daemon"]
        plan=json.loads(run(*NO_NETWORK,*cmd,"--dry-run",cwd=self.tmp,env=self.env).stdout)
        self.assertEqual(plan["default"],"dev")
        self.assertTrue(plan["dry_run"] and plan["daemon"])
        prefix=Path(plan["prefix"])
        self.assertFalse(prefix.exists())
        self.assertEqual(fingerprint(old),before)
        label=LABEL+".test."+uuid.uuid4().hex[:16]
        service=f"gui/{os.getuid()}/{label}"
        def loaded():
            return run("/bin/launchctl","print",service,check=False,env=self.env).returncode==0
        self.assertFalse(loaded())
        try:
            migrated=json.loads(run(*cmd,"--daemon-label",label,cwd=self.tmp,env=self.env).stdout)
            self.assertTrue(migrated["doctor"]["ready"] and migrated["doctor"]["daemon"]["aqua_session"])
            self.assertTrue(loaded())
            doc=storage.read(prefix/"state/workspaces.json")
            self.assertTrue(row.items()<=doc["workspaces"]["dev"].items())
            self.assertEqual(doc["default"],"dev")
            self.assertEqual(fingerprint(old),before)
            self.assertEqual(ipc.DaemonClient(prefix/"state").request("run_command",
                             dict(argv=["/usr/bin/printenv","HOME"]))["output"].strip(),str(self.home))
            run(prefix/"bridge","daemon","uninstall","--label",label,cwd=self.tmp,env=self.env)
            until(lambda:not loaded())
            observation(legacy_version="1.0.0",dry_run=True,real_migration=True,isolated_aqua=True,
                        old_prefix_unchanged=True,unloaded=True)
        finally:
            if loaded():
                run("/bin/launchctl","bootout",service,env=self.env,check=False)
                until(lambda:not loaded())



    def test_invalid_v100_plan_writes_nothing(self):
        old=self.home/".local/share/gemini-bridge-local-v1.0.0/state"
        old.mkdir(parents=True,mode=0o700)
        storage.save(old/"workspace-mode.json",dict(version="1.0.0",installation="legacy"))
        source=dict(name="demo",root=str(self.work),access="workspace",root_identity=ws.identity(self.work))
        for row in [dict(source,name="bad"),dict(source,root_identity=[self.work.lstat().st_dev,self.work.lstat().st_ino])]:
            storage.save(old/"workspaces.json",dict(installation="legacy",workspaces={"demo":row},default="demo"))
            before=fingerprint(old)
            for flags in [("--dry-run",),()]:
                result=run(*NO_NETWORK,sys.executable,"-IB",SETUP,"--import-from-v100",*flags,
                           env=self.env,cwd=self.tmp,check=False)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse((self.home/".local/share"/NAME).exists())
                self.assertEqual(fingerprint(old),before)

    def test_persistent_volume_identity_survives_st_dev_change(self):
        self.extract()
        self.install()
        mode_path = self.state/"workspace-mode.json"
        doc = storage.read(mode_path)
        for key, path in (("prefix_identity", self.prefix), ("state_identity", self.state)):
            recorded = doc[key]
            self.assertIsInstance(recorded, list)
            self.assertEqual(len(recorded), 2)
            self.assertEqual(str(uuid.UUID(recorded[0])), recorded[0])
            self.assertEqual(recorded[1], path.lstat().st_ino)
        py = self.prefix/"runtime/bin/python"
        out = run(py, "-IB", "-c",
                  "from pathlib import Path\n"
                  "import json, os\n"
                  "from gemini_bridge import local_rc as rc\n"
                  "orig_lstat = Path.lstat\n"
                  "def fake_lstat(self, *a, **kw):\n"
                  "    st = orig_lstat(self, *a, **kw)\n"
                  "    vals = list(st)\n"
                  "    vals[2] = st.st_dev + 2\n"
                  "    return os.stat_result(vals)\n"
                  "Path.lstat = fake_lstat\n"
                  "print(json.dumps(dict(version=rc.install_mode()['version'])))\n",
                  cwd=self.tmp, env=self.env).stdout
        self.assertEqual(json.loads(out)["version"], "1.3.0")
        tampered = dict(doc, prefix_identity=[doc["prefix_identity"][0], doc["prefix_identity"][1] + 1])
        storage.save(mode_path, tampered)
        try:
            rejected = self.cli("doctor", check=False)
            self.assertEqual(rejected["status"], "rejected")
            self.assertEqual(rejected["error"], "installation_changed")
        finally:
            storage.save(mode_path, doc)
        self.assertEqual(self.cli("doctor")["version"], "1.3.0")

    def test_v110_upgrade_aqua(self):
        old = self.home / ".local/share/gemini-bridge-local-v1.1.0"
        prior = old / "state"
        prior.mkdir(parents=True, mode=0o700)
        (old / ".local-rc").write_text("gemini-bridge-local/1.1.0/1\n")
        storage.save(prior / "workspace-mode.json", dict(version="1.1.0", installation="old110"))
        row = dict(name="dev", root=str(self.work), access="workspace", label="开发目录",
                   root_identity=ws.identity(self.work))
        storage.save(prior / "workspaces.json", dict(installation="old110", workspaces={"dev": row},
                                                     default="dev", format=1))
        before = fingerprint(old)
        cmd = [sys.executable, "-IB", SETUP, "--import-from-v110", "--daemon"]
        plan = json.loads(run(*NO_NETWORK, *cmd, "--dry-run", cwd=self.tmp, env=self.env).stdout)
        self.assertEqual(plan["default"], "dev")
        self.assertTrue(plan["dry_run"] and plan["daemon"])
        prefix = Path(plan["prefix"])
        self.assertFalse(prefix.exists())
        self.assertEqual(fingerprint(old), before)
        label = LABEL + ".test." + uuid.uuid4().hex[:16]
        service = f"gui/{os.getuid()}/{label}"
        def loaded():
            return run("/bin/launchctl", "print", service, check=False, env=self.env).returncode == 0
        self.assertFalse(loaded())
        try:
            migrated = json.loads(run(*cmd, "--daemon-label", label, cwd=self.tmp, env=self.env).stdout)
            self.assertTrue(migrated["doctor"]["ready"] and migrated["doctor"]["daemon"]["aqua_session"])
            self.assertTrue(migrated["doctor"]["sandbox"]["seatbelt_ok"])
            self.assertTrue(loaded())
            doc = storage.read(prefix / "state/workspaces.json")
            self.assertEqual(doc["workspaces"]["dev"]["access"], "workspace")
            self.assertFalse(doc["workspaces"]["dev"]["allow_ro_exec"])
            self.assertEqual(doc["default"], "dev")
            self.assertEqual(fingerprint(old), before)
            run(prefix / "bridge", "daemon", "uninstall", "--label", label, cwd=self.tmp, env=self.env)
            until(lambda: not loaded())
            observation(legacy_version="1.1.0", dry_run=True, real_migration=True, isolated_aqua=True,
                        seatbelt_ok=True, old_prefix_unchanged=True, unloaded=True)
        finally:
            if loaded():
                run("/bin/launchctl", "bootout", service, env=self.env, check=False)
                until(lambda: not loaded())

    def test_replace_app_atomic_swap(self):
        old_app = self.home / "Applications/Gemini Bridge Manager.app"
        old_app.mkdir(parents=True)
        (old_app / "old-marker").write_text("v1.1.0")
        plan = json.loads(run(*NO_NETWORK, sys.executable, "-IB", SETUP, "--replace-app", "--dry-run",
                              cwd=self.tmp, env=self.env).stdout)
        self.assertTrue(plan["replace_app"])
        self.assertEqual(plan["manager"], str(old_app))
        result = json.loads(run(*NO_NETWORK, sys.executable, "-IB", SETUP, "--replace-app",
                                cwd=self.tmp, env=self.env).stdout)
        self.assertEqual(result["manager"], str(old_app))
        verify_app(old_app)
        from setup_v130_upgrade import app_manifest
        self.assertEqual(app_manifest(old_app), app_manifest(APP))
        self.assertFalse((old_app / "old-marker").exists())
        self.assertFalse((self.home / "Applications" / INSTALLED_APP).exists())
        observation(replace_app=True, verified=True)

    def test_v120_upgrade_aqua(self):
        old = self.home / ".local/share/gemini-bridge-local-v1.2.0"
        prior = old / "state"
        prior.mkdir(parents=True, mode=0o700)
        (old / ".local-rc").write_text("gemini-bridge-local/1.2.0/1\n")
        storage.save(prior / "workspace-mode.json", dict(version="1.2.0", installation="old120"))
        row = dict(name="dev", root=str(self.work), access="workspace", label="开发目录",
                   root_identity=ws.identity(self.work), allow_ro_exec=True,
                   sandbox_presets=["pkg_python"], allow_localhost=False)
        storage.save(prior / "workspaces.json", dict(installation="old120", workspaces={"dev": row},
                                                     default="dev", format=1))
        before = fingerprint(old)
        cmd = [sys.executable, "-IB", SETUP, "--import-from-v120", "--daemon"]
        plan = json.loads(run(*NO_NETWORK, *cmd, "--dry-run", cwd=self.tmp, env=self.env).stdout)
        self.assertEqual(plan["default"], "dev")
        prefix = Path(plan["prefix"])
        self.assertFalse(prefix.exists())
        label = LABEL + ".test." + uuid.uuid4().hex[:16]
        service = f"gui/{os.getuid()}/{label}"
        def loaded():
            return run("/bin/launchctl", "print", service, check=False, env=self.env).returncode == 0
        try:
            migrated = json.loads(run(*cmd, "--daemon-label", label, cwd=self.tmp, env=self.env).stdout)
            self.assertTrue(migrated["doctor"]["ready"] and migrated["doctor"]["daemon"]["aqua_session"])
            self.assertEqual(migrated["doctor"]["modules"], {"core": True, "dcc_3d": False, "remote": False})
            doc = storage.read(prefix / "state/workspaces.json")
            self.assertEqual(doc["workspaces"]["dev"]["sandbox_presets"], ["pkg_python"])
            self.assertFalse(doc["workspaces"]["dev"]["allow_localhost"])
            self.assertTrue(doc["workspaces"]["dev"]["allow_ro_exec"])
            self.assertEqual(fingerprint(old), before)
            run(prefix / "bridge", "daemon", "uninstall", "--label", label, cwd=self.tmp, env=self.env)
            until(lambda: not loaded())
            observation(legacy_version="1.2.0", migrated=True, presets_preserved=True, unloaded=True)
        finally:
            if loaded():
                run("/bin/launchctl", "bootout", service, env=self.env, check=False)
                until(lambda: not loaded())


if __name__ == "__main__":
    unittest.main(verbosity=2)

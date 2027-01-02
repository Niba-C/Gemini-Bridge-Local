"""Tier 1. Real native media, filesystem boundaries, search parity, Git and migration."""
import base64
from hashlib import sha256
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from acceptance_support import *
from gemini_bridge import local_agent_fs as fs, local_modules, local_snapshots, local_pdf_helper
from gemini_bridge import local_runtime as runtime, local_image_tools as images


class ReadTools(Fixture):
    def test_parent_child_and_identity(self):
        child = self.proj / "nested project"
        child.mkdir()
        (child / "file").write_text("nested")
        ws.add_workspace(self.state, child, name="nested", access="read_only")
        self.assertEqual(ws.resolve_workspace_path(self.state, child/"file").workspace, "nested")
        self.assertEqual(fs.read_file(self.state, "file", workspace="nested")["content"], "nested")
        self.assertEqual(fs.read_file(self.state, "nested project/file")["content"], "nested")
        for item in (str(child/"file"), "nested project/file"):
            with self.assertRaisesRegex(ValueError, "workspace_read_only"):
                fs.write_file(self.state, item, "no")
        child.rename(self.proj / "prev")
        child.mkdir()
        with self.assertRaisesRegex(ValueError, "workspace_root_changed"):
            ws.resolve_workspace_path(self.state, ".", workspace="nested")
        with self.assertRaisesRegex(ValueError, "workspace_root_changed"):
            fs.write_file(self.state, "nested project/new", "no")

    def test_registry_rules(self):
        for name in ("demo", ".demo", "x/y", "x\n", "1"*65):
            with self.assertRaises(ValueError):
                ws.add_workspace(self.state, self.home, name=name)
        ws.update_workspace(self.state, "remove", "demo")
        with self.assertRaisesRegex(ValueError, "workspace_required"):
            fs.list_dir(self.state)
        with self.assertRaisesRegex(ValueError, "path_outside_workspaces"):
            fs.list_dir(self.state, str(self.proj))
        self.assertEqual(local_modules.modules(self.state), {"core": True, "dcc_3d": False, "remote": False})
        with self.assertRaisesRegex(ValueError, "core_required"):
            local_modules.set_module(self.state, "core", False)
        self.assertTrue(local_modules.set_module(self.state, "dcc_3d", True)["dcc_3d"])

    def test_escape_protection_and_dangling_links(self):
        (self.proj / "out").symlink_to(self.home)
        (self.proj / "missing").symlink_to(self.home / "not-created")
        (self.proj / "here").symlink_to(self.proj)
        (self.home / "secret").write_text("no")
        os.link(self.home / "secret", self.proj / "hard")
        for path in ("../home/secret", "out/secret", "missing/test", self.home/"secret", "hard", "a\0b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                fs.write_file(self.state, path, "no")
        self.assertEqual((self.home/"secret").read_text(), "no")
        (self.proj / "safe").write_text("ok")
        self.assertEqual(fs.read_file(self.state, "here/safe")["content"], "ok")
        with self.assertRaisesRegex(ValueError, "path_outside_workspaces"):
            fs.read_file(self.state, self.home/"secret", workspace="demo")

    def test_sensitive(self):
        for path in ("~/.ssh/id_ed25519", "~/.aws/config", "~/.gnupg/keys", "~/Library/Keychains/a",
                     ".env", ".env.dev", "Browser/Login Data", "Browser/Cookies", self.state/"pause.json"):
            for func, args in ((fs.write_file, ("no",)), (fs.read_file, ())):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "sensitive_path_blocked"):
                    func(self.state, path, *args)
        with self.assertRaisesRegex(ValueError, "git_internals_protected"):
            fs.write_file(self.state, ".GIT/config", "no")

    def test_readonly_tools_and_modules(self):
        (self.proj / "readme").write_text("sample")
        ws.update_workspace(self.state, "set-access", "demo", "read_only")
        run("/usr/bin/git", "init", "-q", self.proj)
        self.assertTrue(fs.workspace_info(self.state)["workspaces"])
        self.assertTrue(fs.list_dir(self.state)["entries"])
        self.assertTrue(fs.find_files(self.state, "read")["files"])
        self.assertTrue(fs.grep_search(self.state, "sample")["matches"])
        self.assertEqual(fs.read_file(self.state, "readme")["content"], "sample")
        self.assertEqual(fs.git_read(self.state, "status")["exit_code"], 0)
        for fn, args in [(fs.write_file, ("b", "x")), (fs.edit_file, ("readme", None, "sample", "x")),
                         (fs.manage_files, ("delete", "readme"))]:
            with self.assertRaisesRegex(ValueError, "workspace_read_only"):
                fn(self.state, *args)
        self.assertFalse(local_snapshots.list_snapshots(self.state)["snapshots"])

    def test_list_prune_depth_and_glob(self):
        for name in ("node_modules", "__pycache__", "dist", "build", ".venv", "Saved", "Intermediate",
                     "DerivedDataCache", "Binaries", "Library", "Temp", "Sources", ".visible"):
            folder = self.proj / name
            folder.mkdir()
            (folder / "code.swift").write_text("x")
        (self.proj / "root.swift").touch()
        (self.proj / ".env").touch()
        self.assertEqual(len(fs.list_dir(self.state)["entries"]), 3)
        self.assertEqual(len(fs.list_dir(self.state, include_hidden=True)["entries"]), 5)
        self.assertEqual(len(fs.list_dir(self.state, max_depth=1)["entries"]), 2)
        self.assertTrue(fs.list_dir(self.state, max_entries=1)["truncated"])
        self.assertEqual([x["rel_path"] for x in fs.find_files(self.state, "**/*.swift", file_type="file")["files"]],
                         ["Sources/code.swift", "root.swift"])
        self.assertEqual(fs.find_files(self.state, "our", file_type="dir")["files"][0]["name"], "Sources")

    def test_rg_and_python(self):
        for name in ("file.txt", "ignored.txt", ".env", "a.md", "secret.json"):
            (self.proj / name).write_text("Before\nHere 42\nAfter\nHERE 300\nEnd\n")
        (self.proj/".gitignore").write_text("ignored.txt\n")
        def results():
            return fs.grep_search(self.state, r"here \d+", glob="**/*.txt", is_regex=True, context_lines=1)
        hits = results()
        self.assertEqual(hits["engine"], "rg")
        with mock.patch.object(fs.shutil, "which", return_value=None):
            fallback = results()
        self.assertEqual(fallback["engine"], "python")
        self.assertEqual(hits["matches"], fallback["matches"])
        self.assertEqual([r["line"] for r in hits["matches"]], [2, 4])
        self.assertEqual(hits["matches"][0]["before"], ["Before"])
        self.assertEqual(hits["matches"][0]["after"], ["After"])
        self.assertTrue(fs.grep_search(self.state, "here", max_results=1)["truncated"])
        self.assertEqual({r["rel_path"] for r in fs.grep_search(self.state, "HERE", case_sensitive=True)["matches"]},
                         {"file.txt", "a.md"})
        observation(rg=run(shutil.which("rg"), "--version").stdout.splitlines()[0], parity_lines=[2,4])

    def test_text_utf8_sha_binary(self):
        raw = "α\r\n中间\nend".encode()
        path = self.proj / "t"
        path.write_bytes(raw)
        result = fs.read_file(self.state, path, start_line=2, end_line=2)
        self.assertEqual(result["content"], "中间\n")
        self.assertEqual((result["start_line"], result["end_line"], result["total_lines"]), (2, 2, 3))
        self.assertEqual(result["sha256"], sha256(raw).hexdigest())
        self.assertTrue(fs.read_file(self.state, path, max_bytes=3)["truncated"])
        for raw in (b"\0data", b"\xff\xfe", b"ok\n"*120000+b"\xc2"):
            path.write_bytes(raw)
            data = fs.read_file(self.state, path)
            self.assertEqual(data["kind"], "binary")
            self.assertEqual(data["sha256"], sha256(raw).hexdigest())

    def test_native_image_resize(self):
        path = self.proj / "big.png"
        raw = images.png(2048, [os.urandom(2048*3) for _ in range(1200)])
        path.write_bytes(raw)
        result = fs.read_file(self.state, path, max_dimension=1024)
        data = base64.b64decode(result["image_base64"], validate=True)
        self.assertEqual(images.dimensions(data)[1], 1024)
        self.assertTrue(result["resized"])
        self.assertLessEqual(len(data), 5 << 20)
        self.assertEqual(fs.read_file(self.state, path, as_image=False)["kind"], "binary")
        for fmt, suffix in [("jpeg", ".jpg"), ("tiff", ".tiff"), ("heic", ".heic")]:
            new = path.with_suffix(suffix)
            images.sips("-Z", "160", "-s", "format", fmt, path, "--out", new)
            reply = fs.read_file(self.state, new)
            self.assertIn(reply["mime_type"], ["image/png", "image/jpeg"])
        observation(png_source=len(raw), png_preview=len(data), dimension=1024, sips=["jpeg","tiff","heic"])

    def test_pdfkit_native_and_cache(self):
        path = self.proj / "two.pdf"
        path.write_bytes(pdf_bytes())
        def extract(i):
            return fs.read_file(self.state, path, pdf_start_page=i, pdf_end_page=i)
        with ThreadPoolExecutor(2) as executor:
            a, b = executor.map(extract, [1,2])
        self.assertEqual(a["pages"], 2)
        self.assertEqual(a["content"].strip(), "First local page")
        self.assertEqual(b["content"].strip(), "Second page 42")
        helper = self.state / "cache/gb-pdf-helper"
        modified = helper.stat().st_mtime_ns
        page = fs.read_file(self.state, path, pdf_render_page=2, max_dimension=400)
        raw = base64.b64decode(page["image_base64"], validate=True)
        self.assertEqual(images.dimensions(raw)[:2], ("png", 400))
        self.assertEqual(helper.stat().st_mtime_ns, modified)
        self.assertEqual(helper.stat().st_mode & 0o777, 0o700)
        with self.assertRaisesRegex(ValueError, "invalid_pdf_range"):
            fs.read_file(self.state, path, pdf_render_page=8)
        state_api.validate(self.state)
        observation(pdfkit_pages=a["pages"], rendered_page=page["page"], png_bytes=len(raw), reuse=True)

    def test_encrypted_pdf(self):
        src = self.tmp/"main.swift"
        src.write_text("""import Foundation
import PDFKit
let doc = PDFDocument(url: URL(fileURLWithPath: CommandLine.arguments[1]))!
let ok = doc.write(to: URL(fileURLWithPath: CommandLine.arguments[2]),
                   withOptions: [.ownerPasswordOption: "fixture", .userPasswordOption: "read-pass"])
if !ok { exit(1) }
""")
        binary = self.tmp/"encrypt-fixture"
        plain = self.tmp/"plain.pdf"
        plain.write_bytes(pdf_bytes())
        run("/usr/bin/xcrun","swiftc","-module-cache-path",self.tmp/"modules",src,"-o",binary)
        restricted = self.proj/"locked.pdf"
        run(binary,plain,restricted)
        with self.assertRaisesRegex(ValueError,"pdf_encrypted"):
            fs.read_file(self.state,restricted)
        plain.rename(self.proj/"plain.pdf")
        self.assertEqual(fs.read_file(self.state,"plain.pdf")["pages"],2)
        observation(encrypted_pdf="rejected", pdfkit_recovery=True)

    def test_missing_compiler(self):
        with mock.patch.object(local_pdf_helper, "COMPILER", "/nonexistent/gb130-compiler"):
            with self.assertRaisesRegex(ValueError, "pdf_helper_unavailable"):
                local_pdf_helper.helper(self.state)

    def test_git_safe_argv(self):
        def git(*args):
            run("/usr/bin/git", "-c", "user.email=local@example.invalid", "-c", "user.name=Local",
                "-c", "commit.gpgsign=false", *args, cwd=self.proj)
        git("init", "-q")
        (self.proj/"main.txt").write_text("old\n")
        (self.proj/".env").write_text("private_contents\n")
        git("add", ".")
        git("commit", "-qm", "sample")
        (self.proj/"main.txt").write_text("new\n")
        (self.proj/".env").write_text("other_private_contents\n")
        for action, args in [("status", ["--short"]), ("diff", []), ("show", ["HEAD"]),
                             ("log", ["-n", "1", "--oneline"]), ("branch", []), ("blame", ["main.txt"])]:
            result = fs.git_read(self.state, action, args=args)
            self.assertEqual(result["exit_code"], 0, (action, result))
            self.assertTrue(result["stdout"].strip(), action)
            self.assertNotIn("private_contents", result["stdout"])
        self.assertTrue(fs.git_read(self.state, "diff", max_bytes=5)["truncated"])
        for value in ("--output=x", "--ext-diff", "--textconv", "-c", "--no-index", "HEAD:.env",
                      "--exec=whoami", "-D", "--delete", "-M", "--recurse-submodules"):
            with self.assertRaisesRegex(ValueError, "unsafe_git_argument"):
                fs.git_read(self.state, "diff", args=[value])
        for name in ["-d", "-D", "-m", "-f", "--copy"]:
            with self.assertRaises(ValueError):
                fs.git_read(self.state, "branch", args=[name])
        self.assertFalse((self.proj/"x").exists())

    def test_engine_depth(self):
        nested = self.proj / "a/b/c"
        nested.mkdir(parents=True)
        (nested / "deep.uproject").write_text("{}")
        (nested / "project.godot").touch()
        (nested / "file.blend").touch()
        unity = self.proj / "a/b/ProjectSettings"
        unity.mkdir()
        (unity / "ProjectVersion.txt").write_text("m_EditorVersion: 6000.1.0f1")
        (nested / "d").mkdir()
        (nested / "d/ignored.uproject").write_text("{}")
        for name in ("CMakeLists.txt", "package.json", "pyproject.toml"):
            (self.proj/name).touch()
        details = runtime.detect_project_engine(self.proj)["details"]
        self.assertEqual(set(details), {"blender","godot","unreal","unity","cmake","node","python"})
        self.assertEqual([x["path"] for x in details["unreal"]], ["a/b/c/deep.uproject"])

    def test_migration_no_writes(self):
        source = self.tmp / "legacy/state"
        source.mkdir(parents=True)
        projects = {}
        for key in ("a", "b"):
            path = self.tmp / key
            path.mkdir()
            projects[key] = dict(root=str(path), editable=key=="b",
                                 root_identity=[path.stat().st_dev,path.stat().st_ino])
        config = source/"workspace-mode.json"
        config.write_text(json.dumps(dict(personal_projects=projects, default_project="b", version="0.9.0")))
        initial = (config.stat().st_mtime_ns, config.read_bytes())
        ws.import_from_v090(self.state, source.parent)
        doc = ws.registry(self.state)
        self.assertEqual([doc["workspaces"][k]["access"] for k in ("a","b")], ["read_only","workspace"])
        self.assertEqual(doc["default"], "b")
        self.assertEqual((config.stat().st_mtime_ns, config.read_bytes()), initial)
        self.assertEqual(list(source.iterdir()), [config])



    def test_exact_templates(self):
        for file in (".env.example",".env.sample",".env.template",".env.dist",".env.schema",".ENV.EXAMPLE"):
            fs.write_file(self.state,file,"example")
            self.assertEqual(fs.read_file(self.state,file)["content"],"example")
        for name in (".env",".env.local",".env.production",".env.secret",".env.template.bak",".env.examp"):
            (self.proj/name).write_text("private")
            for fn,args in [(fs.read_file,()),(fs.write_file,("x",))]:
                with self.assertRaisesRegex(ValueError,"sensitive_path_blocked"):
                    fn(self.state,name,*args)

    def test_ignore_hidden_parity(self):
        include={"src/library/a","scripts/build/b","docs/temp/c"}
        hidden={".github/workflows/ci.yml"}
        ignored={"dist/ignored","vendor/data","ignoreme","skip"}
        for path in include|hidden|ignored|{".git/data",".ssh/data",".kube/data",".aws/data",".env","node_modules/x"}:
            target=self.proj/path
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_text("probe123")
        (self.proj/".gitignore").write_text("dist/\nvendor/\n")
        (self.proj/".ignore").write_text("ignoreme\n")
        (self.proj/".rgignore").write_text("skip\n")
        for h,i in [(False,False),(True,False),(False,True),(True,True)]:
            args=dict(include_hidden=h,include_ignored=i)
            want=include|(hidden if h else set())|(ignored if i else set())
            found={x["rel_path"] for x in fs.find_files(self.state,"*",file_type="file",**args)["files"]}
            self.assertEqual(found- {".gitignore",".ignore",".rgignore"},want)
            self.assertEqual({x["rel_path"] for x in fs.grep_search(self.state,"probe123",**args)["matches"]},want)

    def test_real_worktree(self):
        def git(*args):
            return run("/usr/bin/git","-c","user.name=Test","-c","user.email=local@example.invalid",
                       "-c","commit.gpgsign=false",*args,cwd=self.proj)
        git("init","-q")
        files=["main",".env",".env.local",".env.example",".env.sample",".env.schema",".env.dist",".env.template",".env.ex",".env.example.bad"]
        for name in files:
            (self.proj/name).write_text("base\n")
        git("add",".")
        git("commit","-qm","init")
        git("tag","v1")
        work=self.tmp/"linked"
        git("worktree","add","-q","-b","linked",str(work))
        self.assertTrue((work/".git").is_file())
        ws.add_workspace(self.state,work,name="linked")
        for name in files:
            (work/name).write_text("safe\n" if name in files[3:8] else "private_value\n")
        (work/"main").write_text("change\n")
        actions={"status":["--short"],"diff":[],"log":["--oneline"],"rev-parse":["--verify","HEAD"],
                 "ls-files":["--cached"],"tag":["--list","v*"],"stash-list":["--oneline","-n","2"]}
        for action,args in actions.items():
            res=fs.git_read(self.state,action,workspace="linked",args=args)
            self.assertEqual(res["exit_code"],0,(action,res))
            self.assertNotIn("private_value",res["stdout"])
            if action in ("status","diff","ls-files"):
                for name in files[3:8]:
                    self.assertIn(name,res["stdout"])
                self.assertNotIn(".env.local",res["stdout"])
            if action=="tag":
                self.assertEqual(res["stdout"].strip(),"v1")
        for action,arg in [("tag","-d"),("tag","-a"),("ls-files","--stage"),("rev-parse","--local-env-vars"),("stash-list","clear")]:
            with self.assertRaisesRegex(ValueError,"unsafe_git_argument"):
                fs.git_read(self.state,action,args=[arg],workspace="linked")
        self.assertEqual(git("tag","--list").stdout.strip(),"v1")
        (work/".git").write_text("gitdir: "+str(self.home/".ssh")+"\n")
        with self.assertRaisesRegex(ValueError,"git_repository_required"):
            fs.git_read(self.state,"status",workspace="linked")
        observation(real_git_worktree=True,actions=list(actions))

    def test_permissions_and_ttl(self):
        from gemini_bridge.local_sessions import Sessions
        pool=Sessions(self.state,threading.Event())
        ws.update_workspace(self.state,"set-access","demo","read_write")
        fs.write_file(self.state,"example","a")
        local_snapshots.rollback(self.state)
        self.assertFalse((self.proj/"example").exists())
        with self.assertRaisesRegex(ValueError,"workspace_exec_disabled"):
            pool.run_command(command="true")
        for ttl in (0,10081):
            with self.assertRaisesRegex(ValueError,"invalid_ttl"):
                ws.update_workspace(self.state,"set-access","demo","workspace",ttl_minutes=ttl)
        with self.assertRaisesRegex(ValueError,"invalid_revert_access"):
            ws.update_workspace(self.state,"set-access","demo","workspace",ttl_minutes=2,revert_access="workspace")
        ws.update_workspace(self.state,"set-access","demo","workspace",ttl_minutes=1,revert_access="read_write")
        with mock.patch.object(ws.time,"time",return_value=time.time()+61):
            with self.assertRaisesRegex(ValueError,"workspace_exec_disabled"):
                pool.run_command(command="true")
        row=storage.read(self.state/"workspaces.json")["workspaces"]["demo"]
        self.assertEqual(row["access"],"read_write")
        self.assertIsNone(row["expires_at"])
        ws.update_workspace(self.state,"set-access","demo","read_write",ttl_minutes=1)
        with mock.patch.object(ws.time,"time",return_value=time.time()+61):
            with self.assertRaisesRegex(ValueError,"workspace_read_only"):
                fs.write_file(self.state,"blocked","no")
            self.assertEqual(ws.list_workspaces(self.state)["workspaces"][0]["access"],"read_only")
        self.assertFalse((self.proj/"blocked").exists())

    def test_rebind_label(self):
        path=self.tmp/"项目笔记"
        path.mkdir()
        row=ws.add_workspace(self.state,path)
        self.assertEqual(row["label"],path.name)
        name=row["name"]
        ws.update_workspace(self.state,"set-label",name,label="学习资料")
        with self.assertRaisesRegex(ValueError,"invalid_label"):
            ws.update_workspace(self.state,"set-label",name,label="\n")
        moved=path.rename(self.tmp/"新目录")
        with self.assertRaisesRegex(ValueError,"workspace_root_changed"):
            ws.resolve_workspace_path(self.state,".",workspace=name)
        ws.update_workspace(self.state,"rebind",name,new_path=moved)
        now=ws.registry(self.state)["workspaces"][name]
        self.assertEqual((now["root"],now["generation"],now["label"]),(str(moved),row["generation"],"学习资料"))
        with self.assertRaisesRegex(ValueError,"workspace_root_exists"):
            ws.update_workspace(self.state,"rebind",name,new_path=self.proj)

    def test_env_facts(self):
        run("/usr/bin/git","init","-q",self.proj)
        for name in ("uv.lock","pnpm-lock.yaml","bun.lock","Cargo.toml","Package.swift","CMakePresets.json"):
            (self.proj/name).touch()
        (self.proj/".venv/bin").mkdir(parents=True)
        (self.proj/".venv/bin/python").touch()
        (self.proj/"package.json").write_text('{"scripts":{"unit":"never_run","build":"never_run"}}')
        env=fs.workspace_info(self.state)["environment"]
        self.assertEqual(set(env["package_managers"]),{"uv.lock","pnpm-lock.yaml","bun.lock"})
        self.assertEqual(env["npm_scripts"],["unit","build"])
        self.assertNotIn("never_run",str(env))
        self.assertIn("Cargo.toml",env["manifests"])
        self.assertEqual(env["python_envs"][0]["interpreter"],".venv/bin/python")
        self.assertEqual(env["git"]["dirty_count"],8)

    def test_migrate_v100(self):
        src=self.tmp/"old/state"
        src.mkdir(parents=True)
        other=self.tmp/"中文"
        other.mkdir()
        row=dict(name="test",access="workspace",label="工作",root=str(other),root_identity=ws.identity(other))
        storage.save(src/"workspace-mode.json",dict(version="1.0.0",installation="a"))
        storage.save(src/"workspaces.json",dict(default="test",workspaces={"test":row},installation="a"))
        before={p:(p.read_bytes(),p.stat().st_mtime_ns) for p in src.iterdir()}
        self.assertEqual(ws.import_from_v100(self.state,src.parent)["default"],"test")
        self.assertEqual({p:(p.read_bytes(),p.stat().st_mtime_ns) for p in src.iterdir()},before)
        self.assertTrue(row.items()<=ws.registry(self.state)["workspaces"]["test"].items())



    def test_nested_ignore_priority(self):
        folder=self.proj/"sub"
        folder.mkdir()
        (self.proj/".gitignore").write_text("*.log\n")
        (folder/".gitignore").write_text("!x.log\n")
        for filename in ("x.log","y.log"):
            (folder/filename).write_text("match\n")
        for root in (".","sub"):
            self.assertEqual([e["rel_path"] for e in fs.find_files(self.state,"*.log",path=root)["files"]],["sub/x.log"])
            self.assertEqual([e["rel_path"] for e in fs.grep_search(self.state,"match",path=root)["matches"]],["sub/x.log"])
        self.assertEqual(fs.grep_search(self.state,"match",path="sub/y.log")["matches"],[])



    def test_stash_sensitive_and_filter_policy(self):
        def git(*args):
            return run("/usr/bin/git","-c","user.name=Test","-c","user.email=local@example.invalid",
                       "-c","commit.gpgsign=false",*args,cwd=self.proj)
        git("init","-q")
        for name in ("main",".env.production",".env"):
            (self.proj/name).write_text("old\n")
        git("add",".")
        git("commit","-qm","init")
        for name in ("main",".env.production",".env"):
            (self.proj/name).write_text("new\n")
        git("stash","push","-qm","local")
        for flag in ("--stat","--name-only"):
            result=fs.git_read(self.state,"stash-list",args=[flag])
            self.assertEqual(result["exit_code"],0,result)
            self.assertIn("main",result["stdout"])
            self.assertNotIn(".env",result["stdout"])
        ws.update_workspace(self.state,"set-access","demo","read_only")
        with mock.patch.object(runtime,"safe_git_config",return_value=False),mock.patch.object(fs.subprocess,"run") as calls:
            with self.assertRaisesRegex(ValueError,"git_filter_disabled"):
                fs.git_read(self.state,"status")
            calls.assert_not_called()

    def test_apfs_reboot_identity_and_legacy_dev_migration(self):
        ident = ws.identity(self.proj)
        vol, ino_str = ident.split(":", 1)
        self.assertEqual(str(uuid.UUID(vol)), vol)
        st = self.proj.lstat()
        self.assertEqual(int(ino_str), st.st_ino)
        # v1.0.0 migration accepts pre-reboot numeric st_dev:st_ino with same major class + inode
        v100_ok = self.tmp/"v100-reboot-ok"
        (v100_ok/"state").mkdir(parents=True)
        target_ok = self.tmp/"ws-v100-ok"
        target_ok.mkdir()
        target_ok_st = target_ok.lstat()
        storage.save(v100_ok/"state/workspace-mode.json", dict(version="1.0.0", installation="i1"))
        storage.save(v100_ok/"state/workspaces.json", dict(
            default="mig100", installation="i1",
            workspaces={"mig100": dict(name="mig100", access="workspace", label="迁移",
                                       root=str(target_ok), root_identity=f"{target_ok_st.st_dev - 2}:{target_ok_st.st_ino}")}))
        ws.import_from_v100(self.state, v100_ok)
        migrated = ws.registry(self.state)["workspaces"]["mig100"]
        self.assertEqual(migrated["root_identity"], ws.identity(target_ok))
        # Reject wrong inode or different major device class
        ws_bad = self.tmp/"ws-bad"
        ws_bad.mkdir()
        ws_bad_st = ws_bad.lstat()
        for bad_ident in (f"{ws_bad_st.st_dev}:{ws_bad_st.st_ino + 1}",
                          f"{ws_bad_st.st_dev ^ (1 << 24)}:{ws_bad_st.st_ino}"):
            v100_bad = self.tmp/"v100-bad"
            (v100_bad/"state").mkdir(parents=True, exist_ok=True)
            storage.save(v100_bad/"state/workspace-mode.json", dict(version="1.0.0", installation="i2"))
            storage.save(v100_bad/"state/workspaces.json", dict(
                default="bad100", installation="i2",
                workspaces={"bad100": dict(name="bad100", access="read_only",
                                           root=str(ws_bad), root_identity=bad_ident)}))
            with self.assertRaisesRegex(ValueError, "workspace_root_changed"):
                ws.import_from_v100(self.state, v100_bad)
        # v0.9.0 migration accepts pre-reboot [st_dev - 2, st_ino] and rejects wrong inode
        v090_ok = self.tmp/"v090-reboot-ok"
        (v090_ok/"state").mkdir(parents=True)
        target_090 = self.tmp/"ws-v090-ok"
        target_090.mkdir()
        target_090_st = target_090.lstat()
        storage.save(v090_ok/"state/workspace-mode.json", dict(
            version="0.9.0", default_project="mig090",
            personal_projects={"mig090": dict(root=str(target_090), editable=True,
                                              root_identity=[target_090_st.st_dev - 2, target_090_st.st_ino])}))
        ws.import_from_v090(self.state, v090_ok)
        self.assertEqual(ws.registry(self.state)["workspaces"]["mig090"]["root_identity"], ws.identity(target_090))
        v090_bad = self.tmp/"v090-reboot-bad"
        (v090_bad/"state").mkdir(parents=True)
        target_090_bad = self.tmp/"ws-v090-bad"
        target_090_bad.mkdir()
        target_090_bad_st = target_090_bad.lstat()
        storage.save(v090_bad/"state/workspace-mode.json", dict(
            version="0.9.0", default_project="bad090",
            personal_projects={"bad090": dict(root=str(target_090_bad), editable=False,
                                              root_identity=[target_090_bad_st.st_dev, target_090_bad_st.st_ino + 1])}))
        with self.assertRaisesRegex(ValueError, "workspace_root_changed"):
            ws.import_from_v090(self.state, v090_bad)

    def test_git_254_hook_and_config_count_hardening(self):
        repo = self.proj / "git254"
        repo.mkdir()
        run("git", "init", cwd=repo, env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull))
        cmd, env = runtime.git_command(repo)
        self.assertGreaterEqual(int(env["GIT_CONFIG_COUNT"]), 10)
        cfg = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"]
               for i in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual(cfg["core.fsmonitor"], "false")
        self.assertEqual(cfg["core.hooksPath"], "/dev/null")
        self.assertEqual(cfg["core.sshCommand"], "/usr/bin/false")
        self.assertEqual(cfg["core.pager"], "cat")
        self.assertEqual(cfg["diff.external"], "")
        self.assertEqual(cfg["protocol.file.allow"], "never")
        self.assertTrue(runtime.safe_git_config(cmd, env, repo))
        # Git 2.54+ hook.*.command must fail closed.
        run("git", "config", "hook.evil.command", "/bin/echo pwn", cwd=repo)
        self.assertFalse(runtime.safe_git_config(cmd, env, repo))
        with self.assertRaisesRegex(ValueError, "git_filter_disabled"):
            fs.git_read(self.state, "status", path=repo)

    def test_git_external_separate_git_dir_rejected(self):
        ext_git = self.tmp / "external-gitdir"
        ext_git.mkdir()
        (ext_git / "HEAD").write_text("ref: refs/heads/main\n")
        fake_repo = self.proj / "sep-repo"
        fake_repo.mkdir()
        (fake_repo / ".git").write_text(f"gitdir: {ext_git}\n")
        self.assertIsNone(runtime.checked_gitdir(fake_repo, workspace_root=self.proj))
        # Real worktree with back-pointer + commondir should still be accepted.
        main_repo = self.proj / "main-repo"
        main_repo.mkdir()
        git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME="t",
                       GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
        run("git", "init", cwd=main_repo, env=git_env)
        (main_repo / "a.txt").write_text("hi\n")
        run("git", "add", "a.txt", cwd=main_repo, env=git_env)
        run("git", "commit", "-m", "init", cwd=main_repo, env=git_env)
        wt_path = self.tmp / "linked-wt"
        run("git", "worktree", "add", "-b", "wt", str(wt_path), cwd=main_repo, env=git_env)
        self.assertIsNotNone(runtime.checked_gitdir(wt_path, workspace_root=wt_path))

    def test_import_v110_and_sandbox_workspace_settings(self):
        v110 = self.tmp / "v110"
        (v110 / "state").mkdir(parents=True)
        target = self.tmp / "ws-v110"
        target.mkdir()
        storage.save(v110 / "state/workspace-mode.json", dict(version="1.1.0", installation="inst110"))
        storage.save(v110 / "state/workspaces.json", dict(
            format=1, installation="inst110", default="proj110",
            workspaces={"proj110": dict(name="proj110", root=str(target), access="workspace",
                                         label="旧版项目", root_identity=ws.identity(target))},
        ))
        res = ws.import_from_v110(self.state, v110)
        self.assertEqual(res["imported"], ["proj110"])
        self.assertEqual(res["default"], "proj110")
        row = ws.registry(self.state)["workspaces"]["proj110"]
        self.assertFalse(row["allow_ro_exec"])
        self.assertEqual(row["sandbox_presets"], [])
        self.assertTrue(row["allow_localhost"])
        ws.update_workspace(self.state, "set-ro-exec", "proj110", allow_ro_exec=True)
        ws.update_workspace(self.state, "set-sandbox", "proj110", sandbox_presets=["pkg_python", "metal_gpu"],
                            allow_localhost=False)
        row2 = ws.registry(self.state)["workspaces"]["proj110"]
        self.assertTrue(row2["allow_ro_exec"])
        self.assertEqual(row2["sandbox_presets"], ["pkg_python", "metal_gpu"])
        self.assertFalse(row2["allow_localhost"])
        with self.assertRaisesRegex(ValueError, "invalid_sandbox_preset"):
            ws.update_workspace(self.state, "set-sandbox", "proj110", sandbox_presets=["bogus"])

    def test_import_v110_downgrades_temporary_grant_and_submodule_backpointer(self):
        v110 = self.tmp / "v110-temp"
        (v110 / "state").mkdir(parents=True)
        target = self.tmp / "ws-temp"
        target.mkdir()
        storage.save(v110 / "state/workspace-mode.json", dict(version="1.1.0", installation="inst110t"))
        storage.save(v110 / "state/workspaces.json", dict(
            format=1, installation="inst110t", default="tempws",
            workspaces={"tempws": dict(name="tempws", root=str(target), access="workspace",
                                       expires_at=time.time() - 60, revert_access="read_only",
                                       root_identity=ws.identity(target))},
        ))
        ws.import_from_v110(self.state, v110)
        row = ws.registry(self.state)["workspaces"]["tempws"]
        self.assertEqual(row["access"], "read_only")
        # Spoofed external .git/modules/sub without matching core.worktree must be rejected.
        ext_mod = self.tmp / "other/.git/modules/sub"
        ext_mod.mkdir(parents=True)
        (ext_mod / "HEAD").write_text("ref: refs/heads/main\n")
        (ext_mod / "config").write_text("[core]\n\tworktree = /tmp/somewhere-else\n")
        ws_repo = self.tmp / "spoof-repo"
        ws_repo.mkdir()
        (ws_repo / ".git").write_text(f"gitdir: {ext_mod}\n")
        self.assertIsNone(runtime.checked_gitdir(ws_repo, workspace_root=ws_repo))


if __name__ == "__main__":
    unittest.main(verbosity=2)

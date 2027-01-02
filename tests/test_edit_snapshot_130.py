"""Tier 2. No changes outside a synthetic workspace and its independent Trash."""
from concurrent.futures import ThreadPoolExecutor
import errno
from hashlib import sha256
from unittest import mock

from acceptance_support import *
from gemini_bridge import local_agent_fs as fs, local_snapshots as sn
from gemini_bridge.local_agent_patch import apply_patch


class Edits(Fixture):
    def setUp(self):
        super().setUp()
        self.a = self.proj / "a.txt"
        self.a.write_text("one\ntwo\ntwo\n")
        self.a.chmod(0o751)

    def records(self):
        return list((self.state/"snapshots/records").glob("*.json"))

    def blobs(self):
        return list((self.state/"snapshots/blobs").glob("*/*"))

    def test_atomic_edits(self):
        start = self.a.read_bytes()
        for old, error in [("two", "edit_not_unique"), ("absent", "edit_target_not_found")]:
            with self.assertRaisesRegex(ValueError, error):
                fs.edit_file(self.state, self.a, old_text=old, new_text="abc")
        with self.assertRaisesRegex(ValueError, "sha256_mismatch"):
            fs.edit_file(self.state, self.a, old_text="one", new_text="abc", expected_sha256="0"*64)
        with self.assertRaisesRegex(ValueError, "edit_target_not_found"):
            fs.edit_file(self.state, self.a, edits=[dict(old_text="one",new_text="abc"),
                                                    dict(old_text="absent",new_text="X")])
        self.assertEqual(self.a.read_bytes(), start)
        self.assertEqual(self.records(), [])
        r = fs.edit_file(self.state, "a.txt", old_text="one", new_text="1", expected_sha256=sha256(start).hexdigest())
        self.assertIn("+1", r["diff"])
        self.assertEqual(self.a.stat().st_mode & 0o777, 0o751)
        fs.edit_file(self.state, "a.txt", edits=[dict(old_text="1",new_text="first"),
                                                 dict(old_text="two",new_text="2",replace_all=True)])
        self.assertEqual(self.a.read_text(), "first\n2\n2\n")
        fs.edit_file(self.state, "a.txt", old_text="2", new_text="!", replace_all=True)
        self.assertEqual(self.a.read_text(), "first\n!\n!\n")

    def test_overlapping_matches_require_disambiguation(self):
        self.a.write_text("aaa")
        with self.assertRaisesRegex(ValueError, "edit_not_unique"):
            fs.edit_file(self.state,"a.txt",old_text="aa",new_text="b")
        self.assertEqual(self.a.read_text(),"aaa")
        self.assertFalse(self.records())

    def test_nested_workspace_root_protected(self):
        nested = self.proj/"parent/other"
        nested.mkdir(parents=True)
        (nested/"keep").write_text("present")
        ws.add_workspace(self.state,nested,name="other",access="workspace")
        for path in ("parent/other", "parent", str(nested)):
            with self.assertRaisesRegex(ValueError,"protected_workspace_root"):
                fs.manage_files(self.state,"delete",path)
        self.assertEqual((nested/"keep").read_text(),"present")
        self.assertFalse(self.records())

    def test_modes_and_undo_created(self):
        path = self.proj / "deep/sub/file.txt"
        first = fs.write_file(self.state, "deep/sub/file.txt", "你好", mode="create")
        self.assertEqual(first["bytes_written"], 6)
        with self.assertRaisesRegex(ValueError, "file_already_exists"):
            fs.write_file(self.state, path, "oops", mode="create")
        fs.write_file(self.state, path, "!", mode="append")
        self.assertEqual(path.read_text(), "你好!")
        fs.write_file(self.state, path, "new")
        sn.rollback(self.state)
        self.assertEqual(path.read_text(), "你好!")
        with self.assertRaisesRegex(ValueError, "rollback_conflict"):
            sn.rollback(self.state, first["snapshot_id"])
        rev = sn.rollback(self.state, first["snapshot_id"], force=True)
        self.assertFalse(path.exists())
        self.assertTrue(Path(rev["trashed_path"]).exists())
        sn.rollback(self.state, rev["snapshot_id"])
        self.assertEqual(path.read_text(), "你好!")

    def test_patch_codex(self):
        (self.proj/"old").write_text("retire")
        result = apply_patch(self.state, """*** Begin Patch
*** Add File: src/added
+hello
*** Update File: a.txt
*** Move to: b.txt
@@
 one
-two
+second
 two
*** Delete File: old
*** End Patch""")
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(len(result["files"]), 3)
        self.assertFalse(self.a.exists())
        self.assertEqual((self.proj/"b.txt").read_text(), "one\nsecond\ntwo\n")
        self.assertFalse((self.proj/"old").exists())
        self.assertEqual((self.proj/"src/added").read_text(), "hello\n")
        reverse = sn.rollback(self.state)
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")
        self.assertEqual(self.a.stat().st_mode & 0o777, 0o751)
        self.assertFalse((self.proj/"b.txt").exists())
        self.assertFalse((self.proj/"src/added").exists())
        self.assertEqual((self.proj/"old").read_text(), "retire")
        self.assertEqual(reverse["rollback_of"], result["snapshot_id"])

    def test_unified_add_delete_update_move(self):
        (self.proj/"gone").write_text("end\n")
        (self.proj/"x").write_text("1\n")
        reply = apply_patch(self.state, """--- a/a.txt
+++ b/a.txt
@@ -2,2 +2,2 @@
 two
-two
+3
--- /dev/null
+++ b/sub/new
@@ -0,0 +1 @@
+new
\\ No newline at end of file
--- a/gone
+++ /dev/null
@@ -1 +0,0 @@
-end
--- a/x
+++ b/y
@@ -1 +1 @@
-1
+2
""")
        self.assertEqual([f["action"] for f in reply["files"]], ["update","add","delete","move"])
        self.assertEqual(self.a.read_text(), "one\ntwo\n3\n")
        self.assertEqual((self.proj/"sub/new").read_bytes(), b"new")
        self.assertFalse((self.proj/"gone").exists())
        self.assertEqual((self.proj/"y").read_text(), "2\n")
        self.assertFalse((self.proj/"x").exists())
        sn.rollback(self.state)
        self.assertTrue((self.proj/"gone").exists())
        self.assertEqual((self.proj/"x").read_text(), "1\n")
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")

    def test_bad_second_hunk_zero_writes(self):
        b = self.proj/"b.txt"
        b.write_text("original\n")
        for patch_text in ["""*** Begin Patch
*** Update File: a.txt
@@
-one
+ok
*** Update File: b.txt
@@
-does not match
+wrong
*** End Patch""", """--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-one
+ok
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-wrong
+other
""", """*** Begin Patch
*** Add File: new/some
+ok
*** Add File: .env
+no
*** End Patch"""]:
            with self.assertRaises(ValueError):
                apply_patch(self.state, patch_text)
            self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")
            self.assertEqual(b.read_text(), "original\n")
            self.assertFalse((self.proj/"new").exists())
            self.assertEqual(self.records()+self.blobs(), [])

    def test_commit_failure_compensated(self):
        b = self.proj/"b"
        b.write_text("B\n")
        real = sn._write
        def fail_second(target, *args):
            if target.path == b:
                raise OSError("simulated IO")
            return real(target, *args)
        with mock.patch.object(sn, "_write", side_effect=fail_second):
            with self.assertRaises(OSError):
                apply_patch(self.state, """*** Begin Patch
*** Update File: a.txt
@@
-one
+1
*** Update File: b
@@
-B
+C
*** End Patch""")
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")
        self.assertEqual(b.read_text(), "B\n")
        self.assertEqual(self.records()+self.blobs(), [])

    def test_manage_and_trash(self):
        fs.manage_files(self.state, "mkdir", "sub")
        fs.manage_files(self.state, "copy", "a.txt", "sub/f")
        with self.assertRaisesRegex(ValueError, "destination_exists"):
            fs.manage_files(self.state, "move", "a.txt", "sub/f")
        result = fs.manage_files(self.state, "move", "a.txt", "sub/g")
        self.assertFalse(self.a.exists())
        self.assertEqual(sn.show(self.state,result["snapshot_id"])["entries"][0]["action"], "moved")
        rev = sn.rollback(self.state)
        self.assertTrue(self.a.exists())
        self.assertFalse((self.proj/"sub/g").exists())
        info = fs.manage_files(self.state, "delete", "a.txt")
        trash = Path(info["trashed_path"])
        self.assertTrue(trash.is_relative_to(self.home/".Trash"))
        self.assertEqual(trash.read_text(), "one\ntwo\ntwo\n")
        self.assertFalse(self.a.exists())
        sn.rollback(self.state)
        self.assertEqual(self.a.read_bytes(), trash.read_bytes())
        self.assertEqual(self.a.stat().st_mode & 0o777, 0o751)
        self.assertTrue(rev["snapshot_id"])
        self.assertNotIn("trash_fallback", info)

    def deny_trash(self, error=None):
        original = os.rename
        def restricted(src, dst, **kwargs):
            if Path(dst).parent == self.home/".Trash":
                raise error or PermissionError(errno.EPERM, "synthetic Trash denial")
            return original(src, dst, **kwargs)
        return mock.patch.object(sn.os, "rename", side_effect=restricted)

    def private_item(self, result):
        item = Path(result["trashed_path"])
        self.assertEqual(result["trash_fallback"], "bridge_trash")
        self.assertEqual(item.parent, self.state/"snapshots/trash"/result["snapshot_id"])
        for folder in (item.parent, item.parent.parent):
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        entry = next(e for e in sn.show(self.state, result["snapshot_id"])["entries"]
                     if e.get("trashed_path") == str(item))
        self.assertEqual(entry["trash_fallback"], "bridge_trash")
        state_api.validate(self.state)
        return item

    def test_permission_denied_delete_and_patch(self):
        for method in ("manage_files", "apply_patch"):
            with self.subTest(method=method), self.deny_trash():
                before, inode = self.a.read_bytes(), self.a.stat().st_ino
                if method == "manage_files":
                    reply = fs.manage_files(self.state, "delete", "a.txt")
                else:
                    reply = apply_patch(self.state, "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch")
                self.assertFalse(self.a.exists())
                item = self.private_item(reply)
                self.assertEqual((item.read_bytes(), item.stat().st_ino), (before, inode))
                sn.rollback(self.state, reply["snapshot_id"])
                self.assertEqual((self.a.read_bytes(), self.a.stat().st_mode & 0o777), (before, 0o751))
        observation(trash_fallback="bridge_trash", simulated_errno=errno.EPERM,
                    deleted_by=["manage_files", "apply_patch"], original_inode_preserved=True)

    def test_seatbelt_denies_trash_metadata(self):
        trash = self.home/".Trash"
        trash.mkdir(mode=0o700)
        profile = "(version 1)(allow default)(deny file-read* file-write* (subpath " + json.dumps(str(trash)) + "))"
        probe = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from gemini_bridge.local_agent_fs import manage_files
try:
    (Path.home()/".Trash").lstat()
except PermissionError as exc:
    denied = exc.errno
else:
    raise AssertionError("expected a real system denial")
print(json.dumps(dict(errno=denied, result=manage_files(Path(sys.argv[2]),"delete","a.txt"))))
"""
        result = json.loads(run("/usr/bin/sandbox-exec", "-p", profile, sys.executable, "-IB", "-c",
                                probe, SOURCE/"backend", self.state, cwd=self.tmp).stdout)
        self.assertIn(result["errno"], (errno.EPERM, errno.EACCES))
        self.assertEqual(self.private_item(result["result"]).read_text(), "one\ntwo\ntwo\n")
        self.assertFalse(list(trash.iterdir()))
        observation(seatbelt_trash_stat_errno=result["errno"], fallback="bridge_trash")

    def test_permission_denied_rollback_creation(self):
        result = fs.write_file(self.state, "created", "new", mode="create")
        with self.deny_trash(PermissionError("denied without errno")):
            reverse = sn.rollback(self.state, result["snapshot_id"])
        self.assertFalse((self.proj/"created").exists())
        self.assertEqual(self.private_item(reverse).read_text(), "new")
        sn.rollback(self.state, reverse["snapshot_id"])
        self.assertEqual((self.proj/"created").read_text(), "new")

    def test_permission_denied_compensates_original(self):
        inode, before = self.a.stat().st_ino, self.a.read_bytes()
        def fail_write(*args):
            self.assertFalse(self.a.exists())
            self.assertTrue(list((self.state/"snapshots/trash").glob("*/*-a.txt")))
            raise OSError("simulated second write failure")
        with self.deny_trash(), mock.patch.object(sn, "_write", side_effect=fail_write):
            with self.assertRaisesRegex(OSError, "second write failure"):
                apply_patch(self.state, "*** Begin Patch\n*** Delete File: a.txt\n*** Add File: b\n+value\n*** End Patch")
        self.assertEqual((self.a.read_bytes(), self.a.stat().st_ino, self.a.stat().st_mode & 0o777),
                         (before, inode, 0o751))
        self.assertFalse((self.proj/"b").exists())
        self.assertFalse(list((self.state/"snapshots/trash").iterdir()))
        self.assertFalse(self.records()+self.blobs())

    def test_fallback_errno_and_second_failure(self):
        for err in (errno.EACCES, errno.EXDEV):
            with self.deny_trash(OSError(err, "simulated system Trash failure")):
                result = fs.manage_files(self.state, "delete", "a.txt")
            self.assertTrue(self.private_item(result).exists())
            sn.rollback(self.state)
        with mock.patch.object(sn.os, "rename", side_effect=OSError(errno.EXDEV, "both volumes")):
            with self.assertRaisesRegex(ValueError, "trash_unavailable"):
                fs.manage_files(self.state, "delete", "a.txt")
        with self.deny_trash(OSError(errno.EIO, "unexpected IO")):
            with self.assertRaisesRegex(OSError, "unexpected IO"):
                fs.manage_files(self.state, "delete", "a.txt")
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")

    def test_private_trash_directory_quota_and_age(self):
        folder = self.proj/"sub"
        folder.mkdir(mode=0o755)
        (folder/"x").write_text("xyz")
        os.utime(folder/"x", (1, 1))
        with self.deny_trash():
            gone = fs.manage_files(self.state, "delete", "sub")
        item = self.private_item(gone)
        self.assertEqual((item/"x").read_text(), "xyz")
        quota = sn.list_snapshots(self.state)["quota"]
        self.assertEqual((quota["trash_bytes"], quota["total_bytes"]), (3, 6))
        self.assertEqual(sn.gc(self.state)["removed_trash"], 0)
        with mock.patch.object(sn.time, "time", return_value=time.time()+sn.TRASH_MAX_AGE+1):
            self.assertEqual(sn.gc(self.state)["removed_trash"], 1)
        self.assertFalse(item.exists())
        sn.rollback(self.state, gone["snapshot_id"])
        self.assertEqual((folder/"x").read_text(), "xyz")
        with self.deny_trash():
            old = self.private_item(fs.manage_files(self.state, "delete", "a.txt"))
            with mock.patch.object(sn, "MAX_BLOB_BYTES", 20):
                keep = self.private_item(fs.manage_files(self.state, "delete", "sub"))
        self.assertFalse(old.exists())
        self.assertTrue(keep.exists())
        self.assertLessEqual(sn.list_snapshots(self.state)["quota"]["total_bytes"], 20)
        self.assertEqual(sn.list_snapshots(self.state)["quota"]["trash_bytes"], 3)

    def test_private_trash_overflow_and_tamper_fail_closed(self):
        inode = self.a.stat().st_ino
        with self.deny_trash(), mock.patch.object(sn, "MAX_BLOB_BYTES", self.a.stat().st_size):
            with self.assertRaisesRegex(ValueError, "snapshot_quota_exceeded"):
                fs.manage_files(self.state, "delete", "a.txt")
        self.assertEqual(self.a.stat().st_ino, inode)
        self.assertFalse(self.records()+self.blobs())
        trash = self.state/"snapshots/trash"
        trash.rmdir()
        outside = self.tmp/"outside"
        outside.mkdir(mode=0o700)
        trash.symlink_to(outside)
        with self.assertRaises(PermissionError):
            state_api.validate(self.state)
        with self.deny_trash(), self.assertRaises(PermissionError):
            fs.manage_files(self.state, "delete", "a.txt")
        self.assertEqual(self.a.stat().st_ino, inode)
        self.assertFalse(list(outside.iterdir()))

    def test_expired_private_trash_gc_retry_preserves_system_trash(self):
        (self.proj/"normal").write_text("preserve")
        system = Path(fs.manage_files(self.state, "delete", "normal")["trashed_path"])
        with self.deny_trash():
            reply = fs.manage_files(self.state, "delete", "a.txt")
        private = self.private_item(reply)
        with mock.patch.object(sn.time, "time", return_value=time.time()+sn.TRASH_MAX_AGE+1):
            with mock.patch.object(sn.shutil, "rmtree", side_effect=PermissionError("busy")):
                self.assertEqual(sn.gc(self.state)["removed_trash"], 0)
                self.assertTrue(private.is_file())
            self.assertEqual(sn.gc(self.state)["removed_trash"], 1)
        self.assertFalse(private.exists())
        self.assertEqual(system.read_text(), "preserve")
        sn.rollback(self.state, reply["snapshot_id"])
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")

    def test_absolute_move_between_registered_workspaces(self):
        other = self.tmp/"second"
        other.mkdir()
        ws.add_workspace(self.state,other,name="target",access="read_only")
        with self.assertRaisesRegex(ValueError,"workspace_read_only"):
            fs.manage_files(self.state,"move",self.a,other/"a")
        ws.update_workspace(self.state,"set-access","target","workspace")
        with self.assertRaisesRegex(ValueError,"path_outside_workspaces"):
            fs.manage_files(self.state,"move",self.a,other/"a",workspace="demo")
        r = fs.manage_files(self.state,"move",self.a,other/"a")
        self.assertEqual(set(sn.show(self.state,r["snapshot_id"])["workspaces"]), {"demo","target"})
        self.assertEqual((other/"a").read_text(),"one\ntwo\ntwo\n")
        ws.update_workspace(self.state,"set-access","demo","read_only")
        with self.assertRaisesRegex(ValueError,"workspace_read_only"):
            sn.rollback(self.state,force=True)
        ws.update_workspace(self.state,"set-access","demo","workspace")
        with self.assertRaisesRegex(ValueError,"cross_workspace_move"):
            sn.rollback(self.state)
        self.assertTrue((other/"a").exists())
        sn.rollback(self.state,r["snapshot_id"])
        self.assertTrue(self.a.exists())
        self.assertFalse((other/"a").exists())

    def test_directory_delete(self):
        sub = self.proj/"nested"
        (sub/"empty").mkdir(parents=True)
        (sub/"one").write_text("abc")
        (sub/"empty/two").write_text("xyz")
        r = fs.manage_files(self.state, "delete", "nested")
        self.assertFalse(sub.exists())
        self.assertTrue((Path(r["trashed_path"])/"empty/two").exists())
        self.assertEqual(len(self.blobs()), 2)
        sn.rollback(self.state)
        self.assertEqual((sub/"empty/two").read_text(), "xyz")
        (sub/".env").touch()
        with self.assertRaisesRegex(ValueError, "sensitive_path_blocked"):
            fs.manage_files(self.state, "delete", sub)

    def test_large_directory_metadata_only(self):
        sub = self.proj/"big"
        sub.mkdir()
        for i in range(200):
            (sub/str(i)).write_text("no blobs")
        r = fs.manage_files(self.state, "delete", sub)
        self.assertEqual(r["snapshot_warning"], "directory_metadata_only")
        self.assertFalse(r["undoable"])
        self.assertEqual(len(list(Path(r["trashed_path"]).iterdir())), 200)
        self.assertEqual(self.blobs(), [])

    def test_one_of_fifty(self):
        unrelated = set()
        for i in range(49):
            raw = f"untouched-{i}".encode()
            unrelated.add(sha256(raw).hexdigest())
            (self.proj/f"file-{i}").write_bytes(raw)
        result = fs.edit_file(self.state, "a.txt", old_text="one", new_text="ONE")
        entries = sn.show(self.state, result["snapshot_id"])["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["path"], str(self.a))
        names = {file.name for file in self.blobs()}
        self.assertFalse(names & unrelated)
        self.assertEqual(names, {entries[0]["before_sha256"],entries[0]["after_sha256"]})
        state_api.validate(self.state)
        observation(workspace_files=50, snapshotted_files=len(entries), unrelated_blobs=len(names & unrelated))

    def test_large_sparse_file(self):
        with self.a.open("wb") as f:
            f.truncate((20 << 20)+1)
        result = fs.write_file(self.state, self.a, "new")
        entry = sn.show(self.state, result["snapshot_id"])["entries"][0]
        self.assertEqual(entry["before_size"], (20<<20)+1)
        self.assertEqual(entry["before_blob_reason"], "exceeds_max_file_size")
        self.assertFalse(entry["before_blob_stored"])
        self.assertTrue(result["snapshot_warning"])
        self.assertEqual(sum(x.stat().st_size for x in self.blobs()), 3)
        with self.assertRaisesRegex(ValueError, "snapshot_metadata_only"):
            sn.rollback(self.state, result["snapshot_id"])

    def test_dedup_gc_count_and_size(self):
        with mock.patch.object(sn, "MAX_RECORDS", 2):
            for n in range(4):
                fs.write_file(self.state, self.a, str(n)*10)
        self.assertEqual(len(self.records()), 2)
        self.assertEqual({x.read_bytes() for x in self.blobs()}, {bytes(str(i)*10, "ascii") for i in [1,2,3]})
        with mock.patch.object(sn, "MAX_BLOB_BYTES", 20):
            fs.write_file(self.state, self.a, "x"*10)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(sn.list_snapshots(self.state)["quota"]["blob_bytes"], 20)
        self.assertEqual(len(self.blobs()), 2)

    def test_drift_force_reverse_and_revocation(self):
        first = fs.write_file(self.state, self.a, "bridge")
        self.a.write_text("outside")
        with self.assertRaisesRegex(ValueError, "rollback_conflict") as cm:
            sn.rollback(self.state)
        self.assertIn(str(self.a), cm.exception.details["conflicts"])
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(self.a.read_text(), "outside")
        reverse = sn.rollback(self.state, force=True)
        self.assertEqual(sn.show(self.state, reverse["snapshot_id"])["rollback_of"], first["snapshot_id"])
        self.assertEqual(self.a.read_text(), "one\ntwo\ntwo\n")
        sn.rollback(self.state)
        self.assertEqual(self.a.read_text(), "outside")
        ws.update_workspace(self.state, "set-access", "demo", "read_only")
        with self.assertRaisesRegex(ValueError, "workspace_read_only"):
            sn.rollback(self.state, force=True)
        ws.update_workspace(self.state, "remove", "demo")
        ws.add_workspace(self.state, self.proj, name="demo", access="workspace")
        with self.assertRaisesRegex(ValueError, "workspace_changed"):
            sn.rollback(self.state, force=True)

    def test_concurrent_append(self):
        def write(i):
            return fs.write_file(self.state, "items", str(i)+"\n", mode="append")["snapshot_id"]
        with ThreadPoolExecutor(6) as pool:
            ids = list(pool.map(write, range(25)))
        self.assertEqual(len(set(ids)), 25)
        self.assertEqual(sorted(map(int, (self.proj/"items").read_text().splitlines())), list(range(25)))
        self.assertEqual(len(self.records()), 25)



    def test_scope(self):
        more=self.tmp/"extra"
        more.mkdir()
        ws.add_workspace(self.state,more,name="second",access="workspace")
        fs.write_file(self.state,"a.txt","changed")
        fs.write_file(self.state,"x","second",workspace="second")
        sn.rollback(self.state)
        self.assertEqual(self.a.read_text(),"one\ntwo\ntwo\n")
        self.assertEqual((more/"x").read_text(),"second")
        doc=ws.registry(self.state)
        doc["default"]=None
        storage.save(self.state/"workspaces.json",doc)
        with self.assertRaisesRegex(ValueError,"workspace_required"):
            sn.rollback(self.state)
        sn.rollback(self.state,workspace="second")
        self.assertFalse((more/"x").exists())
        self.assertEqual(self.a.read_text(),"one\ntwo\ntwo\n")

    def test_directory_move(self):
        root=self.proj/"old"
        (root/"sub").mkdir(parents=True)
        (root/"sub/file").write_text("sample")
        ino=root.stat().st_ino
        def move(path):
            return fs.manage_files(self.state,"move","old",path)
        with self.assertRaisesRegex(ValueError,"invalid_move_destination"):
            move("old/sub/bad")
        with mock.patch.object(sn.os,"rename",side_effect=OSError(errno.EXDEV,"simulated")):
            with self.assertRaisesRegex(ValueError,"cross_device_move"):
                move("renamed")
        self.assertEqual(root.stat().st_ino,ino)
        (root/"out").symlink_to(self.tmp)
        with self.assertRaisesRegex(ValueError,"unsafe_symlink"):
            move("renamed")
        (root/"out").unlink()
        (root/".env").touch()
        with self.assertRaisesRegex(ValueError,"sensitive_path_blocked"):
            move("renamed")
        (root/".env").unlink()
        result=move("renamed")
        self.assertEqual((self.proj/"renamed").stat().st_ino,ino)
        sn.rollback(self.state,result["snapshot_id"])
        self.assertEqual(root.stat().st_ino,ino)
        self.assertEqual((root/"sub/file").read_text(),"sample")

    def test_diff_and_paths(self):
        patch="*** Begin Patch\n*** Update File: a.txt\n@@\n-one\n+ONE\n*** Add File: b.txt\n+two\n*** End Patch"
        ident=apply_patch(self.state,patch)["snapshot_id"]
        row=sn.snapshot_diff(self.state,ident,"a.txt")["entries"][0]
        self.assertIn("-one\n+ONE",row["diff"])
        self.assertTrue(sn.snapshot_diff(self.state,ident,max_bytes=4)["truncated"])
        with self.assertRaisesRegex(ValueError,"path_not_in_snapshot"):
            sn.rollback(self.state,ident,paths=["missing","a.txt"])
        self.assertTrue(self.a.read_text().startswith("ONE"))
        sn.rollback(self.state,ident,paths=["./a.txt"])
        self.assertEqual(self.a.read_text(),"one\ntwo\ntwo\n")
        self.assertEqual((self.proj/"b.txt").read_text().strip(),"two")
        (self.proj/"raw").write_bytes(b"a\0b")
        ident=fs.manage_files(self.state,"copy","raw","copy")["snapshot_id"]
        binary=sn.snapshot_diff(self.state,ident)["entries"][0]
        self.assertEqual((binary["kind"],binary["after_size"]),("binary",3))

    def test_window(self):
        initial=self.a.read_bytes()
        ids=[fs.write_file(self.state,"a.txt",text)["snapshot_id"] for text in ("A","B","C")]
        session=self.state/"sessions"/uuid.uuid4().hex
        session.mkdir(mode=0o700)
        storage.save(session/"meta.json",dict(workspace="demo",started_at=time.time()))
        preview=sn.preview_range(self.state,ids[0])
        self.assertEqual((preview["snapshot_count"],preview["commands_in_window"]),(3,1))
        self.a.write_text("manual")
        with self.assertRaisesRegex(ValueError,"rollback_conflict"):
            sn.rollback(self.state,to_snapshot_id=ids[0])
        self.assertEqual(self.a.read_text(),"manual")
        self.a.write_text("C")
        rev=sn.rollback(self.state,to_snapshot_id=ids[0])
        self.assertEqual(rev["rolled_back_snapshots"],ids[::-1])
        self.assertEqual(rev["commands_in_window"],1)
        self.assertEqual(self.a.read_bytes(),initial)
        self.assertEqual(len(sn.show(self.state,rev["snapshot_id"])["entries"]),1)
        sn.rollback(self.state,rev["snapshot_id"])
        self.assertEqual(self.a.read_text(),"C")
        with mock.patch.object(sn,"MAX_FILE_BYTES",0):
            block=fs.write_file(self.state,"a.txt","large")
        with self.assertRaisesRegex(ValueError,"snapshot_metadata_only") as exc:
            sn.rollback(self.state,to_snapshot_id=ids[0])
        self.assertIn(block["snapshot_id"],exc.exception.details["blocking"])
        self.assertEqual(self.a.read_text(),"large")

    def test_edit_diagnostics(self):
        with self.assertRaisesRegex(ValueError,"sha256_mismatch") as err:
            fs.edit_file(self.state,"a.txt",old_text="one",new_text="x",expected_sha256="0"*64)
        self.assertEqual(err.exception.details,dict(current_sha256=sha256(self.a.read_bytes()).hexdigest(),size_bytes=self.a.stat().st_size))
        with self.assertRaisesRegex(ValueError,"edit_not_unique") as err:
            fs.edit_file(self.state,"a.txt",old_text="two",new_text="x")
        self.assertEqual(err.exception.details["match_lines"],[2,3])



    def test_cross_workspace_selection(self):
        other=self.tmp/"other"
        other.mkdir()
        ws.add_workspace(self.state,other,name="other",access="workspace")
        initial=apply_patch(self.state,f"*** Begin Patch\n*** Add File: {self.proj}/shared\n+a\n*** Add File: {other}/shared\n+b\n*** End Patch")
        with self.assertRaisesRegex(ValueError,"workspace_required"):
            sn.rollback(self.state,initial["snapshot_id"],paths=["shared"])
        sn.rollback(self.state,workspace="demo",paths=["shared"])
        self.assertFalse((self.proj/"shared").exists())
        self.assertEqual((other/"shared").read_text().strip(),"b")
        sn.rollback(self.state,initial["snapshot_id"],workspace="other")
        self.assertFalse((other/"shared").exists())

    def test_moved_directory_identity_and_content(self):
        src=self.proj/"dir"
        dst=self.proj/"other"
        src.mkdir()
        (src/"data").write_text("a")
        ident=fs.manage_files(self.state,"move","dir","other")["snapshot_id"]
        dst.rename(self.proj/"saved")
        dst.mkdir()
        (dst/"data").write_text("a")
        with self.assertRaisesRegex(ValueError,"rollback_conflict"):
            sn.rollback(self.state,to_snapshot_id=ident)
        (dst/"data").unlink()
        dst.rmdir()
        (self.proj/"saved").rename(dst)
        (dst/"data").write_text("b")
        with self.assertRaisesRegex(ValueError,"rollback_conflict"):
            sn.rollback(self.state,ident)
        self.assertEqual((dst/"data").read_text(),"b")
        self.assertFalse(src.exists())

    def test_directory_window_and_preview_race(self):
        start=fs.manage_files(self.state,"mkdir","new")["snapshot_id"]
        head=sn.preview_range(self.state,start)["rolled_back_snapshots"][0]
        fs.write_file(self.state,"new/a","data")
        with self.assertRaisesRegex(ValueError,"snapshot_window_changed"):
            sn.rollback(self.state,to_snapshot_id=start,expected_head=head)
        extra=self.proj/"new/local"
        extra.write_text("must remain")
        with self.assertRaisesRegex(ValueError,"rollback_conflict"):
            sn.rollback(self.state,to_snapshot_id=start,force=True)
        self.assertEqual(extra.read_text(),"must remain")
        extra.unlink()
        rev=sn.rollback(self.state,to_snapshot_id=start)
        self.assertFalse((self.proj/"new").exists())
        sn.rollback(self.state,rev["snapshot_id"])
        self.assertEqual((self.proj/"new/a").read_text(),"data")

    def test_diff_final_line_break(self):
        sid=fs.write_file(self.state,"a.txt",self.a.read_text().rstrip())["snapshot_id"]
        self.assertIn("No newline at end of file",sn.snapshot_diff(self.state,sid)["entries"][0]["diff"])



    def test_expired_ttl_preserves_compensation(self):
        b=self.proj/"b"
        b.write_text("b\n")
        ws.update_workspace(self.state,"set-access","demo","read_write",ttl_minutes=1)
        original=sn._trash
        clock=time.time()
        def expire(*args):
            result=original(*args)
            now.return_value=clock+61
            return result
        inode=self.a.stat().st_ino
        with mock.patch.object(sn.time,"time",return_value=clock) as now, mock.patch.object(sn,"_trash",side_effect=expire):
            with self.assertRaisesRegex(ValueError,"workspace_read_only"):
                apply_patch(self.state,"*** Begin Patch\n*** Delete File: a.txt\n*** Delete File: b\n*** End Patch")
            self.assertEqual(ws.registry(self.state)["workspaces"]["demo"]["access"],"read_only")
        self.assertEqual(self.a.stat().st_ino,inode)
        self.assertEqual(b.read_text(),"b\n")
        self.assertEqual(self.records(),[])



    def test_directory_move_window(self):
        d=self.proj/"source"
        d.mkdir()
        original=d.stat().st_ino
        (d/"item").write_text("v1")
        start=fs.manage_files(self.state,"move","source","stage")["snapshot_id"]
        fs.write_file(self.state,"stage/item","v2")
        fs.manage_files(self.state,"move","stage","final")
        fs.write_file(self.state,"final/other","extra")
        (self.proj/"final/manual").touch()
        with self.assertRaisesRegex(ValueError,"rollback_conflict"):
            sn.rollback(self.state,to_snapshot_id=start)
        (self.proj/"final/manual").unlink()
        rev=sn.rollback(self.state,to_snapshot_id=start)
        self.assertEqual(rev["snapshot_count"],4)
        self.assertEqual(d.stat().st_ino,original)
        self.assertEqual((d/"item").read_text(),"v1")
        self.assertFalse((d/"other").exists())
        sn.rollback(self.state,rev["snapshot_id"])
        self.assertEqual((self.proj/"final").stat().st_ino,original)
        self.assertEqual((self.proj/"final/item").read_text(),"v2")
        self.assertEqual((self.proj/"final/other").read_text(),"extra")



    def test_move_range_implicit_parents_and_return(self):
        source=self.proj/"initial"
        source.mkdir()
        (source/"file").write_text("before")
        ident=fs.manage_files(self.state,"move","initial","middle")["snapshot_id"]
        fs.write_file(self.state,"middle/sub/deep/item","new")
        result=sn.rollback(self.state,to_snapshot_id=ident)
        self.assertFalse((source/"sub").exists())
        self.assertEqual((source/"file").read_text(),"before")
        sn.rollback(self.state,result["snapshot_id"])
        self.assertEqual((self.proj/"middle/sub/deep/item").read_text(),"new")
        ident=fs.manage_files(self.state,"move","middle","next")["snapshot_id"]
        fs.write_file(self.state,"next/file","after")
        fs.manage_files(self.state,"move","next","middle")
        sn.rollback(self.state,to_snapshot_id=ident)
        self.assertEqual((self.proj/"middle/file").read_text(),"before")

    def test_move_preflight_race(self):
        source=self.proj/"src"
        source.mkdir()
        (source/"file").write_text("a")
        dest=self.proj/"dst"
        ident=fs.manage_files(self.state,"move","src","dst")["snapshot_id"]
        real=sn._execute
        def intervene(*args):
            dest.rename(self.proj/"original")
            dest.mkdir()
            (dest/"file").write_text("a")
            return real(*args)
        with mock.patch.object(sn,"_execute",side_effect=intervene):
            with self.assertRaisesRegex(ValueError,"rollback_conflict"):
                sn.rollback(self.state,ident)
        self.assertFalse(source.exists())
        self.assertTrue((self.proj/"original/file").exists())
        self.assertTrue((dest/"file").exists())
        self.assertEqual(len(self.records()),1)


    def test_rollback_directory_race_preserves_untracked_file(self):
        for phase in ("before","during"):
            with self.subTest(phase=phase):
                start=fs.manage_files(self.state,"mkdir",phase)["snapshot_id"]
                file=self.proj/phase/"sub/x"
                owner=file.with_name("owner")
                fs.write_file(self.state,file,"new")
                execute,trash=sn._execute,sn._trash
                def before(state,change,*args):
                    if change.target.path==owner.parent and phase=="before":
                        owner.write_text("untracked")
                    return execute(state,change,*args)
                def during(state,target,*args):
                    if target.path==owner.parent and phase=="during":
                        owner.write_text("untracked")
                    return trash(state,target,*args)
                count=len(self.records())
                with mock.patch.object(sn,"_execute",side_effect=before),mock.patch.object(sn,"_trash",side_effect=during):
                    with self.assertRaisesRegex(ValueError,"rollback_conflict"):
                        sn.rollback(self.state,to_snapshot_id=start,force=True)
                self.assertEqual(owner.read_text(),"untracked")
                self.assertEqual(file.read_text(),"new")
                self.assertEqual(len(self.records()),count)

    def test_snapshot_identity_uses_persistent_volume_id(self):
        expected_vol = storage.volume_id(self.proj)
        self.assertEqual(str(uuid.UUID(expected_vol)), expected_vol)
        # Nested file creation generates created_parents with persistent volume UUID
        start = fs.write_file(self.state, "a.txt", "before")
        created = fs.write_file(self.state, "parents/child/note.txt", "hello")
        rec_created = sn.show(self.state, created["snapshot_id"])
        parents = rec_created["entries"][0]["created_parents"]
        self.assertTrue(parents)
        self.assertEqual(parents[0]["identity"][0], expected_vol)
        # Replacing a created parent still triggers rollback_conflict via parent_identity check
        parent_dir = self.proj/"parents"
        parent_backup = parent_dir.rename(self.proj/"parents_backup")
        parent_dir.mkdir()
        (parent_dir/"child").mkdir()
        (parent_dir/"child/note.txt").write_text("hello")
        with self.assertRaisesRegex(ValueError, "rollback_conflict"):
            sn.rollback(self.state, to_snapshot_id=start["snapshot_id"])
        # Restore original directory tree and confirm range rollback succeeds
        (parent_dir/"child/note.txt").unlink()
        (parent_dir/"child").rmdir()
        parent_dir.rmdir()
        parent_backup.rename(parent_dir)
        sn.rollback(self.state, to_snapshot_id=start["snapshot_id"])
        self.assertFalse(parent_dir.exists())
        # Directory move generates tree_fingerprint with persistent volume UUID
        moved_src = self.proj/"move_src"
        (moved_src/"sub").mkdir(parents=True)
        (moved_src/"sub/data.txt").write_text("payload")
        moved = fs.manage_files(self.state, "move", "move_src", "move_dst")
        rec_moved = sn.show(self.state, moved["snapshot_id"])
        tf = rec_moved["entries"][0]["tree_fingerprint"]
        self.assertEqual(tf[0], expected_vol)
        sn.rollback(self.state, moved["snapshot_id"])
        self.assertTrue((moved_src/"sub/data.txt").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

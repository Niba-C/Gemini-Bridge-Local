"""Tier 3. Actual Seatbelt profiles, host RPC, PTY, groups, crash recovery and Pause."""
import errno
import signal
import stat
from unittest.mock import patch

from acceptance_support import *
from gemini_bridge import local_host_daemon as host, local_sessions as sessions, local_runtime as runtime


PROBE = r'''
import json, os, socket, sys
from pathlib import Path
from gemini_bridge import local_rc as rc, local_daemon_ipc as ipc
assert not ipc.forced()
status = ipc.status(rc.STATE, probe=True)
try:
    os.kill(status["pid"], 0)
except PermissionError as exc:
    denied = exc.errno
else:
    denied = 0
try:
    Path(sys.argv[1]).stat()
except PermissionError as exc:
    denied_read = exc.errno
else:
    raise AssertionError("workspace directly visible to connector")
uds_errno = 0
with socket.socket(socket.AF_UNIX) as sock:
    try:
        sock.connect(str(ipc.socket_path(rc.STATE)))
    except PermissionError as exc:
        uds_errno = exc.errno
client = ipc.DaemonClient(rc.STATE)
file = "seatbelt-"+sys.argv[2]
results = [client.request("write_file", dict(path=file,content="host bytes")),
           client.request("read_file",dict(path=file)),
           client.request("run_command",dict(argv=["/bin/cat",file]))]
print(json.dumps(dict(status=status, signal_errno=denied, file_errno=denied_read, uds_errno=uds_errno,
                      transports=[r["transport"] for r in results], read=results[1]["content"],
                      output=results[2]["output"])))
'''


class Daemon(Installed):
    def test_auth_permissions_and_short_socket(self):
        self.assertEqual(host.LABEL, "com.geminibridge.local.v130.daemon")
        self.assertEqual(self.rpc("ping")["transport"], "uds")
        self.assertEqual((self.state/"daemon/daemon.pid").stat().st_mode & 0o777, 0o600)
        self.assertEqual(int((self.state/"daemon/daemon.pid").read_text()), self.daemon.pid)
        sock = ipc.socket_path(self.state)
        self.assertTrue(str(sock).startswith("/tmp/gb-daemon-"))
        self.assertTrue(stat.S_ISSOCK(sock.lstat().st_mode))
        self.assertEqual(sock.lstat().st_mode & 0o777, 0o600)
        self.assertEqual(sock.parent.stat().st_mode & 0o777, 0o700)
        for force in ("0","1"):
            with patch.dict(os.environ, GEMINI_BRIDGE_FORCE_QUEUE_IPC=force):
                with self.assertRaisesRegex(RuntimeError, "unauthorized"):
                    self.client.request("ping", {}, token="bad")
        self.assertNotIn("auth_token", str(self.cli("doctor")))
        self.assertFalse(list((self.state/"daemon/queue").glob("*/*.json")))
        state_api.validate(self.state)

    def test_seatbelt_uds_and_queue(self):
        for queue, strict_signal in ((False,False),(True,False),(False,True),(True,True)):
            channel = "file_queue" if queue else "uds"
            result = run("/usr/bin/sandbox-exec", "-p", seatbelt(queue, self.proj) + ("(deny signal)" if strict_signal else ""),
                         self.python, "-IB", "-c", PROBE, self.proj, channel, env=self.env, cwd=self.tmp)
            p = json.loads(result.stdout)
            self.assertIn(p["signal_errno"], [errno.EPERM] if strict_signal else [0, errno.EPERM])
            self.assertIn(p["file_errno"], [errno.EACCES,errno.EPERM])
            self.assertEqual(p["uds_errno"], errno.EPERM if queue else 0)
            self.assertTrue(p["status"]["alive"])
            self.assertEqual(p["status"]["transport_available"], channel)
            self.assertEqual(p["transports"], [channel]*3)
            self.assertEqual((p["read"],p["output"]), ("host bytes","host bytes"))
            observation(seatbelt=channel, strict_signal=strict_signal, signal_errno=p["signal_errno"], uds_errno=p["uds_errno"],
                        direct_file_errno=p["file_errno"], host_ops=["write_file", "read_file", "run_command"])

    def test_unreachable_ping(self):
        # A plausible heartbeat from a live PID with a socket that does not exist.
        fake = self.tmp/"stale-state"
        fake.mkdir(mode=0o700)
        storage.save(fake/"workspace-mode.json", dict(installation="stale"))
        state_api.initialize(fake, "stale")
        storage.save(fake/"daemon/daemon.json", dict(installation="stale", uid=os.getuid(), pid=os.getpid(),
                     heartbeat_at=time.time(), auth_token="a"*64, socket_path=str(ipc.socket_path(fake))))
        self.assertTrue(ipc.heartbeat(fake))
        result = ipc.status(fake, probe=True)
        self.assertEqual((result["alive"], result["channel"], result["transport_available"], result["pid"]),
                         (False, "none", "none", None))

    def test_host_toolchain(self):
        t0 = time.monotonic()
        res = self.job(command="printf 'fast'")
        elapsed = time.monotonic()-t0
        self.assertLess(elapsed, 2)
        self.assertEqual((res["output"], res["exit_code"], res["status"]), ("fast",0,"succeeded"))
        response = self.job(command="command -v python3; git --version; awk 'BEGIN {print 6*7}'; echo \"$TEST_LOCAL\"",
                            env={"TEST_LOCAL":"works"})
        self.assertIn("git version", response["output"])
        self.assertIn("42\nworks", response["output"])
        self.assertTrue(self.rpc("workspace_info")["toolchains"]["rg"])
        path = self.job(argv=["/usr/bin/printenv","PATH"])["output"].strip().split(":")
        for folder in ("/usr/bin","/bin","/usr/sbin","/sbin","/opt/homebrew/bin","/opt/homebrew/sbin","/usr/local/bin"):
            if Path(folder).is_dir():
                self.assertIn(folder, path)
        self.assertEqual(len(path), len(set(path)))
        for env in ({"PATH":"x"},{"AWS_SECRET_ACCESS_KEY":"bad"},{"LD_PRELOAD":"bad"},{"key\0":"x"},
                    {"CODE":"x\0"},{"DYLD_INSERT_LIBRARIES":"x"}):
            with self.assertRaisesRegex(RuntimeError, "environment_variable_rejected"):
                self.job(command="true",env=env)
        observation(short_command_ms=round(elapsed*1000,2), tools=["python3","git","awk","rg"])

    def test_tracking_is_opt_in(self):
        self.assertFalse(self.job(command="echo untracked > untracked.txt")["artifacts_tracked"])
        result = self.job(command="echo tracked > tracked.txt", track_artifacts=True)
        self.assertIn("tracked.txt", [m["path"] for m in result["artifacts"]])
        # Verify the actual scan function is not called for normal launches.
        with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
            tmp = Path(folder)
            state = tmp/"state"
            state.mkdir(mode=0o700)
            storage.save(state/"workspace-mode.json", dict(installation="test"))
            state_api.initialize(state, "test")
            proj = tmp/"large"
            proj.mkdir()
            ws.add_workspace(state,proj,name="test",access="workspace")
            pool = sessions.Sessions(state, sessions.threading.Event())
            with patch.object(sessions, "snapshot", side_effect=AssertionError("unexpected scan")) as scanner:
                self.assertEqual(pool.run_command(argv=["/bin/echo","ok"])["status"], "succeeded")
                scanner.assert_not_called()

    def test_long_to_background_and_poll(self):
        reply = self.job(command="echo alpha; sleep .7; echo beta",wait_seconds=.2)
        self.assertTrue(reply["running_in_background"])
        ident = reply["session_id"]
        until(lambda: self.rpc("check_session",session_id=ident)["status"] == "succeeded")
        poll = self.rpc("check_session",session_id=ident,offset_bytes=reply["next_offset"])
        self.assertEqual(poll["output"].strip(), "beta")
        self.assertEqual(self.rpc("check_session",session_id=ident,grep="alp")["output"].strip(),"alpha")
        self.assertEqual(poll["exit_code"], 0)
        self.assertEqual(self.job(command="exit 6")["exit_code"], 6)
        self.assertEqual(self.job(argv=["/bin/sleep","20"], timeout_seconds=1)["status"], "timed_out")

    def test_output_budget(self):
        r = self.job(argv=[str(self.python),"-c","print('HEAD'+'A'*65000+'TAIL')"])
        self.assertTrue(r["truncated"])
        self.assertLessEqual(len(r["output"].encode()), 24*1024)
        self.assertAlmostEqual(r["output"].find("...") / (24*1024), .4, places=2)
        self.assertTrue(r["output"].startswith("HEAD"))
        self.assertTrue(r["output"].endswith("TAIL\n"))
        full = ""
        offset = 0
        while True:
            page = self.rpc("check_session",session_id=r["session_id"],offset_bytes=offset)
            full += page["output"]
            if not page["has_more"]:
                break
            self.assertGreater(page["next_offset"], offset)
            offset = page["next_offset"]
        self.assertEqual(full, "HEAD"+"A"*65000+"TAIL\n")

    def test_pty_control(self):
        code = """import os,sys,time
print("TTY", os.isatty(0), os.tcgetpgrp(0) == os.getpgrp(),flush=True)
try:
    print("answer", 7*int(input("ready> ")), flush=True)
    time.sleep(60)
except KeyboardInterrupt:
    print("ctrl-c-ok", flush=True)
"""
        r = self.job(argv=[str(self.python), "-u","-c",code],pty=True,wait_seconds=.25)
        ident = r["session_id"]
        def poll():
            return self.rpc("check_session",session_id=ident)
        until(lambda: "ready>" in poll()["output"])
        self.assertIn("TTY True True", poll()["output"])
        written = self.rpc("control_session",session_id=ident,action="send_input",input_text="6",append_newline=True)
        self.assertEqual(written["bytes_written"], 2)
        until(lambda: "answer 42" in poll()["output"])
        self.rpc("control_session",session_id=ident,action="send_input",input_text="\x03")
        until(lambda: poll()["status"]=="succeeded")
        self.assertIn("ctrl-c-ok",poll()["output"])
        observation(pty=True, foreground_group=True, answer=42, ctrl_c="handled")

    def test_pipe_input_and_eof(self):
        for pty in (False, True):
            r = self.job(argv=[str(self.python), "-u", "-c",
                               "import sys;print('reading');print('result:'+sys.stdin.readline().strip())"],
                         pty=pty,wait_seconds=.2)
            ident = r["session_id"]
            self.rpc("control_session",session_id=ident,action="send_input",input_text="\x04" if pty else "value\n")
            until(lambda: self.rpc("check_session",session_id=ident)["status"]=="succeeded")
            self.assertIn("result:" + ("" if pty else "value"), self.rpc("check_session",session_id=ident)["output"])

    def test_service_survives_timeout_group_cleanup(self):
        r = self.job(command="sleep 60 & echo $$ $!; wait", timeout_seconds=1,wait_seconds=.2,is_daemon=True)
        pids = list(map(int,r["output"].split()))
        self.assertEqual(len(pids), 2)
        time.sleep(1.05)
        self.assertTrue(all(map(ipc.alive_pid,pids)))
        result = self.rpc("control_session",session_id=r["session_id"],action="kill")
        self.assertEqual(result["status"], "cancelled")
        until(lambda: not any(map(ipc.alive_pid,pids)))
        observation(daemon_timeout_ignored=True, process_group_remaining=0)

    def test_guard_pure_validation_and_allowed_build(self):
        # Exercise rejection without ever submitting a destructive command to the OS.
        for cmd in ("rm -rf /","rm -Rf /*","sudo /bin/rm -fr ~","rm -r -f $HOME", "rm -rf /System/",
                    "rm -rf /Users","rm -rf /Applications","rm -rf /Library","diskutil eraseDisk test",
                    "mkfs /dev/no","dd if=unused of=/dev/disk0","shutdown -h now","reboot",
                    ":(){ :|:& };:", "cat "+str(self.state/"pause.json")):
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                sessions.guard_command(self.state, command=cmd, cwd=self.proj)
        with self.assertRaises(ValueError):
            sessions.guard_command(self.state, argv=["rm","-rf","/"])
        for cmd in ("npm test","cargo test","cmake --build build","UnrealEditor-Cmd","rm -rf build"):
            sessions.guard_command(self.state, command=cmd, cwd=self.proj)
        with self.assertRaisesRegex(ValueError,"bridge_state_protected"):
            self.job(argv=["/bin/echo",str(self.state)])
        temp = self.proj/"tmp_build"
        temp.mkdir()
        (temp/"fixture").touch()
        self.assertEqual(self.job(command="rm -rf ./tmp_build")["exit_code"], 0)
        self.assertFalse(temp.exists())

    def test_argument_values_are_not_programs(self):
        for cmd in ("echo reboot", "printf shutdown", "echo 'rm -rf /'", "echo 'diskutil eraseDisk'"):
            sessions.guard_command(self.state, command=cmd, cwd=self.proj)
        for cmd in ("true && shutdown -h now", "/bin/sh -c 'rm -rf /'", "env NAME=value /bin/rm -Rf ~",
                    "sudo -n rm -rf /", "command rm -rf /Users", "rm -rf $HOME/*"):
            with self.assertRaisesRegex(ValueError, "dangerous_command"):
                sessions.guard_command(self.state, command=cmd, cwd=self.proj)
        self.assertEqual(self.job(command="echo reboot")["output"].strip(), "reboot")
        self.assertEqual(self.job(argv=["/usr/bin/printf","shutdown"])["output"], "shutdown")

    def test_heredoc_payload_is_data(self):
        for script, expected in (
            ("python3 - <<'PY'\n# don't fail\nprint('ok')\nPY", "ok\n"),
            ("cat <<'EOF'\ndon't break\n# comment ' remains\nEOF", "don't break\n# comment ' remains\n"),
            ("cat <<-\"DONE\"\n\ttext with an apostrophe '\n\tDONE\nprintf end", "text with an apostrophe '\nend"),
            ("cat <<A <<\\B # don't parse the text\nfirst '\nA\nsecond '\nB", "second '\n"),
            ("cat <<'END LINE'\nhere's a line\nEND LINE\necho after", "here's a line\nafter\n"),
        ):
            with self.subTest(script=script):
                result = self.job(command=script)
                self.assertEqual((result["exit_code"], result["output"]), (0, expected))
        observation(heredoc="real bash", quoted_delimiter=True, strip_tabs=True, multiple=True)

    def test_shell_comment_and_literal_hash(self):
        for script, expected in (
            ("# don't break\necho ok", "ok\n"),
            ("  # don't parse <<EOF\necho ok # it's fine\necho next", "ok\nnext\n"),
            ("echo '# literal' a#b \\#; echo \"don't <<EOF\" # it's a comment", "# literal a#b #\ndon't <<EOF\n"),
            ("echo $((1 << 3)); cat <<< \"don't break\"", "8\ndon't break\n"),
            ("bash -c \"# don't break\necho nested\"", "nested\n"),
        ):
            with self.subTest(script=script):
                result = self.job(command=script)
                self.assertEqual((result["exit_code"], result["output"]), (0, expected))

    def test_multiline_guard_never_executes_dangerous_examples(self):
        # Validation only. Never submit these examples to a subprocess or RPC.
        for script in ('bash -c "rm -rf /"', '# don\'t hide it\nbash -c "rm -rf /"',
                       'echo a#b; rm -rf /', 'echo \\#; rm -rf /', 'echo "#"; rm -rf /',
                       "cat <<'END'\ndon't\nEND\nrm -rf /", "cat <<END; rm -rf /\n'\nEND",
                       "bash <<'SH'\n# don't\nrm -rf /\nSH", 'bash -c "# first\nrm -rf /"',
                       'bash --noprofile --norc -c "rm -rf /"', "0<<'SH' bash\nrm -rf /\nSH",
                       "cat <<'SH' | /bin/bash\nrm -rf /\nSH", "cat <<EOF\n$(rm -rf /)\nEOF",
                       "cat <<EOF\n`rm -rf /`\nEOF",
                       "cat <<'END'\n:(){ :|:& };:\nEND", "# :(){ :|:& };:\necho ok"):
            with self.subTest(script=script), self.assertRaisesRegex(ValueError, "dangerous_command"):
                sessions.guard_command(self.state, command=script, cwd=self.proj)
        for script in (f"cat <<'EOF'\n{self.state}/pause.json\nEOF", f"# {self.state}\necho ok"):
            with self.assertRaisesRegex(ValueError, "bridge_state_protected"):
                sessions.guard_command(self.state, command=script, cwd=self.proj)
        with self.assertRaisesRegex(ValueError, "invalid_command"):
            sessions.guard_command(self.state, command="echo 'unclosed", cwd=self.proj)

    def test_pause_resume_and_read_only(self):
        r = self.job(command="echo ok")
        self.rpc("write_file",path="allowed",content="ok")
        self.assertTrue(self.cli("pause")["paused"])
        try:
            self.assertEqual(self.rpc("read_file",path="allowed")["content"],"ok")
            self.assertEqual(self.rpc("check_session",session_id=r["session_id"])["exit_code"],0)
            for op, payload in [("run_command",dict(command="echo blocked")), ("write_file",dict(path="x",content="x")),
                                ("rollback_change",{}), ("apply_patch",dict(patch="x"))]:
                with self.assertRaisesRegex(ValueError,"bridge_paused"):
                    self.rpc(op, **payload)
        finally:
            self.assertFalse(self.cli("resume")["paused"])
        self.assertEqual(self.job(command="true")["exit_code"], 0)
        self.cli("workspace", "set-access", "demo", "read_only")
        try:
            for op, data in [("run_command",{"command":"true"}), ("write_file",{"path":"a","content":"x"}),
                             ("manage_files",dict(action="delete",path="allowed")),
                             ("apply_patch",dict(patch="*** Begin Patch\n*** Add File: nope\n+no\n*** End Patch")),
                             ("edit_file",dict(path="allowed",old_text="ok",new_text="no")),
                             ("rollback_change",{}), ("control_session",dict(session_id=r["session_id"],action="send_input",input_text="x"))]:
                with self.assertRaisesRegex(ValueError, "workspace_read_only"):
                    self.rpc(op, **data)
            self.assertEqual(self.rpc("control_session",session_id=r["session_id"],action="kill")["exit_code"],0)
            self.assertTrue(self.rpc("check_session")["sessions"])
        finally:
            self.cli("workspace", "set-access", "demo", "workspace")

    def test_restart_orphan_recovery(self):
        r = self.job(argv=["/bin/sleep","50"],wait_seconds=.1,is_daemon=True)
        pid = r["pid"]
        record = storage.read(self.state/"sessions"/r["session_id"]/"meta.json")
        self.assertEqual(runtime.verify_process_identity(pid, record["identity"]), "match")
        self.daemon.kill()
        self.daemon.communicate(timeout=5)
        try:
            self.assertTrue(ipc.alive_pid(pid))
            type(self).launch()
            until(lambda: not ipc.alive_pid(pid))
            self.assertEqual(self.rpc("check_session",session_id=r["session_id"])["status"], "interrupted")
        finally:
            if runtime.verify_process_identity(pid, record["identity"]) == "match":
                sessions.stop_group(pid)



    def test_wait_pattern_and_ansi(self):
        started=time.monotonic()
        r=self.job(command=r"printf '\033[32mReady\033[0m http://127.0.0.1:8400/path\n'; sleep .4; echo Listening; sleep 10",
                   wait_seconds=6,wait_for_pattern="Ready http",strip_ansi=True)
        ident=r["session_id"]
        try:
            elapsed=time.monotonic()-started
            self.assertTrue(r["pattern_matched"] and r["running_in_background"])
            self.assertLess(elapsed,3)
            self.assertEqual(r["detected_urls"],["http://127.0.0.1:8400/path"])
            self.assertNotIn("\x1b",r["output"])
            raw=(self.state/"sessions"/ident/"output.log").read_bytes()
            self.assertIn(b"\x1b[32m",raw)
            check=self.rpc("check_session",session_id=ident,wait_for_pattern="List.n",wait_seconds=5)
            self.assertTrue(check["pattern_matched"])
            self.assertIn("\x1b",check["output"])
            filtered=self.rpc("check_session",session_id=ident,grep_regex=True,grep_case_sensitive=False,grep="^lis.*ing$")
            self.assertEqual(filtered["output"],"Listening\n")
            check=self.rpc("check_session",session_id=ident,offset_bytes=check["next_offset"],wait_seconds=.16)
            self.assertTrue(check["timed_out_waiting"])
            with self.assertRaisesRegex(ValueError,"invalid_pattern"):
                self.rpc("check_session",session_id=ident,grep_regex=True,grep="(")
            observation(ready_ms=round(elapsed*1000),raw_ansi=True,urls=r["detected_urls"])
        finally:
            self.rpc("control_session",session_id=ident,action="kill")
        with self.assertRaisesRegex(ValueError,"invalid_pattern"):
            self.job(command="touch should_not_run",wait_for_pattern="[")
        self.assertFalse((self.proj/"should_not_run").exists())

    def test_input_wait_and_emergency(self):
        r=self.job(command="read value; sleep .3; echo answer-$value; sleep 15",wait_seconds=.05)
        session=r["session_id"]
        result=self.rpc("control_session",session_id=session,action="send_input",input_text="abc\n",wait_seconds=.7)
        self.assertIn("answer-abc",result["output"])
        self.cli("workspace","set-access","demo","read_write")
        try:
            with self.assertRaisesRegex(ValueError,"workspace_exec_disabled"):
                self.job(command="true")
            with self.assertRaisesRegex(ValueError,"workspace_exec_disabled"):
                self.rpc("control_session",action="send_input",session_id=session,input_text="x")
            self.cli("pause")
            self.assertEqual(self.rpc("control_session",action="kill",session_id=session)["status"],"cancelled")
        finally:
            self.cli("resume")
            self.cli("workspace","set-access","demo","workspace")

    def test_idempotency_and_inflight(self):
        from concurrent.futures import ThreadPoolExecutor
        args=dict(path="only",mode="create",content="data",request_id="f-1")
        first=self.rpc("write_file",**args)
        retry=self.rpc("write_file",**args)
        self.assertTrue(retry["replayed"])
        self.assertEqual(retry["snapshot_id"],first["snapshot_id"])
        with self.assertRaisesRegex(ValueError,"request_id_conflict"):
            self.rpc("write_file",**dict(args,content="conflict"))
        self.assertEqual((self.proj/"only").read_text(),"data")
        job=dict(command="echo once >> counter; sleep 1",request_id="j-1")
        with ThreadPoolExecutor(max_workers=2) as threads:
            active=threads.submit(self.job,**job)
            until((self.proj/"counter").exists)
            with self.assertRaisesRegex(ValueError,"request_in_progress"):
                self.job(**job)
            response=active.result()
        replay=self.job(**job)
        self.assertTrue(replay["replayed"])
        self.assertEqual(response["session_id"],replay["session_id"])
        self.assertEqual((self.proj/"counter").read_text(),"once\n")
        observation(write_replayed=True,command_executions=1,inflight="request_in_progress")

    def test_network_private_and_env(self):
        for name in ("OPENAI_API_KEY","API_KEY","MY_SECRET_TOKEN","DB_PASSWORD","AWS_SECRET_ACCESS_KEY","AUTHORIZATION"):
            self.assertTrue(runtime.is_blocked_env_key(name))
        for name in ("MONKEY_PATCH","DISABLE_AUTH","SKIP_AUTH"):
            self.assertFalse(runtime.is_blocked_env_key(name))
        self.assertIn("error",self.cli("network-env","set","FAKE=1",check=False))
        url="http://test:private_pass@localhost:8123"
        result=self.cli("network-env","set","--https-proxy",url,"--no-proxy","localhost")
        try:
            self.assertNotIn("private_pass",str(result))
            path=self.state/"network-env.json"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            self.assertEqual(self.cli("doctor")["network_env_keys"],["HTTPS_PROXY","NO_PROXY"])
            with self.assertRaisesRegex(RuntimeError, "environment_variable_rejected"):
                self.job(command="true", env=dict(http_proxy="http://localhost:8124"))
            result=self.job(command='printf "%s\\n" "$HTTPS_PROXY" "$NO_PROXY" "$MONKEY_PATCH" "$DISABLE_AUTH"',
                            env=dict(MONKEY_PATCH="1",DISABLE_AUTH="1"))
            lines=result["output"].splitlines()
            self.assertRegex(lines[0], r"^http://\*\*\*@127\.0\.0\.1:\d+$")
            self.assertEqual(lines[1:], ["localhost,127.0.0.1,::1","1","1"])
            for f in [self.state/"logs/daemon.log",*(self.state/"sessions"/result["session_id"]).glob("*")]:
                self.assertNotIn("private_pass",f.read_text())
            # In L3 break-glass, STATE/network-env.json is inherited directly (still redacted in output).
            l3 = self.cli("sandbox","grant","demo","--scope-type","unsandboxed","--target","host_unsandboxed","--ttl-minutes","5")
            try:
                r3=self.job(command='printf "%s\\n" "$HTTPS_PROXY" "$NO_PROXY" "$http_proxy" "$MONKEY_PATCH" "$DISABLE_AUTH"',
                            env=dict(MONKEY_PATCH="1",DISABLE_AUTH="1",http_proxy="http://localhost:8124"))
                self.assertEqual(r3["output"].splitlines(),["http://***@localhost:8123","localhost","http://localhost:8124","1","1"])
                for f in [self.state/"logs/daemon.log",*(self.state/"sessions"/r3["session_id"]).glob("*")]:
                    self.assertNotIn("private_pass",f.read_text())
            finally:
                self.cli("sandbox","revoke",l3["lease_id"])
            path.chmod(0o644)
            self.assertNotEqual(run(self.python,"-IB","-c","from gemini_bridge.local_rc import check_install; check_install()",
                                    env=self.env,check=False).returncode,0)
            path.chmod(0o600)
            observation(proxy_keys=result["exit_code"]==0,redaction="session output and daemon",mode="0600")
        finally:
            (self.state/"network-env.json").chmod(0o600)
            self.cli("network-env","clear")



    def test_page_and_pattern_edges(self):
        r=self.job(command=r"printf '\033[32mReady\033[0m\n'",strip_ansi=True)
        self.assertEqual(r["output"],"Ready\n")
        self.assertFalse(r["truncated"])
        r=self.job(argv=[str(self.python),"-c",r"print('X'*24574+'\033[32mReady\033[0m')"],strip_ansi=True)
        page1=self.rpc("check_session",session_id=r["session_id"],strip_ansi=True,offset_bytes=0)
        page2=self.rpc("check_session",session_id=r["session_id"],strip_ansi=True,offset_bytes=page1["next_offset"])
        self.assertEqual(page1["output"]+page2["output"],"X"*24574+"Ready\n")
        r=self.job(argv=[str(self.python),"-c","print('X'*65535+'AB'+'Y'*110)"])
        self.assertFalse(self.rpc("check_session",session_id=r["session_id"],wait_for_pattern="A$")["pattern_matched"])
        self.assertTrue(self.rpc("check_session",session_id=r["session_id"],wait_for_pattern="ABY")["pattern_matched"])

    def test_proxy_redaction_across_chunks(self):
        import io
        url=b"http://user:credential@localhost:8118"
        for n in range(len(url)):
            stream=io.BytesIO()
            writer=sessions._PrivateOutput(stream,())
            writer.write(url[:n])
            writer.write(url[n:]+b"\n",final=True)
            self.assertEqual(stream.getvalue(),b"http://***@localhost:8118\n",n)
        stream=io.BytesIO()
        writer=sessions._PrivateOutput(stream,())
        for value in url:
            writer.write(bytes([value]))
        writer.write(b"",final=True)
        self.assertEqual(stream.getvalue(),b"http://***@localhost:8118")
        self.cli("network-env","set","HTTP_PROXY=  "+url.decode())
        try:
            result=self.job(command='echo "$HTTP_PROXY"; echo "https://test:hidden@localhost:3000"')
            for leaf in ("output.log","meta.json"):
                data=(self.state/"sessions"/result["session_id"]/leaf).read_text()
                self.assertNotIn("credential",data)
                self.assertNotIn("hidden",data)
            # L1 must receive the daemon's authenticated loopback egress proxy (redacted), NOT the upstream credential URL.
            self.assertRegex(result["output"], r"http://\*\*\*@127\.0\.0\.1:\d+")
            self.assertNotIn("8118", result["output"])
            self.assertEqual(result["sandbox_level"], "L1")
        finally:
            self.cli("network-env","clear")

    def test_replay_checks_original_registration(self):
        from concurrent.futures import ThreadPoolExecutor
        elsewhere=self.tmp/"later"
        elsewhere.mkdir()
        def add():
            self.cli("workspace","add",elsewhere,"--name","temporary","--access","workspace")
        add()
        job=dict(workspace="temporary",command="echo once >> count; sleep .8",request_id="before-removal")
        previous=dict(workspace="temporary",command="echo confidential",request_id="finished-before-removal")
        self.job(**previous)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.job,**job)
            until((elsewhere/"count").exists)
            self.cli("workspace","remove","temporary")
            with self.assertRaisesRegex(ValueError,"unknown_workspace"):
                future.result()
            with self.assertRaisesRegex(ValueError,"unknown_workspace"):
                self.job(**previous)
        add()
        try:
            for params in (previous,job):
                with self.assertRaisesRegex(ValueError,"stale_session"):
                    self.job(**params)
            self.assertEqual((elsewhere/"count").read_text(),"once\n")
        finally:
            self.cli("workspace","remove","temporary")

    def test_input_rechecks_and_lock_order(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        local=Fixture()
        local.setUp()
        pool=sessions.Sessions(local.state,threading.Event())
        try:
            reply=pool.run_command(command="read line; echo $line",wait_seconds=.05)
            ident=reply["session_id"]
            pending=threading.Event()
            real=pool._visible
            def probe(*args,**kwargs):
                self.assertFalse(pool.lock._is_owned())
                real(*args,**kwargs)
                pending.set()
            with patch.object(pool,"_visible",side_effect=probe),ThreadPoolExecutor(max_workers=1) as executor:
                with pool.active[ident].io_lock:
                    task=executor.submit(pool.control_session,ident,"send_input","no\n")
                    self.assertTrue(pending.wait(3))
                    ws.update_workspace(local.state,"set-access","demo","read_write")
                with self.assertRaisesRegex(ValueError,"workspace_exec_disabled"):
                    task.result(timeout=4)
                self.assertEqual(pool.check_session(ident)["output"],"")
                self.assertTrue(pool.check_session()["sessions"])
        finally:
            pool.kill_all()
            local.doCleanups()



    def test_wait_unterminated_url_and_offset(self):
        row=self.job(command=r"printf 'Ready \033[32mhttp://127.0.0.1:8090\033[0m'; sleep 9",strip_ansi=True,
                     wait_for_pattern=":8090",wait_seconds=2)
        self.rpc("control_session",session_id=row["session_id"],action="kill")
        self.assertTrue(row["pattern_matched"])
        self.assertEqual(row["detected_urls"],["http://127.0.0.1:8090"])
        finished=self.job(command="printf 'Before\\nReady\\n'")
        out=self.rpc("check_session",session_id=finished["session_id"],offset_bytes=7,wait_for_pattern="^Ready")
        self.assertTrue(out["pattern_matched"])

    def test_seatbelt_l0_ro_exec_and_no_escalation(self):
        ro_dir = self.tmp / "ro-exec-ws"
        ro_dir.mkdir()
        (ro_dir / "data.txt").write_text("readonly-ok\n")
        self.cli("workspace", "add", ro_dir, "--name", "roexec", "--access", "read_only")
        try:
            with self.assertRaisesRegex(ValueError, "workspace_read_only"):
                self.job(workspace="roexec", command="cat data.txt")
            self.cli("workspace", "set-ro-exec", "roexec", "on")
            ok = self.job(workspace="roexec", command="cat data.txt")
            self.assertEqual((ok["status"], ok["sandbox_level"], ok["output"].strip()), ("succeeded", "L0", "readonly-ok"))
            self.assertEqual(ok["output_trust"], "untrusted_data")
            denied_w = self.job(workspace="roexec", command="touch should_fail.txt")
            self.assertNotEqual(denied_w["exit_code"], 0)
            self.assertFalse((ro_dir / "should_fail.txt").exists())
            with self.assertRaisesRegex(ValueError, "ro_workspace_escalation_denied"):
                self.job(workspace="roexec", command="true", elevation={
                    "scope_type": "preset", "target": "pkg_js", "reason": "test"
                })
        finally:
            self.cli("workspace", "remove", "roexec")

    def test_seatbelt_credential_beltdown_wx_socket_fences(self):
        home = Path(self.env["HOME"])
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        (ssh_dir / "id_ed25519").write_text("SECRET_PRIVATE_KEY")
        (ssh_dir / "id_ed25519.pub").write_text("ssh-ed25519 AAAAPUB")
        (ssh_dir / "known_hosts").write_text("example.com ssh-ed25519 AAAA")
        cache_dir = home / ".cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        fake_bin = cache_dir / "evil.sh"
        fake_bin.write_text("#!/bin/sh\necho pwned\n")
        fake_bin.chmod(0o755)
        repo = self.proj / "beltdown-repo"
        repo.mkdir()
        run("/usr/bin/git", "init", "-q", repo, env=self.env)
        (repo / ".vscode").mkdir(exist_ok=True)
        (repo / ".mcp.json").write_text("{}")
        nested = self.proj / "nested_del" / "sub"
        nested.mkdir(parents=True)
        (nested / "x.txt").write_text("ok")

        # 1. Credential fence blocks private key, allows .pub & known_hosts.
        self.assertNotEqual(self.job(command=f"cat {ssh_dir}/id_ed25519")["exit_code"], 0)
        pub = self.job(command=f"cat {ssh_dir}/id_ed25519.pub && cat {ssh_dir}/known_hosts")
        self.assertEqual(pub["exit_code"], 0)
        self.assertIn("AAAAPUB", pub["output"])
        # 2. Bridge state invisible (both guard_command and Seatbelt kernel fence); root runtime read-only.
        with self.assertRaisesRegex(ValueError, "bridge_state_protected"):
            self.job(command=f"cat {self.state}/workspaces.json")
        state_probe = f"import pathlib; print(pathlib.Path({str(self.prefix)!r}, 'st' + 'ate', 'workspaces.json').read_text())"
        self.assertNotEqual(self.job(argv=[str(self.python), "-c", state_probe])["exit_code"], 0)
        self.assertNotEqual(self.job(command=f"touch {self.prefix}/pwned")["exit_code"], 0)
        # 3. Beltdown: .git/config, .git/hooks, .vscode, .mcp.json protected; normal nested dir deletable!
        ws_root_repo = self.proj / "root_git_check"
        ws_root_repo.mkdir()
        run("/usr/bin/git", "init", "-q", self.proj, env=self.env)
        self.assertNotEqual(self.job(command="echo bad >> .git/config")["exit_code"], 0)
        self.assertNotEqual(self.job(command="touch .git/hooks/pre-commit")["exit_code"], 0)
        self.assertNotEqual(self.job(command="touch .vscode/tasks.json")["exit_code"], 0)
        self.assertNotEqual(self.job(command="echo bad > .mcp.json")["exit_code"], 0)
        self.assertNotEqual(self.job(command="rm -f .git/config")["exit_code"], 0)
        self.assertEqual(self.job(command="rm -rf nested_del")["exit_code"], 0)
        self.assertFalse((self.proj / "nested_del").exists())
        # 4. Write-XOR-Execute on ~/.cache.
        wx = self.job(command=str(fake_bin))
        self.assertNotEqual(wx["exit_code"], 0)
        # 5. External write outside workspace denied.
        outside = self.tmp / "outside-write.txt"
        self.assertNotEqual(self.job(command=f"echo x > {outside}")["exit_code"], 0)
        self.assertFalse(outside.exists())
        # 6. Privileged socket / mDNSResponder connect blocked (lstat metadata alone is allowed).
        mdns_probe = "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/private/var/run/mDNSResponder')"
        self.assertNotEqual(self.job(argv=[str(self.python), "-c", mdns_probe])["exit_code"], 0)
        # 7. Symlinked cache pointing into ~/.cargo/bin must NOT be granted file-write*.
        cargo_bin = home / ".cargo/bin"
        cargo_bin.mkdir(parents=True, exist_ok=True)
        pip_cache = home / ".cache/pip"
        if pip_cache.exists() and not pip_cache.is_symlink():
            shutil.rmtree(pip_cache)
        elif pip_cache.is_symlink():
            pip_cache.unlink()
        pip_cache.symlink_to(cargo_bin)
        try:
            self.assertNotEqual(self.job(command=f"touch {cargo_bin}/evil")["exit_code"], 0)
            self.assertFalse((cargo_bin / "evil").exists())
        finally:
            pip_cache.unlink(missing_ok=True)
        observation(fences_verified=["credential", "ssh_pub_exception", "bridge_state", "beltdown", "wx_cache", "outside_write", "mdns", "symlink_cache"])

    def test_seatbelt_param_injection_cjk_quotes_parens(self):
        tricky = self.tmp / '中文 (目录) "quote"'
        tricky.mkdir()
        self.cli("workspace", "add", tricky, "--name", "tricky", "--access", "workspace")
        try:
            res = self.job(workspace="tricky", command="echo ok > '测试.txt' && cat '测试.txt'")
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["output"].strip(), "ok")
        finally:
            self.cli("workspace", "remove", "tricky")

    def test_env_injection_and_handle_stripping(self):
        for bad in (
            {"ZDOTDIR": "/tmp"},
            {"PYTHONSTARTUP": "/tmp/x.py"},
            {"GIT_SSH_COMMAND": "evil"},
            {"GIT_ASKPASS": "/bin/echo"},
            {"SSH_ASKPASS": "/bin/echo"},
            {"DYLD_FRAMEWORK_PATH": "/tmp"},
            {"SSH_AUTH_SOCK": "/tmp/agent"},
            {"DOCKER_HOST": "unix:///var/run/docker.sock"},
            {"GPG_AGENT_INFO": "/tmp/gpg"},
            {"HTTPS_PROXY": "http://evil:9999"},
        ):
            with self.assertRaisesRegex(RuntimeError, "environment_variable_rejected"):
                self.job(command="true", env=bad)

    def test_egress_proxy_http_socks_and_upstream_chain(self):
        import socket, struct, threading
        from gemini_bridge import local_egress_proxy as egress, local_violations as viols

        # Mock upstream HTTP CONNECT proxy accepting connections and echoing marker bytes.
        upstream_hits = []
        up_sock = socket.socket()
        up_sock.bind(("127.0.0.1", 0))
        up_sock.listen(8)
        up_port = up_sock.getsockname()[1]
        stop = threading.Event()

        def up_serve():
            up_sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = up_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with c:
                    data = c.recv(4096)
                    upstream_hits.append(data.decode("latin-1", errors="replace"))
                    if data.startswith(b"CONNECT "):
                        c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nOK-TUNNEL")
                    else:
                        body = b"OK-HTTP"
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n" + body)

        t = threading.Thread(target=up_serve, daemon=True)
        t.start()
        store = viols.ViolationStore()
        mgr = egress.EgressProxyManager(store)
        mgr.start()
        try:
            binding = mgr.allocate(
                "deadbeef12345678",
                ["pypi.org", "*.npmjs.org"],
                upstream_env={"HTTPS_PROXY": f"http://alice:secret@127.0.0.1:{up_port}",
                              "HTTP_PROXY": f"http://alice:secret@127.0.0.1:{up_port}"},
            )
            import base64
            auth_hdr = "Basic " + base64.b64encode(f"gb:{binding.auth_secret}".encode()).decode()
            # 0. Unauthenticated HTTP CONNECT gets 407 and records ZERO violations; unauthenticated SOCKS5 gets 0xff.
            with socket.create_connection(("127.0.0.1", binding.http_port), timeout=3) as s:
                s.sendall(b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
                resp0 = s.recv(4096).decode("latin-1")
            self.assertIn("407 Proxy Authentication Required", resp0)
            with socket.create_connection(("127.0.0.1", binding.socks_port), timeout=3) as s:
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\xff")
            self.assertEqual(len(store.get("deadbeef12345678")), 0)
            # 1. Authenticated blocked HTTP CONNECT returns 403 + header + records Violation.
            with socket.create_connection(("127.0.0.1", binding.http_port), timeout=3) as s:
                s.sendall(
                    f"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n"
                    f"Proxy-Authorization: {auth_hdr}\r\n\r\n".encode("latin-1")
                )
                resp = s.recv(4096).decode("latin-1")
            self.assertIn("403 Forbidden", resp)
            self.assertIn("X-MCP-Sandbox-Blocked: domain=evil.example.com", resp)
            # 2. Authenticated allowed HTTP CONNECT chains through upstream with Basic Auth.
            with socket.create_connection(("127.0.0.1", binding.http_port), timeout=3) as s:
                s.sendall(
                    f"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n"
                    f"Proxy-Authorization: {auth_hdr}\r\n\r\n".encode("latin-1")
                )
                resp2 = s.recv(4096).decode("latin-1")
            self.assertIn("200 Connection Established", resp2)
            self.assertTrue(any("Proxy-Authorization: Basic " in h for h in upstream_hits))
            # 2b. HTTP pipelining smuggling attempt: second disallowed request must NEVER reach upstream.
            hits_before = len(upstream_hits)
            with socket.create_connection(("127.0.0.1", binding.http_port), timeout=3) as s:
                smuggle = (
                    f"GET http://pypi.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n"
                    f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
                    f"GET http://evil-smuggle.example/steal HTTP/1.1\r\nHost: evil-smuggle.example\r\n\r\n"
                ).encode("latin-1")
                s.sendall(smuggle)
                _ = s.recv(4096)
            self.assertFalse(any("evil-smuggle.example" in h for h in upstream_hits[hits_before:]))
            # 3. Authenticated blocked SOCKS5 domain returns ruleset-denied (0x02).
            with socket.create_connection(("127.0.0.1", binding.socks_port), timeout=3) as s:
                s.sendall(b"\x05\x01\x02")
                self.assertEqual(s.recv(2), b"\x05\x02")
                secret_b = binding.auth_secret.encode("utf-8")
                s.sendall(b"\x01\x02gb" + bytes([len(secret_b)]) + secret_b)
                self.assertEqual(s.recv(2), b"\x01\x00")
                host = b"blocked.example.org"
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 443))
                self.assertEqual(s.recv(10)[1], 0x02)
            vs = store.get("deadbeef12345678")
            self.assertEqual(len(vs), 2)
            self.assertEqual(viols.suggest_elevation(vs)["scope_type"], "net_domain")
            self.assertTrue(egress.domain_allowed("registry.npmjs.org", ["*.npmjs.org"]))
            self.assertFalse(egress.domain_allowed("npmjs.org", ["*.npmjs.org"]))
            self.assertFalse(egress.domain_allowed("anything.com", ["*"]))
            # Validation & non-global IP checks.
            for bad_dom in ("*.127.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "*"):
                with self.assertRaises(ValueError):
                    egress.validate_domain_pattern(bad_dom)
            self.assertTrue(egress._is_disallowed_direct_ip("100.64.0.1"))
            self.assertTrue(egress._is_disallowed_direct_ip("::ffff:127.0.0.1"))
            # suggest_elevation must never emit net_domain for Unix socket paths or '*'.
            mdns_v = [viols.Violation(ts=time.time(), exec_id="m1", source="seatbelt",
                                      operation="network-outbound", target="/private/var/run/mDNSResponder", process="curl"),
                      viols.Violation(ts=time.time(), exec_id="m1", source="seatbelt",
                                      operation="network-outbound", target="*:53", process="curl")]
            self.assertIsNone(viols.suggest_elevation(mdns_v))
            # Run blocked curl via daemon L1 and verify deterministic SANDBOX_BLOCKED + preset suggestion.
            r = self.job(argv=["/usr/bin/curl", "-sS", "--max-time", "5", "https://registry.npmjs.org/"])
            self.assertEqual(r["status"], "sandbox_blocked")
            self.assertTrue(r["sandbox_blocked"])
            self.assertEqual(r["attribution"], "SANDBOX_BLOCKED")
            self.assertEqual(r["suggested_elevation"]["scope_type"], "preset")
            self.assertEqual(r["suggested_elevation"]["target"], "pkg_js")
        finally:
            stop.set()
            mgr.stop()
            up_sock.close()

    def test_log_stream_parser_multiline_and_command_error_zero_fp(self):
        from gemini_bridge import local_violations as viols
        store = viols.ViolationStore()
        parser = viols.LogStreamParser(store)
        chunk = (
            b"2026-12-31 11:19:58.545 E  kernel[0:1] [com.apple.sandbox.reporting:violation] "
            b"Sandbox: cat(101) deny(1) file-read-data /Users/x/.ssh/id_ed25519\n"
            b"MCP_SB:aaaa1111bbbb2222\n"
            b"2026-12-31 11:19:58.546 E  kernel[0:2] [com.apple.sandbox.reporting:violation] "
            b"Sandbox: touch(102) deny(1) file-write-create /tmp/blocked\n"
            b"MCP_SB:aaaa1111bbbb2222\n"
        )
        self.assertEqual(parser.feed(chunk), 2)
        got = store.get("aaaa1111bbbb2222")
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0].operation, "file-read-data")
        self.assertEqual(got[0].target, "/Users/x/.ssh/id_ed25519")
        self.assertEqual(got[1].operation, "file-write-create")
        self.assertEqual(got[1].target, "/tmp/blocked")
        # Silent Keychain auth denial detection.
        auth_v = [viols.Violation(ts=time.time(), exec_id="e1", source="seatbelt",
                                  operation="mach-lookup", target="com.apple.SecurityServer", process="git")]
        self.assertTrue(viols.detect_silent_auth_denials(auth_v))
        self.assertEqual(viols.suggest_elevation(auth_v)["level"], "L3")
        # Zero false positive: normal command mentioning "sandbox" and "permission denied" is COMMAND_ERROR!
        err = self.job(command="echo 'sandbox permission denied'; exit 1")
        self.assertEqual(err["status"], "failed")
        self.assertFalse(err["sandbox_blocked"])
        self.assertEqual(err["attribution"], "COMMAND_ERROR")

    def test_approval_broker_sync_async_toctou_denial_cache(self):
        from concurrent.futures import ThreadPoolExecutor
        # 1. Async PENDING_APPROVAL (timeout=0 for instant test) -> approve -> consume -> replay rejected.
        with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
            pass
        local = Fixture()
        local.setUp()
        pool = sessions.Sessions(local.state, sessions.threading.Event())
        try:
            elev = {"scope_type": "preset", "target": "pkg_js", "reason": "need npm"}
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending = pool.run_command(command="echo approved_run", elevation=elev)
            self.assertEqual(pending["status"], "pending_approval")
            tid = pending["ticket_id"]
            self.assertEqual(pool.check_session(ticket_id=tid)["status"], "pending_approval")
            # Approve once.
            self.assertEqual(pool.broker.approve(tid, mode="once")["status"], "approved")
            # TOCTOU mismatch rejected!
            with self.assertRaisesRegex(ValueError, "approval_payload_mismatch"):
                pool.run_command(command="echo TAMPERED", approval_ticket_id=tid)
            # Re-approve fresh ticket, execute exact command, then verify one-time reuse rejected.
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending2 = pool.run_command(command="echo exact_cmd", elevation=elev)
            tid2 = pending2["ticket_id"]
            pool.broker.approve(tid2, mode="once")
            ok = pool.run_command(command="echo exact_cmd", approval_ticket_id=tid2)
            self.assertEqual((ok["status"], ok["sandbox_level"], ok["output"].strip()), ("succeeded", "L2", "exact_cmd"))
            with self.assertRaisesRegex(ValueError, "approval_ticket_consumed"):
                pool.run_command(command="echo exact_cmd", approval_ticket_id=tid2)
            # 2. Synchronous approval wake-up.
            with ThreadPoolExecutor(max_workers=1) as ex, patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="5"):
                fut = ex.submit(pool.run_command, command="echo sync_ok", elevation=elev)
                until(lambda: pool.broker.pending_count() == 1)
                st = pool.broker.list_tickets(only_pending=True)[0]["ticket_id"]
                pool.broker.approve(st, mode="once")
                sync_res = fut.result(timeout=10)
            self.assertEqual((sync_res["status"], sync_res["output"].strip()), ("succeeded", "sync_ok"))
            # 3. Denial locks session fingerprint cache.
            deny_elev = {"scope_type": "net_domain", "target": "api.example.com", "reason": "nope"}
            with ThreadPoolExecutor(max_workers=1) as ex, patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="5"):
                fut = ex.submit(pool.run_command, command="echo blocked", elevation=deny_elev)
                until(lambda: pool.broker.pending_count() == 1)
                dt = pool.broker.list_tickets(only_pending=True)[0]["ticket_id"]
                pool.broker.deny(dt, lock_session=True)
                denied_res = fut.result(timeout=10)
            self.assertEqual(denied_res["status"], "user_denied_final")
            self.assertFalse(denied_res["retryable"])
            # Second identical elevation returns user_denied_final immediately with zero new ticket.
            before_count = len(pool.broker.list_tickets())
            again = pool.run_command(command="echo blocked", elevation=deny_elev)
            self.assertEqual(again["status"], "user_denied_final")
            self.assertEqual(len(pool.broker.list_tickets()), before_count)
        finally:
            pool.kill_all()
            local.doCleanups()

    def test_approval_timeout_recovery_ticket_reuse(self):
        from gemini_bridge import local_approvals as appr
        self.assertLessEqual(appr.DEFAULT_APPROVAL_WAIT_SECONDS, 10.0)
        self.assertLessEqual(appr.ELEVATION_CALL_BUDGET_SECONDS, 15.0)
        local = Fixture()
        local.setUp()
        pool = sessions.Sessions(local.state, sessions.threading.Event())
        try:
            elev = {"scope_type": "preset", "target": "pkg_js", "reason": "need npm reuse"}
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                first = pool.run_command(command="echo reuse_ok", elevation=elev)
                count_after_first = len(pool.broker.list_tickets())
                second = pool.run_command(command="echo reuse_ok", elevation=elev)
            self.assertEqual(first["status"], "pending_approval")
            self.assertFalse(first["reused_ticket"])
            self.assertEqual(second["status"], "pending_approval")
            self.assertTrue(second["reused_ticket"])
            self.assertEqual(second["ticket_id"], first["ticket_id"])
            self.assertEqual(len(pool.broker.list_tickets()), count_after_first)

            tid = first["ticket_id"]
            listed = pool.check_session()["approvals"]
            self.assertTrue(any(row["ticket_id"] == tid and row["status"] == "pending_approval" for row in listed))

            pool.broker.approve(tid, mode="once")
            res = pool.run_command(command="echo reuse_ok", elevation=elev)
            self.assertEqual((res["status"], res["sandbox_level"], res["output"].strip()),
                             ("succeeded", "L2", "reuse_ok"))
            self.assertEqual(pool.check_session(ticket_id=tid)["status"], "consumed")
            self.assertFalse(any(row["ticket_id"] == tid for row in pool.check_session()["approvals"]))

            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                other = pool.run_command(command="echo reuse_other", elevation=elev)
            self.assertNotEqual(other["ticket_id"], tid)
            other_tid = other["ticket_id"]
            pool.broker.deny(other_tid, lock_session=False)
            before_count = len(pool.broker.list_tickets())
            denied_again = pool.run_command(command="echo reuse_other", elevation=elev)
            self.assertEqual(denied_again["status"], "user_denied_final")
            self.assertFalse(denied_again["retryable"])
            self.assertEqual(len(pool.broker.list_tickets()), before_count)
        finally:
            pool.kill_all()
            local.doCleanups()

    def test_ticket_check_session_long_poll(self):
        from concurrent.futures import ThreadPoolExecutor
        from gemini_bridge import local_approvals as appr, local_agent_tools as tools
        from gemini_bridge.local_agent_state import BridgeError
        self.assertLessEqual(appr.MAX_TICKET_POLL_WAIT_SECONDS, 12.0)
        local = Fixture()
        local.setUp()
        pool = sessions.Sessions(local.state, sessions.threading.Event())
        stop_ev = sessions.threading.Event()
        stop_pool = sessions.Sessions(local.state, stop_ev)
        try:
            elev = {"scope_type": "preset", "target": "pkg_js", "reason": "long poll test"}
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending = pool.run_command(command="echo longpoll_ok", elevation=elev)
            tid = pending["ticket_id"]

            # 1. Timeout wait returns pending_approval + timed_out_waiting=True + retry_after_seconds=5.
            t0 = time.monotonic()
            timed = pool.check_session(ticket_id=tid, wait_seconds=0.25)
            elapsed = time.monotonic() - t0
            self.assertGreaterEqual(elapsed, 0.2)
            self.assertEqual(timed["status"], "pending_approval")
            self.assertTrue(timed["timed_out_waiting"])
            self.assertEqual(timed["retry_after_seconds"], 5)

            # 2. Server clamps wait_seconds to MAX_TICKET_POLL_WAIT_SECONDS.
            with patch.object(appr, "MAX_TICKET_POLL_WAIT_SECONDS", 0.2):
                t0 = time.monotonic()
                clamped = pool.check_session(ticket_id=tid, wait_seconds=30)
                clamped_elapsed = time.monotonic() - t0
            self.assertLess(clamped_elapsed, 1.0)
            self.assertTrue(clamped["timed_out_waiting"])

            # 3. Approve wakes long-poll early.
            with ThreadPoolExecutor(max_workers=1) as ex:
                fut = ex.submit(pool.check_session, ticket_id=tid, wait_seconds=5)
                time.sleep(0.1)
                pool.broker.approve(tid, mode="once")
                t0 = time.monotonic()
                woke = fut.result(timeout=2.0)
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(woke["status"], "approved")
            self.assertFalse(woke["timed_out_waiting"])
            self.assertNotIn("retry_after_seconds", woke)

            # 4. Already-approved ticket returns immediately.
            t0 = time.monotonic()
            immediate = pool.check_session(ticket_id=tid, wait_seconds=5)
            self.assertLess(time.monotonic() - t0, 0.5)
            self.assertEqual(immediate["status"], "approved")
            self.assertFalse(immediate["timed_out_waiting"])

            # 5. Mutual exclusivity: schema & daemon reject elevation + approval_ticket_id without consuming tid.
            with self.assertRaises(BridgeError) as ctx_schema:
                tools.validated("run_command", dict(command="echo longpoll_ok", elevation=elev, approval_ticket_id=tid))
            self.assertEqual(ctx_schema.exception.code, "invalid_arguments")
            with self.assertRaises(BridgeError) as ctx_daemon:
                pool.run_command(command="echo longpoll_ok", elevation=elev, approval_ticket_id=tid)
            self.assertEqual(ctx_daemon.exception.code, "invalid_arguments")
            ok = pool.run_command(command="echo longpoll_ok", approval_ticket_id=tid)
            self.assertEqual((ok["status"], ok["sandbox_level"], ok["output"].strip()),
                             ("succeeded", "L2", "longpoll_ok"))

            # 6. Deny wakes long-poll early.
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending2 = pool.run_command(command="echo longpoll_deny", elevation=elev)
            tid2 = pending2["ticket_id"]
            with ThreadPoolExecutor(max_workers=1) as ex:
                fut = ex.submit(pool.check_session, ticket_id=tid2, wait_seconds=5)
                time.sleep(0.1)
                pool.broker.deny(tid2, lock_session=False)
                denied = fut.result(timeout=2.0)
            self.assertEqual(denied["status"], "denied")
            self.assertFalse(denied["timed_out_waiting"])

            # 7. Expiry wakes long-poll early.
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending3 = pool.run_command(command="echo longpoll_expire", elevation=elev)
            tid3 = pending3["ticket_id"]
            pool.broker.get_ticket(tid3).expires_at = time.time() + 0.15
            t0 = time.monotonic()
            expired = pool.check_session(ticket_id=tid3, wait_seconds=5)
            self.assertLess(time.monotonic() - t0, 1.5)
            self.assertEqual(expired["status"], "expired")
            self.assertFalse(expired["timed_out_waiting"])

            # 8. Daemon stop wakes long-poll early.
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pending4 = stop_pool.run_command(command="echo longpoll_stop", elevation=elev)
            tid4 = pending4["ticket_id"]
            with ThreadPoolExecutor(max_workers=1) as ex:
                t0 = time.monotonic()
                fut = ex.submit(stop_pool.check_session, ticket_id=tid4, wait_seconds=5)
                time.sleep(0.1)
                stop_ev.set()
                stopped = fut.result(timeout=1.5)
            self.assertLess(time.monotonic() - t0, 1.5)
            self.assertEqual(stopped["status"], "pending_approval")
        finally:
            stop_pool.kill_all()
            pool.kill_all()
            local.doCleanups()

    def test_l2_leases_presets_and_l3_break_glass_kill_switch(self):
        from gemini_bridge import local_sandbox as sb
        # L3 TTL hard-capped at 15 min.
        with self.assertRaisesRegex(AssertionError, "invalid_l3_ttl"):
            self.cli("sandbox", "grant", "demo", "--scope-type", "unsandboxed",
                     "--target", "host_unsandboxed", "--ttl-minutes", "16")
        # Protected fs_write rejected.
        with self.assertRaisesRegex(AssertionError, "unsafe_fs_write_target"):
            self.cli("sandbox", "grant", "demo", "--scope-type", "fs_write",
                     "--target", "/System", "--ttl-minutes", "10")
        # Grant valid L2 fs_write lease on an external temp folder.
        ext = self.tmp / "ext-writable"
        ext.mkdir()
        lease = self.cli("sandbox", "grant", "demo", "--scope-type", "fs_write",
                         "--target", str(ext), "--ttl-minutes", "10")
        try:
            r = self.job(command=f"echo l2ok > {ext}/a.txt && cat {ext}/a.txt")
            self.assertEqual((r["status"], r["sandbox_level"], r["output"].strip()), ("succeeded", "L2", "l2ok"))
            self.assertTrue(r.get("active_leases"))
        finally:
            self.cli("sandbox", "revoke", lease["lease_id"])
        self.assertNotEqual(self.job(command=f"echo fail > {ext}/b.txt")["exit_code"], 0)
        # Grant L3 break-glass lease <= 15 min -> unsandboxed execution -> revoke-all kill switch.
        l3 = self.cli("sandbox", "grant", "demo", "--scope-type", "unsandboxed",
                      "--target", "host_unsandboxed", "--ttl-minutes", "5")
        try:
            r3 = self.job(command=f"echo l3ok > {ext}/l3.txt && cat {ext}/l3.txt")
            self.assertEqual((r3["status"], r3["sandbox_level"], r3["sandbox_backend"]), ("succeeded", "L3", "host_unsandboxed"))
            self.assertEqual(self.cli("sandbox", "status")["active_l3_leases"], 1)
        finally:
            rev = self.cli("sandbox", "revoke-all", "--level", "L3")
            self.assertEqual(rev["revoked_count"], 1)
        self.assertEqual(self.cli("sandbox", "status")["active_l3_leases"], 0)
        self.assertNotEqual(self.job(command=f"echo fail > {ext}/l3_after.txt")["exit_code"], 0)
        # Verify all 4 toolchain L2 preset SBPL rules generate cleanly.
        builder = sb.SeatbeltProfileBuilder()
        spec = sb.PolicySpec(
            exec_id="abcdef1234567890", level="L2", workspace="demo", workspace_root=self.proj,
            cwd=self.proj, effective_home=Path(self.env["HOME"]), real_home=Path(self.env["HOME"]),
            bridge_root=self.prefix, bridge_state=self.state, private_tmpdir=self.tmp / "pt",
            presets=("xcode_swift", "metal_gpu", "chromium", "unreal"), allow_tls_mach=True,
        )
        sbpl, dargs = builder.build(spec)
        for token in ("AGXDeviceUserClient", "IOSurfaceRootUserClient", "com.apple.MTLCompilerService",
                      "com.apple.CARenderServer", "org\\.chromium\\.", "com.apple.trustd.agent"):
            self.assertIn(token, sbpl)
        self.assertTrue(dargs)

    def test_audit_remediations_security_regressions(self):
        import pty as pty_mod
        from gemini_bridge import local_violations as viols, local_approvals as appr
        home = Path(self.env["HOME"])
        # 1. Ancestor & persistence path protection in is_protected_write_target().
        for bad in (
            "/Users", "/opt/homebrew", "/private/etc", "/private/var",
            home, home / ".local", home / ".cargo", home / "go", home / "Library",
            home / "Library/LaunchAgents", home / "Applications",
            home / "Library/Application Support", home / "Library/pnpm",
            home / ".local/share/gemini-bridge-local-v1.1.0",
        ):
            self.assertTrue(
                viols.is_protected_write_target(bad, home_dirs=(home,), bridge_root=self.prefix, bridge_state=self.state),
                f"expected protected: {bad}",
            )
        # Allowed sibling dirs remain allowed.
        self.assertFalse(viols.is_protected_write_target("/private/var/folders/xx/yy/T/ok-dir", home_dirs=(home,)))
        self.assertFalse(viols.is_protected_write_target(home / "Library/Application Support/Epic/UnrealBuildTool", home_dirs=(home,)))
        # 2. Sibling v1.1.0 bridge state unreadable from L1 Seatbelt sandbox.
        sib_state = home / ".local/share/gemini-bridge-local-v1.1.0/state/daemon"
        sib_state.mkdir(parents=True, mode=0o700, exist_ok=True)
        (sib_state / "daemon.json").write_text('{"auth_token":"sib-secret"}')
        sib_probe = f"import pathlib; print(pathlib.Path({str(sib_state / 'daemon.json')!r}).read_text())"
        self.assertNotEqual(self.job(argv=[str(self.python), "-c", sib_probe])["exit_code"], 0)
        # 3. Case-insensitive APFS Beltdown + nested repo protection.
        nested_repo = self.proj / "subrepo"
        nested_repo.mkdir(exist_ok=True)
        run("/usr/bin/git", "init", "-q", nested_repo, env=self.env)
        for cmd in (
            "mkdir -p .VSCODE && touch .VSCODE/tasks.json",
            "echo x > .MCP.JSON",
            "mkdir -p .CLAUDE && echo x > .CLAUDE/settings.json",
            "touch subrepo/.git/hooks/pre-commit",
            "mkdir -p subrepo/.vscode && touch subrepo/.vscode/tasks.json",
        ):
            r = self.job(command=cmd)
            self.assertNotEqual(r["exit_code"], 0, f"expected blocked: {cmd} -> {r}")
        # 4. Host TTY isolation: non-PTY command cannot write to another /dev/ttys*.
        m_fd, s_fd = pty_mod.openpty()
        try:
            slave_path = os.ttyname(s_fd)
            tty_probe = self.job(command=f"echo pwn > {slave_path}")
            self.assertNotEqual(tty_probe["exit_code"], 0, tty_probe)
        finally:
            os.close(m_fd)
            os.close(s_fd)
        # 5. Chromium preset permits executing inside ms-playwright while ~/.cache/evil.sh stays blocked.
        pw_dir = home / "Library/Caches/ms-playwright"
        pw_dir.mkdir(parents=True, exist_ok=True)
        pw_bin = pw_dir / "probe.sh"
        pw_bin.write_text("#!/bin/sh\necho pw-exec-ok\n")
        pw_bin.chmod(0o755)
        self.assertNotEqual(self.job(command=str(pw_bin))["exit_code"], 0)
        self.cli("workspace", "set-sandbox", "demo", "--preset", "chromium")
        try:
            pw_ok = self.job(command=str(pw_bin))
            self.assertEqual((pw_ok["exit_code"], pw_ok["output"].strip()), (0, "pw-exec-ok"))
        finally:
            self.cli("workspace", "set-sandbox", "demo", "--clear-presets")
        # 6. L1 command does not pollute an empty $HOME with unused cache dirs.
        fresh_home = self.tmp / "empty-home"
        fresh_home.mkdir()
        from gemini_bridge import local_sandbox as sb
        backend = sb.SeatbeltBackend()
        spec = sb.PolicySpec(
            exec_id="0123456789abcdef", level="L1", workspace="demo", workspace_root=self.proj,
            cwd=self.proj, effective_home=fresh_home, real_home=fresh_home,
            bridge_root=self.prefix, bridge_state=self.state, private_tmpdir=self.tmp / "empty-pt",
        )
        launched = backend.prepare(spec, ["/bin/true"], {"HOME": str(fresh_home)})
        try:
            self.assertFalse((fresh_home / "go").exists())
            self.assertFalse((fresh_home / ".pnpm-store").exists())
            self.assertFalse((fresh_home / ".cargo").exists())
        finally:
            launched.cleanup()
        # 7. One-time fs_write ticket symlink swap TOCTOU rejected & ticket carries full cmd/env.
        local = Fixture()
        local.setUp()
        pool = sessions.Sessions(local.state, sessions.threading.Event())
        try:
            real_ext = self.tmp / "toctou-dir"
            real_ext.mkdir()
            alt_ext = self.tmp / "toctou-alt"
            alt_ext.mkdir()
            long_cmd = "echo " + ("x" * 350)
            elev = {"scope_type": "fs_write", "target": str(real_ext), "reason": "toctou test"}
            with patch.dict(os.environ, GEMINI_BRIDGE_APPROVAL_WAIT_SECONDS="0"):
                pend = pool.run_command(command=long_cmd, env={"MY_TEST_VAR": "abc"}, elevation=elev)
            tid = pend["ticket_id"]
            pub = pool.broker.status(tid)
            self.assertTrue(pub["command_truncated"])
            self.assertEqual(pub["command_full_length"], len(long_cmd))
            self.assertEqual(pub["env_overrides"].get("MY_TEST_VAR"), "abc")
            pool.broker.approve(tid, mode="once")
            shutil.rmtree(real_ext)
            real_ext.symlink_to(alt_ext)
            with self.assertRaisesRegex(ValueError, "unsafe_fs_write_target"):
                pool.run_command(command=long_cmd, env={"MY_TEST_VAR": "abc"}, approval_ticket_id=tid)
            # 8. Wildcard _scope_covered bug fix.
            self.assertTrue(pool._scope_covered("net_domain", "*.npmjs.org", [], ["*.npmjs.org"], [], False))
            self.assertFalse(pool._scope_covered("net_domain", "*.evil.org", [], ["*.npmjs.org"], [], False))
        finally:
            pool.kill_all()
            local.doCleanups()
        # 9. Interactive L0 send_input works when allow_ro_exec=True.
        ro_dir = self.tmp / "ro-tty-ws"
        ro_dir.mkdir()
        self.cli("workspace", "add", ro_dir, "--name", "rotty", "--access", "read_only")
        self.cli("workspace", "set-ro-exec", "rotty", "on")
        try:
            rs = self.job(workspace="rotty", command="read val; echo got-$val", wait_seconds=0.1)
            out = self.rpc("control_session", session_id=rs["session_id"], action="send_input",
                           input_text="hello\n", wait_seconds=1.5)
            self.assertIn("got-hello", out["output"])
        finally:
            self.cli("workspace", "remove", "rotty")
        # 10. LogStreamParser ignores fake MCP_SB tag in attacker-controlled target path.
        p_store = viols.ViolationStore()
        parser = viols.LogStreamParser(p_store)
        spoof = (
            b"2026-12-31 11:19:58.545 E  kernel[0:1] [com.apple.sandbox.reporting:violation] "
            b"Sandbox: cat(101) deny(1) file-read-data /tmp/MCP_SB:1111111111111111\n"
            b"MCP_SB:2222222222222222\n"
        )
        self.assertEqual(parser.feed(spoof), 1)
        self.assertEqual(p_store.get("1111111111111111"), [])
        self.assertEqual(len(p_store.get("2222222222222222")), 1)
        observation(audit_regressions="10/10 verified")


if __name__ == "__main__":
    unittest.main(verbosity=2)

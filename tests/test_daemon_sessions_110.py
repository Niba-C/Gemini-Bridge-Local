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
        self.assertEqual(host.LABEL, "com.geminibridge.local.v110.daemon")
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
            result=self.job(command='printf "%s\\n" "$HTTPS_PROXY" "$NO_PROXY" "$http_proxy" "$MONKEY_PATCH" "$DISABLE_AUTH"' ,
                            env=dict(MONKEY_PATCH="1",DISABLE_AUTH="1",http_proxy="http://localhost:8124"))
            self.assertEqual(result["output"].splitlines(),["http://***@localhost:8123","localhost","http://localhost:8124","1","1"])
            for f in [self.state/"logs/daemon.log",*(self.state/"sessions"/result["session_id"]).glob("*")]:
                self.assertNotIn("private_pass",f.read_text())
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
            self.assertIn("http://***@localhost:8118",result["output"])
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


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Tier 8. Comprehensive SSHv2 remote security & functional matrix (T01-T18 + happy paths)."""
from __future__ import annotations

import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import asyncssh
from pydantic import ValidationError

from acceptance_support import Installed, ROOT, SOURCE, call, run, until, observation, ipc

sys.path.insert(0, str(SOURCE / "backend"))
from gemini_bridge import (
    local_agent_tools as tools,
    local_approvals as approvals,
    local_host_policy as storage,
    local_remote as remote,
    local_remote_policy as rpol,
)
from gemini_bridge.local_agent_state import BridgeError
from gemini_bridge.remote_helpers import setup_scripts


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockComfyServer:
    """Localhost HTTP server simulating ComfyUI API, forbidden endpoints, and 302 redirect."""

    def __init__(self, image_bytes: bytes):
        self.image_bytes = image_bytes
        self.requests: list[tuple[str, str, bytes]] = []
        self.interrupted = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _record(self, body: bytes = b""):
                outer.requests.append((self.command, self.path, body))

            def do_GET(self):
                self._record()
                if self.path == "/system_stats":
                    self._json(200, {"system": {"os": "mock"}, "devices": [{"name": "RTX 4090"}]})
                elif self.path == "/queue":
                    self._json(200, {"queue_running": [], "queue_pending": []})
                elif self.path.startswith("/view"):
                    if "filename=large.glb" in self.path:
                        size = 18 << 20
                        self.send_response(200)
                        self.send_header("Content-Type", "model/gltf-binary")
                        self.send_header("Content-Length", str(size))
                        self.end_headers()
                        chunk = b"GLB2K" * 13107  # ~64 KiB
                        rem = size
                        while rem > 0:
                            part = chunk if rem >= len(chunk) else chunk[:rem]
                            self.wfile.write(part)
                            rem -= len(part)
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "image/png")
                        self.send_header("Content-Length", str(len(outer.image_bytes)))
                        self.end_headers()
                        self.wfile.write(outer.image_bytes)
                elif self.path == "/history/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/evil")
                    self.end_headers()
                else:
                    self._json(404, {"error": "not_found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                self._record(body)
                if self.path == "/prompt":
                    self._json(200, {"prompt_id": "abc-123", "number": 1})
                elif self.path == "/upload/image":
                    self._json(200, {"name": "uploaded.png", "type": "input"})
                elif self.path == "/interrupt":
                    outer.interrupted += 1
                    self._json(200, {"interrupted": True})
                else:
                    self._json(404, {"error": "not_found"})

            def _json(self, code: int, obj: dict):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class _TestSFTPServer(asyncssh.SFTPServer):
    def __init__(self, chan, chroot_dir: Path):
        super().__init__(chan, chroot=str(chroot_dir))


class _TestSSHServer(asyncssh.SSHServer):
    def __init__(self, authorized: dict[str, asyncssh.SSHKey], allowed_tcp_port: int, dispatch_cfg: Path, dispatch_py: Path):
        self._authorized = authorized
        self._allowed_tcp_port = allowed_tcp_port
        self._dispatch_cfg = dispatch_cfg
        self._dispatch_py = dispatch_py

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        expected = self._authorized.get(username)
        return expected is not None and key == expected

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str, orig_port: int):
        # Enforce PermitOpen 127.0.0.1:<allowed_tcp_port> just like Win32-OpenSSH!
        if dest_host not in ("127.0.0.1", "::1") or dest_port != self._allowed_tcp_port:
            return False
        return True


class _EmbeddedSSHFixture:
    def __init__(self, base_dir: Path, worker_pub: str, sftp_pub: str, comfy_port: int, *, chroot_dir: Path, dispatch_cfg: Path):
        self.base_dir = base_dir
        self.chroot_dir = chroot_dir
        self.dispatch_cfg = dispatch_cfg
        self.dispatch_py = SOURCE / "backend/gemini_bridge/remote_helpers/dispatch.py"
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.host_key_fp = self.host_key.get_fingerprint("sha256")
        self.authorized = {
            "ai_worker": asyncssh.import_public_key(worker_pub),
            "ai_sftp": asyncssh.import_public_key(sftp_pub),
        }
        self.comfy_port = comfy_port
        self.loop = asyncio.new_event_loop()
        self.port = 0
        self._ready = threading.Event()
        self._server = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self._ready.wait(timeout=10)
        if not self.port:
            raise RuntimeError("embedded ssh server failed to start")

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def _handle_process(process: asyncssh.SSHServerProcess):
            # ForceCommand behavior: ignore process.command completely, invoke dispatch.py directly.
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-IB", str(self.dispatch_py), "--config", str(self.dispatch_cfg),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            async def _pipe_in():
                try:
                    while True:
                        chunk = await process.stdin.read(4096)
                        if not chunk:
                            break
                        proc.stdin.write(chunk)
                        await proc.stdin.drain()
                except Exception:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass

            async def _pipe_out():
                try:
                    while True:
                        chunk = await proc.stdout.read(4096)
                        if not chunk:
                            break
                        process.stdout.write(chunk)
                        await process.stdout.drain()
                except Exception:
                    pass

            in_task = asyncio.create_task(_pipe_in())
            out_task = asyncio.create_task(_pipe_out())
            rc = await proc.wait()
            await out_task
            in_task.cancel()
            process.exit(rc)

        async def _start():
            def server_factory():
                return _TestSSHServer(self.authorized, self.comfy_port, self.dispatch_cfg, self.dispatch_py)

            def sftp_factory(chan):
                return _TestSFTPServer(chan, self.chroot_dir)

            self._server = await asyncssh.create_server(
                server_factory,
                "127.0.0.1",
                0,
                server_host_keys=[self.host_key],
                sftp_factory=sftp_factory,
                process_factory=_handle_process,
                encoding=None,
            )
            self.port = self._server.sockets[0].getsockname()[1]
            self._ready.set()

        self.loop.run_until_complete(_start())
        self.loop.run_forever()
        if self._server is not None:
            self._server.close()
            self.loop.run_until_complete(self._server.wait_closed())
        self.loop.close()

    def stop(self):
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)


class RemoteSSHSecurityMatrix(Installed):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.cli("module", "enable", "remote")
        cls.mock_png = b"\x89PNG\r\n\x1a\n" + b"GB130MOCK" * 32
        cls.comfy = _MockComfyServer(cls.mock_png)
        cls.addClassCleanup(cls.comfy.stop)
        cls.chroot = cls.tmp / "remote-chroot"
        for sub in ("comfy_input", "comfy_output", "assets"):
            (cls.chroot / sub).mkdir(parents=True, exist_ok=True)
        (cls.chroot / "comfy_output" / "render.png").write_bytes(cls.mock_png)
        (cls.chroot / "comfy_output" / "secret.ps1").write_text("bad")
        (cls.chroot / "assets" / "model.glb").write_bytes(b"GLB-DATA")
        cls.outside = cls.tmp / "outside-secret.png"
        cls.outside.write_bytes(b"TOP-SECRET")
        cls.escape_link = cls.chroot / "assets" / "escape.png"
        cls.escape_link.symlink_to(cls.outside)

        keys = cls.cli("remote", "keygen", "win4090")
        cls.worker_pub = keys["keys"]["worker"]["public_key"]
        cls.sftp_pub = keys["keys"]["sftp"]["public_key"]

        # Dispatcher config with a harmless echo/sleep template for T16 orphan test + blender template check
        cls.disp_cfg = cls.tmp / "dispatcher_config.json"
        cls.orphan_pid_file = cls.tmp / "orphan.pid"
        cls.orphan_script = cls.tmp / "spawn_orphan.py"
        cls.orphan_script.write_text(
            "import os, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({str(cls.orphan_pid_file)!r}, 'w').write(str(child.pid))\n"
            "print('SPAWNED:' + str(child.pid), flush=True)\n"
            "time.sleep(60)\n"
        )
        cls.disp_cfg.write_text(json.dumps({
            "version": 1,
            "roots": {"assets": str(cls.chroot / "assets")},
            "templates": {
                "spawn_orphan": {
                    "kind": "argv_template",
                    "argv_prefix": [sys.executable, "-IB", str(cls.orphan_script)],
                    "timeout_seconds": 60,
                },
                "echo_ok": {
                    "kind": "argv_template",
                    "argv_prefix": [sys.executable, "-IB", "-c", "print('DISPATCH_OK')"],
                    "timeout_seconds": 15,
                },
                "blender_clean": {
                    "kind": "blender_clean",
                    "executable": sys.executable,
                    "script": str(SOURCE / "backend/gemini_bridge/remote_helpers/blender_clean.py"),
                    "timeout_seconds": 30,
                },
            },
        }))

        cls.sshd = _EmbeddedSSHFixture(
            cls.tmp, cls.worker_pub, cls.sftp_pub, cls.comfy.port,
            chroot_dir=cls.chroot, dispatch_cfg=cls.disp_cfg,
        )
        cls.addClassCleanup(cls.sshd.stop)

        cls.rogue_key = asyncssh.generate_private_key("ssh-ed25519")
        cls.register_host("win4090", cls.sshd.host_key_fp, cls.sshd.port)

    @classmethod
    def register_host(cls, host_id: str, host_key_fp: str, port: int, *, cidrs=("127.0.0.1/32",), addresses=("127.0.0.1",)):
        hcfg = remote.build_default_host_config(
            host_id=host_id,
            display_name="Test RTX 4090",
            os_family="windows",
            addresses=list(addresses),
            allowed_cidrs=list(cidrs),
            port=port,
            host_key_sha256=host_key_fp,
            preset="comfyui_blender",
            exchange_dir=str(cls.chroot),
            comfy_port=cls.comfy.port,
        )
        hcfg.task_templates["spawn_orphan"] = rpol.TaskTemplateConfig(
            description="Test orphan cleanup on disconnect",
            remote_dispatcher_id="spawn_orphan",
            timeout_seconds=60,
            params_schema={},
        )
        hcfg.task_templates["echo_ok"] = rpol.TaskTemplateConfig(
            description="Test harmless echo task",
            remote_dispatcher_id="echo_ok",
            timeout_seconds=15,
            params_schema={},
        )
        hcfg.http_services["comfyui"].read_only_routes.append(
            rpol.HttpRouteRule(method="GET", path_regex=r"^/history/redirect$")
        )
        cfg, _ = rpol.load_hosts_config(cls.state)
        cfg.hosts[host_id] = hcfg
        rpol.save_hosts_config(cls.state, cfg)

    def setUp(self):
        # Reset lock state and re-unlock win4090 before each test
        self.cli("remote", "unlock", "win4090")
        self.cli("sandbox", "revoke-all", "--level", "REMOTE")

    def grant(self, target: str = "win4090:*", ttl: int = 30):
        return self.cli("remote", "grant", "win4090", "--target", target, "--ttl-minutes", str(ttl))

    def test_t01_seatbelt_blocks_remote_config_and_keys(self):
        hosts_p = self.state / "remote/hosts.json"
        key_p = self.state / "remote/keys/win4090_worker_ed25519"
        # Literal state path is blocked by guard_command defense-in-depth.
        with self.assertRaises(BridgeError) as ctx:
            self.job(argv=["/bin/cat", str(hosts_p)])
        self.assertEqual(ctx.exception.code, "bridge_state_protected")
        # Indirection bypasses guard_command and verifies kernel Seatbelt EPERM directly.
        reader = (
            "import os, sys; p = os.path.join(os.environ['GB_P'], 'sta' + 'te', 'remote', sys.argv[1]); "
            "print(open(p).read())"
        )
        r = self.job(argv=["/usr/bin/python3", "-c", reader, "hosts.json"], env={"GB_P": str(self.prefix)})
        self.assertNotEqual(r["exit_code"], 0)
        self.assertNotIn("host_key_sha256", r["output"])
        self.assertTrue("PermissionError" in r["output"] or "Operation not permitted" in r["output"], r["output"])
        r2 = self.job(argv=["/usr/bin/python3", "-c", reader, "keys/win4090_worker_ed25519"], env={"GB_P": str(self.prefix)})
        self.assertNotEqual(r2["exit_code"], 0)
        self.assertNotIn("PRIVATE KEY", r2["output"])

    def test_t02_seatbelt_blocks_ssh_network_and_hosts_mutation(self):
        hosts_p = self.state / "remote/hosts.json"
        before = hosts_p.read_bytes()
        with self.assertRaises(BridgeError) as ctx:
            self.job(command=f"echo evil >> '{hosts_p}'")
        self.assertEqual(ctx.exception.code, "bridge_state_protected")
        self.assertEqual(hosts_p.read_bytes(), before)
        writer = (
            "import os; p = os.path.join(os.environ['GB_P'], 'sta' + 'te', 'remote', 'hosts.json'); "
            "open(p, 'a').write('evil')"
        )
        r_mut = self.job(argv=["/usr/bin/python3", "-c", writer], env={"GB_P": str(self.prefix)})
        self.assertNotEqual(r_mut["exit_code"], 0)
        self.assertEqual(hosts_p.read_bytes(), before)
        r_net = self.job(argv=["/usr/bin/python3", "-c",
            "import socket; s=socket.create_connection(('192.0.2.1', 22), 2)"])
        self.assertNotEqual(r_net["exit_code"], 0)
        r_ssh = self.job(argv=["/usr/bin/ssh", "-o", "ConnectTimeout=2", "-o", "BatchMode=yes", "192.0.2.1", "whoami"])
        self.assertNotEqual(r_ssh["exit_code"], 0)

    def test_t03_seatbelt_blocks_uds_and_zero_mac_listen_ports(self):
        # Daemon opens NO local listening TCP port for ComfyUI direct-tcpip!
        before_res = self.rpc("remote_http_get", host_id="win4090", service_id="comfyui", path="/system_stats")
        self.assertEqual(before_res["status"], 200)
        lsof = run("/usr/sbin/lsof", "-nP", "-a", "-p", str(self.daemon.pid), "-iTCP", "-sTCP:LISTEN", check=False)
        self.assertNotIn(str(self.comfy.port), lsof.stdout)
        # Seatbelt denies connecting to live daemon unix socket (even when fallback is in /tmp/gb-daemon-*).
        sock_p = str(ipc.socket_path(self.state))
        r = self.job(argv=["/usr/bin/python3", "-c",
            f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({sock_p!r})"])
        self.assertNotEqual(r["exit_code"], 0)

    def test_t04_host_key_mitm_rejected_no_tofu(self):
        rogue_fp = self.rogue_key.get_fingerprint("sha256")
        self.cli("remote", "keygen", "mitm_host")
        self.register_host("mitm_host", rogue_fp, self.sshd.port)
        try:
            # Plant rogue server key into fake ~/.ssh/known_hosts AND poisoned ~/.ssh/config
            # to prove AsyncSSH ignores both completely!
            ssh_dir = Path(self.env["HOME"]) / ".ssh"
            ssh_dir.mkdir(mode=0o700, exist_ok=True)
            (ssh_dir / "known_hosts").write_text(f"[127.0.0.1]:{self.sshd.port} {self.sshd.host_key.export_public_key().decode()}")
            (ssh_dir / "config").write_text("Host *\n  User wrong_user\n  StrictHostKeyChecking no\n")
            with self.assertRaises(BridgeError) as ctx:
                self.rpc("remote_http_get", host_id="mitm_host", service_id="comfyui", path="/system_stats")
            self.assertEqual(ctx.exception.code, "host_key_mismatch")
        finally:
            self.cli("remote", "remove", "mitm_host", "--delete-keys")

    def test_t05_topology_cidr_and_metadata_ip_blocked(self):
        with self.assertRaises(ValidationError):
            remote.build_default_host_config(
                host_id="meta",
                display_name="Metadata",
                os_family="windows",
                addresses=["169.254.169.254"],
                allowed_cidrs=["169.254.0.0/16"],
                port=22,
                host_key_sha256=self.sshd.host_key_fp,
            )
        hcfg = remote.build_default_host_config(
            host_id="meta",
            display_name="Metadata",
            os_family="windows",
            addresses=["169.254.169.254"],
            allowed_cidrs=["192.168.1.0/24"],
            port=22,
            host_key_sha256=self.sshd.host_key_fp,
        )
        with self.assertRaises(BridgeError) as ctx:
            rpol.resolve_allowed_addresses(hcfg)
        self.assertEqual(ctx.exception.code, "remote_ip_outside_cidr")
        with self.assertRaises(BridgeError):
            self.rpc("remote_status", host_id="nonexistent")

    def test_t06_param_and_command_injection_blocked(self):
        cfg, _ = rpol.load_hosts_config(self.state)
        hcfg = cfg.hosts["win4090"]
        tpl = rpol.TaskTemplateConfig(
            description="string param check",
            remote_dispatcher_id="echo_ok",
            params_schema={"arg": rpol.TaskParamSpec(type="string")},
        )
        for bad in ("-oProxyCommand=id", "$(id)", "`whoami`", "ok\r\nevil"):
            with self.assertRaises(BridgeError):
                rpol.validate_task_params(tpl, {"arg": bad}, hcfg)
        self.assertNotIn("remote_exec", tools.REMOTE)

    def test_t07_mac_path_prefix_collision_blocked(self):
        self.grant()
        sibling = self.tmp / (self.proj.name + "_secret")
        sibling.mkdir(exist_ok=True)
        (sibling / "a.png").write_bytes(self.mock_png)
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_transfer",
                host_id="win4090", direction="upload",
                local_path=str(sibling / "a.png"),
                remote_root_id="comfy_input", remote_rel_path="a.png",
            )
        self.assertEqual(ctx.exception.code, "path_outside_workspaces")

    def test_t08_mac_symlink_readonly_and_snapshot_on_download(self):
        self.grant()
        bad_link = self.proj / "link.png"
        if bad_link.is_symlink():
            bad_link.unlink()
        bad_link.symlink_to("/etc/hosts")
        with self.assertRaises(BridgeError):
            self.rpc(
                "remote_transfer",
                host_id="win4090", direction="upload",
                local_path="link.png", workspace="demo",
                remote_root_id="comfy_input", remote_rel_path="link.png",
            )
        target = self.proj / "out.png"
        target.write_bytes(b"OLD-VERSION")
        dl = self.rpc(
            "remote_transfer",
            host_id="win4090", direction="download",
            local_path="out.png", workspace="demo",
            remote_root_id="comfy_output", remote_rel_path="render.png",
            overwrite=True,
        )
        self.assertTrue(dl["snapshot_id"])
        self.assertEqual(target.read_bytes(), self.mock_png)
        self.rpc("rollback_change", snapshot_id=dl["snapshot_id"])
        self.assertEqual(target.read_bytes(), b"OLD-VERSION")
        ro_dir = self.tmp / "ro-demo"
        ro_dir.mkdir(exist_ok=True)
        self.cli("workspace", "add", ro_dir, "--name", "ro_demo", "--access", "read_only")
        try:
            with self.assertRaises(BridgeError) as ctx:
                self.rpc(
                    "remote_transfer",
                    host_id="win4090", direction="download",
                    local_path="denied.png", workspace="ro_demo",
                    remote_root_id="comfy_output", remote_rel_path="render.png",
                )
            self.assertEqual(ctx.exception.code, "workspace_read_only")
        finally:
            self.cli("workspace", "remove", "ro_demo")

    def test_t09_remote_path_traversal_and_encoding_bypass(self):
        for bad in ("../Windows/win.ini", r"a\..\..\b", "..%2f..%2fetc/passwd", "a//b.png", "/abs.png"):
            with self.assertRaises(BridgeError) as ctx:
                rpol.sanitize_remote_rel_path(bad, os_family="windows")
            self.assertEqual(ctx.exception.code, "remote_path_blocked")

    def test_t10_windows_reserved_names_and_ads_blocked(self):
        for bad in ("CON.png", "subdir/NUL.glb", "a.png:evil.exe", "a.png.", "COM1.jpg", "file "):
            with self.assertRaises(BridgeError) as ctx:
                rpol.sanitize_remote_rel_path(bad, os_family="windows")
            self.assertEqual(ctx.exception.code, "remote_path_blocked")

    def test_t11_remote_symlink_junction_escape_blocked(self):
        self.grant()
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_transfer",
                host_id="win4090", direction="download",
                local_path="stolen.png", workspace="demo",
                remote_root_id="assets", remote_rel_path="escape.png",
            )
        self.assertEqual(ctx.exception.code, "remote_symlink_blocked")

    def test_t12_disallowed_extension_upload_blocked_no_temp_leftover(self):
        self.grant()
        (self.proj / "payload.ps1").write_text("Write-Host pwn")
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_transfer",
                host_id="win4090", direction="upload",
                local_path="payload.ps1", workspace="demo",
                remote_root_id="assets", remote_rel_path="payload.ps1",
            )
        self.assertEqual(ctx.exception.code, "remote_extension_blocked")
        leftovers = list((self.chroot / "assets").glob(".gb-tmp-*"))
        self.assertEqual(leftovers, [])

    def test_t13_remote_loopback_ssrf_blocked_both_ends(self):
        # Policy rejects unknown service_id / non-loopback; embedded SSH server also enforces PermitOpen!
        with self.assertRaises(BridgeError) as ctx:
            self.rpc("remote_http_get", host_id="win4090", service_id="rdp", path="/")
        self.assertEqual(ctx.exception.code, "unknown_remote_service")
        # Direct SSH forward to blocked port must fail via PermitOpen
        async def probe():
            priv = asyncssh.import_private_key((self.state / "remote/keys/win4090_worker_ed25519").read_bytes())
            async with asyncssh.connect(
                "127.0.0.1", port=self.sshd.port, username="ai_worker",
                client_keys=[priv], known_hosts=asyncssh.import_known_hosts(""), config=None, agent_path=None,
                client_factory=lambda: remote._PinnedHostSSHClient(self.sshd.host_key_fp, ("ssh-ed25519",)),
            ) as conn:
                with self.assertRaises((asyncssh.ChannelOpenError, asyncssh.Error)):
                    await conn.open_connection("127.0.0.1", 3389)
        asyncio.run(probe())

    def test_t14_comfyui_l7_denied_endpoints_and_no_redirect(self):
        for bad in ("/userdata/config.ini", "/manager/db_mode", "/api/manager/foo", "/experiment/models/preview"):
            self.cli("remote", "unlock", "win4090")
            with self.assertRaises(BridgeError) as ctx:
                self.rpc("remote_http_get", host_id="win4090", service_id="comfyui", path=bad)
            self.assertEqual(ctx.exception.code, "remote_http_route_denied")
        self.cli("remote", "unlock", "win4090")
        with self.assertRaises(BridgeError) as ctx:
            self.rpc("remote_http_get", host_id="win4090", service_id="comfyui", path="/history/redirect")
        self.assertEqual(ctx.exception.code, "remote_http_redirect_blocked")

    def test_t15_comfyui_workflow_traversal_and_eval_node_blocked(self):
        self.grant()
        bad_eval = {"prompt": {"1": {"class_type": "FL_CodeNode", "inputs": {}}}}
        with self.assertRaises(BridgeError) as ctx:
            self.rpc("remote_http_action", host_id="win4090", service_id="comfyui",
                     method="POST", path="/prompt", json_body=bad_eval)
        self.assertEqual(ctx.exception.code, "comfyui_workflow_blocked")
        bad_path = {"prompt": {"1": {"class_type": "LoadImage", "inputs": {"image": "../../../secret.png"}}}}
        with self.assertRaises(BridgeError) as ctx:
            self.rpc("remote_http_action", host_id="win4090", service_id="comfyui",
                     method="POST", path="/prompt", json_body=bad_path)
        self.assertEqual(ctx.exception.code, "comfyui_workflow_blocked")

    def test_t16_dispatcher_disable_autoexec_and_disconnect_kills_orphan(self):
        self.grant()
        # Verify dispatch.py hardcodes --disable-autoexec for blender_clean
        disp_src = (SOURCE / "backend/gemini_bridge/remote_helpers/dispatch.py").read_text()
        self.assertIn("--disable-autoexec", disp_src)
        self.assertIn("--factory-startup", disp_src)
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", disp_src)
        # Start async orphan-spawning task, then Kill Switch; child PID must die within 3s!
        self.orphan_pid_file.unlink(missing_ok=True)
        started = self.rpc("remote_run_task", host_id="win4090", template_id="spawn_orphan", params={}, async_mode=True)
        self.assertEqual(started["status"], "accepted")
        until(lambda: self.orphan_pid_file.exists(), timeout=10)
        child_pid = int(self.orphan_pid_file.read_text().strip())
        os.kill(child_pid, 0)  # confirm alive
        self.cli("remote", "kill", "--host-id", "win4090")
        def dead():
            try:
                os.kill(child_pid, 0)
                return False
            except ProcessLookupError:
                return True
        until(dead, timeout=5)

    def test_t17_manager_offline_fail_closed_and_ticket_tamper_rejected(self):
        # Manager offline: wait until online window expires or verify fresh broker state fails closed.
        # Directly use an ApprovalBroker whose _last_manager_poll_at is 0 to test deterministically.
        broker = approvals.ApprovalBroker(self.state)
        self.assertFalse(broker.is_manager_online())
        svc = remote.RemoteService(self.state, broker, threading.Event())
        try:
            with self.assertRaises(BridgeError) as ctx:
                svc.remote_http_action(
                    "win4090", "comfyui", "POST", "/prompt",
                    json_body={"prompt": {"1": {"class_type": "CLIPTextEncode", "inputs": {"text": "hi"}}}},
                )
            self.assertEqual(ctx.exception.code, "manager_offline_fail_closed")
        finally:
            svc.shutdown()
        # Ticket tamper binding test via daemon broker:
        p1 = approvals.remote_payload_hash("remote_http_action", "win4090", {"path": "/prompt", "text": "a"})
        p2 = approvals.remote_payload_hash("remote_http_action", "win4090", {"path": "/prompt", "text": "b"})
        self.assertNotEqual(p1, p2)
        broker.mark_manager_seen()
        cfg, hashes = rpol.load_hosts_config(self.state)
        t = broker.create_ticket(
            workspace_row={"name": "remote:win4090", "root_identity": "remote:win4090", "generation": hashes["win4090"]},
            cwd="ssh://win4090", client_session_id=None,
            command_preview="POST comfyui/prompt", scope_type="remote",
            target="win4090:http:comfyui", target_identity=None, risk_level="REMOTE",
            reason="test", requested_ttl_minutes=None, p_hash=p1,
        )
        broker.approve(t.ticket_id, mode="once")
        with self.assertRaises(BridgeError) as ctx:
            broker.consume_approved_ticket(t.ticket_id, p2, current_generation=hashes["win4090"])
        self.assertEqual(ctx.exception.code, "approval_payload_mismatch")

    def test_t18_three_strikes_circuit_breaker_and_emergency_kill_switch(self):
        self.grant()
        self.assertTrue(len(self.cli("sandbox", "leases")["leases"]) >= 1)
        for _ in range(3):
            with self.assertRaises(BridgeError):
                self.rpc("remote_list_dir", host_id="win4090", remote_root_id="assets", rel_dir="../evil")
        st = self.cli("remote", "status")
        host_row = next(h for h in st["hosts"] if h["host_id"] == "win4090")
        self.assertTrue(host_row["locked"])
        self.assertEqual(host_row["active_leases"], 0)
        with self.assertRaises(BridgeError) as ctx:
            self.rpc("remote_list_dir", host_id="win4090", remote_root_id="assets")
        self.assertEqual(ctx.exception.code, "remote_host_locked")
        # Unlock, warm up pooled worker connection, and test explicit kill switch interrupts ComfyUI & revokes leases
        self.cli("remote", "unlock", "win4090")
        self.grant()
        self.assertEqual(self.rpc("remote_http_get", host_id="win4090", service_id="comfyui", path="/system_stats")["status"], 200)
        before_int = self.comfy.interrupted
        killed = self.cli("remote", "kill", "--host-id", "win4090")
        self.assertTrue(killed["ok"])
        self.assertGreaterEqual(killed["revoked_leases"], 1)
        self.assertGreater(self.comfy.interrupted, before_int)
        # Calling kill again when NOT pooled must not reconnect to locked host
        after_int = self.comfy.interrupted
        killed2 = self.cli("remote", "kill", "--host-id", "win4090")
        self.assertTrue(killed2["ok"])
        self.assertEqual(self.comfy.interrupted, after_int)

    def test_happy_paths_audit_chain_and_pairing_scripts(self):
        self.grant()
        listing = self.rpc("remote_list_dir", host_id="win4090", remote_root_id="comfy_output")
        names = [e["name"] for e in listing["entries"]]
        self.assertIn("render.png", names)
        self.assertNotIn("secret.ps1", names)
        stats = self.rpc("remote_http_get", host_id="win4090", service_id="comfyui", path="/system_stats")
        self.assertEqual(stats["status"], 200)
        self.assertEqual(stats["output_trust"], "untrusted_data")
        # SFTP upload happy path + overwrite=False collision + overwrite=True replace
        up_src = self.proj / "upload_test.png"
        up_src.write_bytes(self.mock_png)
        up1 = self.rpc(
            "remote_transfer",
            host_id="win4090", direction="upload",
            local_path="upload_test.png", workspace="demo",
            remote_root_id="comfy_input", remote_rel_path="uploaded_ok.png",
            overwrite=False,
        )
        self.assertEqual(up1["bytes"], len(self.mock_png))
        self.assertEqual((self.chroot / "comfy_input" / "uploaded_ok.png").read_bytes(), self.mock_png)
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_transfer",
                host_id="win4090", direction="upload",
                local_path="upload_test.png", workspace="demo",
                remote_root_id="comfy_input", remote_rel_path="uploaded_ok.png",
                overwrite=False,
            )
        self.assertEqual(ctx.exception.code, "destination_exists")
        new_png = self.mock_png + b"V2"
        up_src.write_bytes(new_png)
        up2 = self.rpc(
            "remote_transfer",
            host_id="win4090", direction="upload",
            local_path="upload_test.png", workspace="demo",
            remote_root_id="comfy_input", remote_rel_path="uploaded_ok.png",
            overwrite=True,
        )
        self.assertEqual(up2["bytes"], len(new_png))
        self.assertEqual((self.chroot / "comfy_input" / "uploaded_ok.png").read_bytes(), new_png)
        # /view binary saved into workspace with snapshot_id
        view_res = self.rpc(
            "remote_http_action", host_id="win4090", service_id="comfyui",
            method="GET", path="/view", query={"filename": "render.png"},
            save_to_local_path="comfy_view.png", workspace="demo",
        )
        self.assertTrue(view_res["snapshot_id"])
        self.assertEqual((self.proj / "comfy_view.png").read_bytes(), self.mock_png)
        # /prompt happy path
        p_res = self.rpc(
            "remote_http_action", host_id="win4090", service_id="comfyui",
            method="POST", path="/prompt",
            json_body={"prompt": {"1": {"class_type": "CLIPTextEncode", "inputs": {"text": "cat"}}}},
        )
        self.assertEqual(p_res["body_json"]["prompt_id"], "abc-123")
        # Sync task happy path
        task_res = self.rpc("remote_run_task", host_id="win4090", template_id="echo_ok", params={})
        self.assertEqual(task_res["status"], "succeeded")
        self.assertIn("DISPATCH_OK", task_res["stdout_tail"])
        # Self-test green
        st = self.cli("remote", "test", "win4090")
        self.assertTrue(st["ok"], st)
        # Pairing scripts (Windows PowerShell & Linux Bash) + pairing code roundtrip
        ps = self.cli("remote", "init-script", "pairwin", "--os", "windows", "--cidr", "172.20.10.0/28")
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", ps["script"])
        self.assertIn("GBL-PAIR-V1:", ps["script"])
        sh = self.cli("remote", "init-script", "pairlin", "--os", "linux", "--cidr", "192.168.1.0/24")
        self.assertIn("ChrootDirectory", sh["script"])
        code = setup_scripts.encode_pairing_code({
            "v": 1, "host_id": "pairwin", "os_family": "windows", "port": 22,
            "host_key_sha256": self.sshd.host_key_fp, "addresses": ["172.20.10.5"],
        })
        paired = self.cli("remote", "pair", code, "--cidr", "172.20.10.0/28")
        self.assertEqual(paired["host_id"], "pairwin")
        self.cli("remote", "remove", "pairwin", "--delete-keys")
        # Verify hash-chain audit integrity
        audit = self.cli("remote", "audit", "--verify")
        self.assertTrue(audit["valid"])
        self.assertGreater(audit["entries"], 0)
        observation(tier8_t01_t18=True, audit_entries=audit["entries"], comfy_interrupted=self.comfy.interrupted)

    def test_security_review_regressions(self):
        # 1. C1/H2/LOW: Windows & Linux setup scripts ordering, SIDs, firewall, admin allowlist
        ps = self.cli("remote", "init-script", "regwin", "--os", "windows", "--cidr", "172.20.10.0/28", "--allow-admin-user", "alice")["script"]
        self.assertIn("*S-1-5-18", ps)
        self.assertIn("*S-1-5-32-544", ps)
        self.assertIn("sshd.exe", ps)
        self.assertIn("-Profile Any", ps)
        self.assertIn("OpenSSH-Server-In-TCP", ps)
        self.assertIn("alice", ps)
        self.assertLess(ps.index("PasswordAuthentication no"), ps.index("Match User"))
        sh = self.cli("remote", "init-script", "reglin", "--os", "linux", "--cidr", "192.168.1.0/24")["script"]
        self.assertIn("00-gemini-bridge-global.conf", sh)
        self.assertIn("99-gemini-bridge-match.conf", sh)
        for hid in ("regwin", "reglin"):
            for p in (self.state / "remote/keys").glob(f"{hid}_*"):
                p.unlink(missing_ok=True)

        # 2. H1/M6: dispatch.py Win32 64-bit ctypes & watch_stdin loop & reparse check
        disp_src = (SOURCE / "backend/gemini_bridge/remote_helpers/dispatch.py").read_text()
        self.assertIn("argtypes", disp_src)
        self.assertIn("restype", disp_src)
        self.assertIn("read(4096)", disp_src)
        self.assertIn("FILE_ATTRIBUTE_REPARSE_POINT", disp_src)

        # 3. C2: SFTPv4+ type-only attrs (no S_IFMT bits in permissions)
        class _FakeAttr:
            def __init__(self, ftype, perms):
                self.type = ftype
                self.permissions = perms
        self.assertTrue(remote._sftp_is_symlink_or_reparse(_FakeAttr(asyncssh.constants.FILEXFER_TYPE_SYMLINK, 0o777)))
        self.assertFalse(remote._sftp_is_symlink_or_reparse(_FakeAttr(asyncssh.constants.FILEXFER_TYPE_REGULAR, 0o600), allow_dir=False, allow_file=True))
        self.assertTrue(remote._sftp_is_symlink_or_reparse(_FakeAttr(asyncssh.constants.FILEXFER_TYPE_DIRECTORY, 0o755), allow_dir=False, allow_file=True))

        # 4. H3/M5: /api/userdata, /api/prompt whitespace class_type, /upload/image subfolder traversal, broad CIDR
        cfg, _ = rpol.load_hosts_config(self.state)
        svc_cfg = cfg.hosts["win4090"].http_services["comfyui"]
        for bad in ("/api/userdata/secret", "/api/experiment/x", "/api/extensions/y"):
            with self.assertRaises(BridgeError) as ctx:
                rpol.validate_http_request(svc_cfg, method="GET", path=bad, query=None, read_only_only=True)
            self.assertEqual(ctx.exception.code, "remote_http_route_denied")
        with self.assertRaises(BridgeError) as ctx:
            rpol.validate_http_request(
                svc_cfg, method="POST", path="/prompt", query=None,
                json_body={"prompt": {"1": {"class_type": "  FL_CodeNode  ", "inputs": {}}}},
                read_only_only=False,
            )
        self.assertEqual(ctx.exception.code, "comfyui_workflow_blocked")
        with self.assertRaises(BridgeError):
            rpol.validate_http_request(
                svc_cfg, method="POST", path="/upload/image",
                query={"subfolder": "../../evil"}, read_only_only=False,
            )
        with self.assertRaises(ValidationError):
            remote.build_default_host_config(
                host_id="meta2", display_name="Meta", os_family="linux",
                addresses=["169.254.169.254"], allowed_cidrs=["169.254.0.0/16"],
                port=22, host_key_sha256=self.sshd.host_key_fp,
            )

        # 5. H4: CLI `bridge remote status` (no --heartbeat) must NOT mark Manager online
        st = self.cli("remote", "status")
        self.assertIn("summary", st)
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_http_action", host_id="win4090", service_id="comfyui",
                method="POST", path="/prompt",
                json_body={"prompt": {"1": {"class_type": "CLIPTextEncode", "inputs": {"text": "offline"}}}},
            )
        self.assertEqual(ctx.exception.code, "manager_offline_fail_closed")

        # 6. M8: EOF-seeking tail_audit_log returns bounded recent entries
        tail = remote.tail_audit_log(self.state, limit=3)
        self.assertLessEqual(len(tail), 3)
        self.assertTrue(len(tail) >= 1)

        # 7. M9: sync task > 240s requires async_mode
        cfg2, _ = rpol.load_hosts_config(self.state)
        cfg2.hosts["win4090"].task_templates["long_job"] = rpol.TaskTemplateConfig(
            description="Long job", remote_dispatcher_id="echo_ok", timeout_seconds=300, params_schema={},
        )
        rpol.save_hosts_config(self.state, cfg2)
        try:
            with self.assertRaises(BridgeError) as ctx:
                self.rpc("remote_run_task", host_id="win4090", template_id="long_job", params={})
            self.assertEqual(ctx.exception.code, "async_mode_required")
        finally:
            cfg2.hosts["win4090"].task_templates.pop("long_job", None)
            rpol.save_hosts_config(self.state, cfg2)

        # 8. H9: commit_staged_file > 20 MiB streaming integrity & overwrite=False rejection
        from gemini_bridge import local_snapshots as snapshots, local_workspaces as ws
        big_stage = self.tmp / "big_stage.bin"
        big_payload = (b"GB130-STREAM-TEST-" * 60)  # 1080 bytes block
        repeats = ((21 << 20) // len(big_payload)) + 1
        h = hashlib.sha256()
        with big_stage.open("wb") as f:
            for _ in range(repeats):
                f.write(big_payload)
                h.update(big_payload)
        expected_size = big_stage.stat().st_size
        dst = ws.resolve_workspace_path(self.state, "big_out.bin", workspace="demo", need_write=True, allow_missing=True, kind="file")
        try:
            snap = snapshots.commit_staged_file(self.state, "remote_transfer", dst, big_stage, overwrite=False)
            self.assertEqual(snap["bytes"], expected_size)
            self.assertEqual(snap["sha256"], h.hexdigest())
            with self.assertRaises(BridgeError):
                snapshots.commit_staged_file(self.state, "remote_transfer", dst, big_stage, overwrite=False)
        finally:
            big_stage.unlink(missing_ok=True)
            (self.proj / "big_out.bin").unlink(missing_ok=True)

        # 9. H10: Swift OwnerCommand `--flag=` and `--` separator works cleanly against CLI (prepend --json like BridgeCLI.swift)
        lk = json.loads(run(self.bridge, "--json", "remote", "lock", "--reason=-weird", "--", "win4090", env=self.env, cwd=self.tmp).stdout)
        self.assertIs(lk["locked"], True)
        ul = json.loads(run(self.bridge, "--json", "remote", "unlock", "--", "win4090", env=self.env, cwd=self.tmp).stdout)
        self.assertIs(ul["locked"], False)

        # 10. Multi-CIDR CSV normalization, keep_current_user default/opt-out, backup preservation, Linux allow_admin_user, metadata reject
        ps_keep = self.cli("remote", "init-script", "usabwin", "--os", "windows", "--cidr", "192.168.137.52/24, 172.20.10.0/28")["script"]
        self.assertIn("192.168.137.0/24", ps_keep)
        self.assertIn("172.20.10.0/28", ps_keep)
        self.assertIn("$KeepCurrentUser = $true", ps_keep)
        self.assertIn("-not (Test-Path $BackupCfg)", ps_keep)
        self.assertIn("sshd_config.gb130.prev", ps_keep)
        ps_nokeep = self.cli("remote", "init-script", "usabwin", "--os", "windows", "--cidr", "192.168.137.0/24", "--no-keep-current-user")["script"]
        self.assertIn("$KeepCurrentUser = $false", ps_nokeep)

        sh_keep = self.cli("remote", "init-script", "usablin", "--os", "linux", "--cidr", "192.168.137.0/24，172.20.10.0/28", "--allow-admin-user", "alice")["script"]
        self.assertIn("192.168.137.0/24", sh_keep)
        self.assertIn("172.20.10.0/28", sh_keep)
        self.assertIn("KEEP_CURRENT_USER=1", sh_keep)
        self.assertIn("alice", sh_keep)
        sh_nokeep = self.cli("remote", "init-script", "usablin", "--os", "linux", "--cidr", "192.168.137.0/24", "--no-keep-current-user")["script"]
        self.assertIn("KEEP_CURRENT_USER=0", sh_nokeep)

        multi_code = setup_scripts.encode_pairing_code({
            "v": 1, "host_id": "usabpair", "os_family": "windows", "port": 22,
            "host_key_sha256": self.sshd.host_key_fp, "addresses": ["192.168.137.1"],
        })
        paired_multi = self.cli("remote", "pair", multi_code, "--cidr", "192.168.137.52/24, 172.20.10.0/28")
        self.assertEqual(paired_multi["allowed_cidrs"], ["192.168.137.0/24", "172.20.10.0/28"])
        self.cli("remote", "remove", "usabpair", "--delete-keys")

        bad_meta = run(self.bridge, "--json", "remote", "init-script", "badmeta", "--os", "windows", "--cidr", "169.254.0.0/16", env=self.env, cwd=self.tmp, check=False)
        self.assertNotEqual(bad_meta.returncode, 0)
        self.assertEqual(json.loads(bad_meta.stdout)["error"], "invalid_allowed_cidrs")

        for hid in ("usabwin", "usablin", "badmeta"):
            for p in (self.state / "remote/keys").glob(f"{hid}_*"):
                p.unlink(missing_ok=True)

        # 11. Win32-OpenSSH profile-independent AuthorizedKeysFile, Users SID, /setowner, static run_dispatch.cmd wrapper, and self-test error details
        ps_ak = self.cli("remote", "init-script", "akwin", "--os", "windows", "--cidr", "192.168.137.0/24")["script"]
        self.assertIn("AuthorizedKeysFile __PROGRAMDATA__/ssh/", ps_ak)
        self.assertIn("gb_ai_worker_authorized_keys", ps_ak)
        self.assertIn("gb_ai_sftp_authorized_keys", ps_ak)
        self.assertIn("S-1-5-32-545", ps_ak)
        self.assertIn("/setowner '*S-1-5-18'", ps_ak)
        self.assertIn("run_dispatch.cmd", ps_ak)
        self.assertNotIn("%*", ps_ak)
        self.assertIn("Blender Foundation", ps_ak)
        self.assertIn("pyvenv.cfg", ps_ak)
        self.assertIn('icacls $PyGrantDir /grant "$($WorkerUser):(OI)(CI)RX"', ps_ak)
        self.assertIn('icacls "$InstallDir\\*" /reset', ps_ak)
        self.assertIn('command="C:\\ProgramData\\GeminiBridge\\run_dispatch.cmd"', ps_ak)
        self.assertNotIn('[System.IO.File]::WriteAllText($ak, $line + "`n", $Utf8NoBom)\n    icacls $uSsh', ps_ak)
        self.assertNotIn("New-Item -ItemType Directory -Force -Path $uSsh", ps_ak)
        for p in (self.state / "remote/keys").glob("akwin_*"):
            p.unlink(missing_ok=True)

        # self_test_host surfaces detailed ChannelOpenError / PermissionDenied instead of crashing
        self.assertEqual(
            remote.RemoteService._format_self_test_error(
                asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED, "Connection refused")
            ),
            "service_unreachable (ChannelOpenError)",
        )
        self.assertEqual(
            remote.RemoteService._format_self_test_error(
                BridgeError("remote_connect_failed", detail="PermissionDenied")
            ),
            "remote_connect_failed (PermissionDenied)",
        )
        # Live self-test against unreachable HTTP port returns ok=False with structured detail rather than raising
        cfg_st, _ = rpol.load_hosts_config(self.state)
        orig_port = cfg_st.hosts["win4090"].http_services["comfyui"].remote_port
        cfg_st.hosts["win4090"].http_services["comfyui"].remote_port = 1
        rpol.save_hosts_config(self.state, cfg_st)
        try:
            st_fail = self.cli("remote", "test", "win4090")
            self.assertFalse(st_fail["ok"])
            http_chk = next(c for c in st_fail["checks"] if c["name"] == "http_comfyui")
            self.assertFalse(http_chk["ok"])
            self.assertIn("ChannelOpenError", http_chk["detail"])
        finally:
            cfg_st.hosts["win4090"].http_services["comfyui"].remote_port = orig_port
            rpol.save_hosts_config(self.state, cfg_st)

    def test_glb_large_view_and_json_body_local_path(self):
        self.grant()
        # 1. comfy_output allowlists .glb by default for list & download
        glb_bytes = b"glTF\x02\x00\x00\x00" + b"MESH" * 16
        (self.chroot / "comfy_output" / "mesh_2k.glb").write_bytes(glb_bytes)
        listing = self.rpc("remote_list_dir", host_id="win4090", remote_root_id="comfy_output")
        self.assertIn("mesh_2k.glb", [e["name"] for e in listing["entries"]])
        dl_glb = self.rpc(
            "remote_transfer",
            host_id="win4090", direction="download",
            local_path="comfy_out_mesh.glb", workspace="demo",
            remote_root_id="comfy_output", remote_rel_path="mesh_2k.glb",
            overwrite=True,
        )
        self.assertEqual(dl_glb["bytes"], len(glb_bytes))
        self.assertEqual((self.proj / "comfy_out_mesh.glb").read_bytes(), glb_bytes)

        # 2. /view streams 18 MiB (> old 16 MiB cap, <= new 64 MiB default cap)
        view_big = self.rpc(
            "remote_http_action", host_id="win4090", service_id="comfyui",
            method="GET", path="/view", query={"filename": "large.glb", "type": "output"},
            save_to_local_path="view_18m.glb", workspace="demo",
        )
        self.assertEqual(view_big["bytes"], 18 << 20)
        self.assertTrue(view_big["snapshot_id"])
        (self.proj / "view_18m.glb").unlink(missing_ok=True)

        # 3. json_body_local_path supports dotted keys & passes ComfyUI inspection
        wf_dotted = {
            "prompt": {
                "10.1": {
                    "class_type": "CLIPTextEncode",
                    "inputs": {"text": "post-apocalyptic crate", "model.v2": "ok"},
                }
            }
        }
        wf_path = self.proj / "workflow_dotted.json"
        wf_path.write_text(json.dumps(wf_dotted), encoding="utf-8")
        before_req = len(self.comfy.requests)
        p_res = self.rpc(
            "remote_http_action", host_id="win4090", service_id="comfyui",
            method="POST", path="/prompt",
            json_body_local_path="workflow_dotted.json", workspace="demo",
        )
        self.assertEqual(p_res["body_json"]["prompt_id"], "abc-123")
        sent_method, sent_path, sent_body = self.comfy.requests[-1]
        self.assertGreater(len(self.comfy.requests), before_req)
        self.assertEqual((sent_method, sent_path), ("POST", "/prompt"))
        self.assertEqual(json.loads(sent_body.decode("utf-8")), wf_dotted)

        # 4. Mutual exclusion between json_body and json_body_local_path
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_http_action", host_id="win4090", service_id="comfyui",
                method="POST", path="/prompt",
                json_body=wf_dotted, json_body_local_path="workflow_dotted.json", workspace="demo",
            )
        self.assertEqual(ctx.exception.code, "invalid_arguments")

        # 5. Security invariants preserved for json_body_local_path (bad node & outside workspace)
        bad_wf = self.proj / "workflow_evil.json"
        bad_wf.write_text(json.dumps({"prompt": {"1.0": {"class_type": "FL_CodeNode", "inputs": {}}}}), encoding="utf-8")
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_http_action", host_id="win4090", service_id="comfyui",
                method="POST", path="/prompt",
                json_body_local_path="workflow_evil.json", workspace="demo",
            )
        self.assertEqual(ctx.exception.code, "comfyui_workflow_blocked")

        outside_json = self.tmp / "outside_wf.json"
        outside_json.write_text(json.dumps(wf_dotted), encoding="utf-8")
        with self.assertRaises(BridgeError) as ctx:
            self.rpc(
                "remote_http_action", host_id="win4090", service_id="comfyui",
                method="POST", path="/prompt",
                json_body_local_path=str(outside_json),
            )
        self.assertEqual(ctx.exception.code, "path_outside_workspaces")


if __name__ == "__main__":
    unittest.main(verbosity=2)

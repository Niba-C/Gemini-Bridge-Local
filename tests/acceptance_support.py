"""Every filesystem, process, launchd and editor test uses a fresh private prefix."""
from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get("GB130_TEST_SOURCE", str(ROOT / "src"))).resolve()
sys.path.insert(0, str(SOURCE / "backend"))
from gemini_bridge import local_agent_state as state_api, local_host_policy as storage
from gemini_bridge import local_daemon_ipc as ipc, local_workspaces as ws


def run(*cmd, check=True, env=None, timeout=180, cwd=None, **kwargs):
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and proc.returncode:
        raise AssertionError(f"{cmd[:4]} exit {proc.returncode}\n{proc.stdout[-2000:]}\n{proc.stderr[-3500:]}")
    return proc


def until(func, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = func()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError("timeout waiting for " + str(func))


def pdf_bytes():
    """Tiny two-page PDF 1.4, with standard fonts, cross-reference table and real text."""
    parts = [b"<< /Type /Catalog /Pages 2 0 R >>",
             b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>"]
    for content in (6, 7):
        parts.append((f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 320 180] "
                      f"/Contents {content} 0 R /Resources << /Font << /F1 5 0 R >> >> >>").encode())
    parts.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for label in (b"First local page", b"Second page 42"):
        stream = b"BT /F1 22 Tf 22 90 Td (" + label + b") Tj ET\n"
        parts.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"endstream")
    out = b"%PDF-1.4\n"
    offsets = []
    for i, part in enumerate(parts, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + part + b"\nendobj\n"
    start = len(out)
    out += b"xref\n0 8\n0000000000 65535 f \n"
    out += b"".join(b"%010d 00000 n \n" % p for p in offsets)
    return out + b"trailer << /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % start


def png_bytes(width=80, height=60):
    from gemini_bridge.local_image_tools import png
    return png(width, [bytes([i % 256, 70, 183]) * width for i in range(height)])


def observation(**fields):
    print("\nOBS " + json.dumps(fields, ensure_ascii=False), flush=True)


def temp_dir(case, label="unit", *, shared=False):
    path = Path(tempfile.mkdtemp(prefix="gb130-" + label + "-")).resolve()
    cleanup = case.addClassCleanup if shared else case.addCleanup
    cleanup(shutil.rmtree, path)
    return path


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self)
        self.home = self.tmp / "home"
        self.home.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.home)}))
        self.prefix = self.tmp / "prefix"
        self.state = self.prefix / "state"
        self.state.mkdir(mode=0o700, parents=True)
        self.proj = self.tmp / "project"
        self.proj.mkdir()
        installation = uuid.uuid4().hex
        storage.save(self.state / "workspace-mode.json", {"installation": installation})
        state_api.initialize(self.state, installation)
        ws.add_workspace(self.state, self.proj, name="demo", access="workspace")


def isolated_env(base):
    home, tmp = base/"home", base/"tmp"
    home.mkdir(mode=0o700, exist_ok=True)
    tmp.mkdir(mode=0o700, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GEMINI_", "GIT_", "PYTHONPATH"))}
    env.update(HOME=str(home), TMPDIR=str(tmp), PYTHONDONTWRITEBYTECODE="1", UV_PYTHON_DOWNLOADS="never",
               UV_OFFLINE="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    if not env.get("UV_CACHE_DIR"):
        shutil.copytree(ROOT/"vendor/uv-offline-cache", base/"uv-cache", symlinks=True)
        env["UV_CACHE_DIR"] = str(base/"uv-cache")
    return env


def seatbelt(queue, project=None):
    # Explicitly deny the connector the workspace itself; only the host may read or write it.
    profile = "(version 1)(allow default)(deny signal (target others))"
    if queue:
        profile += "(deny network-outbound (remote unix-socket))"
    if project is not None:
        profile += "(deny file-read* file-write* (subpath " + json.dumps(str(project)) + "))"
    return profile


class Installed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = temp_dir(cls, "installed", shared=True)
        cls.prefix = ((cls.tmp / "home/.local/share/gemini-bridge-local-v1.3.0")
                      if getattr(cls, "discoverable", False) else cls.tmp / ("install-" + "p"*64))
        cls.state = cls.prefix / "state"
        cls.bridge = cls.prefix / "bridge"
        cls.python = cls.prefix / "runtime/bin/python"
        cls.proj = cls.tmp / "demo project"
        cls.proj.mkdir()
        cls.env = isolated_env(cls.tmp)
        run(sys.executable, "-IB", SOURCE/"scripts/install-local.py", "--offline", "--prefix", cls.prefix,
            env=cls.env, cwd=cls.tmp)
        cls.cli("workspace", "add", cls.proj, "--name", "demo", "--access", "workspace", "--default")
        cls.cli("enable")
        cls.client = ipc.DaemonClient(cls.state)
        cls.launch()
        cls.addClassCleanup(cls.stop)

    @classmethod
    def cli(cls, *args, check=True):
        proc = run(cls.bridge, *args, "--json", env=cls.env, cwd=cls.tmp, check=check)
        return json.loads(proc.stdout)

    @classmethod
    def launch(cls):
        cls.daemon = subprocess.Popen([cls.bridge, "daemon", "run", "--state", cls.state],
                                      cwd=cls.tmp, env=cls.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            until(lambda: ipc.is_daemon_alive(cls.state) or cls.daemon.poll() is not None)
            if cls.daemon.poll() is not None:
                raise AssertionError(f"daemon exited early: {cls.daemon.communicate()}")
        except BaseException:
            cls.stop()
            raise

    @classmethod
    def stop(cls):
        if cls.daemon.poll() is None:
            cls.daemon.terminate()
        try:
            out, err = cls.daemon.communicate(timeout=18)
        except subprocess.TimeoutExpired:
            cls.daemon.kill()
            cls.daemon.communicate()
            raise
        if cls.daemon.returncode or ipc.socket_path(cls.state).exists():
            raise AssertionError(f"daemon exit {cls.daemon.returncode}: {out} {err}")

    @classmethod
    def rpc(cls, op, **payload):
        return ipc.DaemonClient(cls.state).request(op, payload, timeout=220)

    @classmethod
    def job(cls, **payload):
        return cls.rpc("run_command", **payload)

    @asynccontextmanager
    async def session(self, *, sandbox=None,message_handler=None):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        command, args = str(self.prefix/"gemini"), []
        if sandbox is not None:
            args = ["-p", seatbelt(sandbox, self.proj), command]
            command = "/usr/bin/sandbox-exec"
        server = StdioServerParameters(command=command, args=args, env=self.env, cwd=str(self.tmp))
        async with stdio_client(server) as streams:
            async with ClientSession(*streams,message_handler=message_handler) as s:
                await s.initialize()
                yield s


def decode(reply):
    if reply.isError:
        raise AssertionError(str(reply.content)[:1000])
    return reply.structuredContent or json.loads(reply.content[0].text)


async def call(session, tool, **args):
    return decode(await session.call_tool(tool, args))

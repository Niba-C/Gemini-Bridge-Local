"""Built-in stdlib asyncio HTTP/CONNECT and SOCKS5 egress proxy with upstream chaining."""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hmac
import ipaddress
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from urllib.parse import unquote, urlsplit

from .local_violations import PRESET_DOMAINS, Violation, ViolationStore

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEADER_LIMIT = 65536
_CONNECT_TIMEOUT = 15.0
_IDLE_TIMEOUT = 300.0
_MAX_CHUNK_LINE = 4096


def normalize_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def validate_domain_pattern(pattern: str) -> str:
    """Validate an exact hostname or subdomain wildcard (*.example.com). Reject bare '*'."""
    if not isinstance(pattern, str):
        raise ValueError("invalid_net_domain")
    p = pattern.strip().lower().rstrip(".")
    if not p or len(p) > 253 or p == "*" or any(ch.isspace() or ord(ch) < 32 for ch in p):
        raise ValueError("invalid_net_domain")
    if "/" in p or "\\" in p or ":" in p or "@" in p:
        raise ValueError("invalid_net_domain")
    wildcard = False
    check = p
    if p.startswith("*."):
        wildcard = True
        check = p[2:]
    if "*" in check or not check:
        raise ValueError("invalid_net_domain")
    try:
        ip = ipaddress.ip_address(check)
    except ValueError:
        ip = None
    if ip is not None:
        if wildcard or _is_disallowed_direct_ip(str(ip)):
            raise ValueError("invalid_net_domain")
        return str(ip)
    labels = check.split(".")
    if wildcard and len(labels) < 2:
        raise ValueError("invalid_net_domain")
    if not all(_DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("invalid_net_domain")
    return p


def domain_allowed(host: str, allowlist: tuple[str, ...] | list[str] | set[str]) -> bool:
    h = normalize_host(host)
    if not h or not allowlist:
        return False
    for raw in allowlist:
        p = normalize_host(raw)
        if not p or p == "*":
            continue
        if p.startswith("*."):
            suffix = p[2:]
            if suffix and h.endswith("." + suffix) and len(h) > len(suffix) + 1:
                return True
        elif h == p:
            return True
    return False


def expand_preset_domains(presets: list[str] | tuple[str, ...] | set[str]) -> list[str]:
    out: list[str] = []
    for name in presets:
        for dom in PRESET_DOMAINS.get(name, ()):
            if dom not in out:
                out.append(dom)
    return out


def _no_proxy_match(host: str, no_proxy: str) -> bool:
    if not no_proxy:
        return False
    h = normalize_host(host)
    try:
        host_ip = ipaddress.ip_address(h)
    except ValueError:
        host_ip = None
    for item in no_proxy.split(","):
        raw_tok = item.strip()
        if not raw_tok:
            continue
        if raw_tok == "*":
            return True
        if "/" in raw_tok:
            if host_ip is not None:
                try:
                    net = ipaddress.ip_network(raw_tok, strict=False)
                except ValueError:
                    continue
                if host_ip in net:
                    return True
            continue
        # Strip optional :port suffix (handling bracketed IPv6).
        tok = raw_tok
        if tok.startswith("[") and "]" in tok:
            tok = tok[1:tok.index("]")]
        elif tok.count(":") == 1:
            tok = tok.rsplit(":", 1)[0]
        tok = normalize_host(tok)
        if not tok:
            continue
        if tok.startswith("."):
            if h == tok[1:] or h.endswith(tok):
                return True
        elif h == tok or h.endswith("." + tok):
            return True
    return False


def _select_upstream(upstream_env: dict[str, str] | None, host: str, *, scheme: str = "https") -> tuple[str, str, int, str | None, str | None] | None:
    """Return (proto, host, port, user, password) from STATE/network-env.json if applicable."""
    if not upstream_env:
        return None
    env_lower = {k.lower(): v for k, v in upstream_env.items() if v}
    if _no_proxy_match(host, env_lower.get("no_proxy", "")):
        return None
    keys = ("https_proxy", "all_proxy", "http_proxy") if scheme == "https" else ("http_proxy", "all_proxy", "https_proxy")
    raw = next((env_lower[k] for k in keys if env_lower.get(k)), "")
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlsplit(raw)
    proto = parsed.scheme.lower()
    if proto not in ("http", "https", "socks5", "socks5h") or not parsed.hostname:
        return None
    port = parsed.port or (1080 if proto.startswith("socks") else (443 if proto == "https" else 80))
    user = unquote(parsed.username) if parsed.username is not None else None
    password = unquote(parsed.password) if parsed.password is not None else None
    return proto, parsed.hostname, port, user, password


def _basic_auth_header(user: str | None, password: str | None) -> str | None:
    if user is None:
        return None
    raw = f"{user}:{password or ''}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _is_disallowed_direct_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_disallowed_direct_ip(str(ip.ipv4_mapped)):
            return True
        if ip.sixtofour is not None and _is_disallowed_direct_ip(str(ip.sixtofour)):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _is_disallowed_direct_ip(str(server)) or _is_disallowed_direct_ip(str(client)):
                return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), timeout=_IDLE_TIMEOUT)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, ConnectionError, asyncio.CancelledError, asyncio.TimeoutError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            pass


async def _forward_http_body(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    content_length: int | None,
    is_chunked: bool,
) -> None:
    if is_chunked:
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=_IDLE_TIMEOUT)
            if not size_line or len(size_line) > _MAX_CHUNK_LINE or not size_line.endswith(b"\n"):
                raise ValueError("bad_chunk")
            writer.write(size_line)
            await writer.drain()
            size_token = size_line.split(b";", 1)[0].strip()
            chunk_size = int(size_token, 16)
            if chunk_size < 0:
                raise ValueError("bad_chunk")
            if chunk_size == 0:
                # Forward optional trailers up to terminating CRLF.
                while True:
                    trailer = await asyncio.wait_for(reader.readline(), timeout=_IDLE_TIMEOUT)
                    if not trailer or len(trailer) > _MAX_CHUNK_LINE or not trailer.endswith(b"\n"):
                        raise ValueError("bad_chunk_trailer")
                    writer.write(trailer)
                    await writer.drain()
                    if trailer in (b"\r\n", b"\n"):
                        break
                return
            remaining = chunk_size + 2  # payload + CRLF
            while remaining > 0:
                piece = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout=_IDLE_TIMEOUT)
                if not piece:
                    raise ValueError("truncated_chunk")
                writer.write(piece)
                await writer.drain()
                remaining -= len(piece)
    elif content_length is not None and content_length > 0:
        remaining = content_length
        while remaining > 0:
            piece = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout=_IDLE_TIMEOUT)
            if not piece:
                raise ValueError("truncated_body")
            writer.write(piece)
            await writer.drain()
            remaining -= len(piece)


async def _relay(a_r: asyncio.StreamReader, a_w: asyncio.StreamWriter,
                 b_r: asyncio.StreamReader, b_w: asyncio.StreamWriter) -> None:
    t1 = asyncio.create_task(_pipe(a_r, b_w))
    t2 = asyncio.create_task(_pipe(b_r, a_w))
    try:
        await asyncio.gather(t1, t2, return_exceptions=True)
    finally:
        for w in (a_w, b_w):
            try:
                w.close()
            except OSError:
                pass


async def _dial_upstream_socks5(
    up_host: str, up_port: int, up_user: str | None, up_pass: str | None,
    target_host: str, target_port: int,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    r, w = await asyncio.wait_for(asyncio.open_connection(up_host, up_port), timeout=_CONNECT_TIMEOUT)
    try:
        methods = bytes([0x00, 0x02]) if up_user is not None else bytes([0x00])
        w.write(bytes([0x05, len(methods)]) + methods)
        await w.drain()
        resp = await asyncio.wait_for(r.readexactly(2), timeout=_CONNECT_TIMEOUT)
        if resp[0] != 0x05:
            raise ConnectionError("upstream_socks_bad_version")
        if resp[1] == 0x02:
            ub = (up_user or "").encode("utf-8")
            pb = (up_pass or "").encode("utf-8")
            w.write(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
            await w.drain()
            auth = await asyncio.wait_for(r.readexactly(2), timeout=_CONNECT_TIMEOUT)
            if auth[1] != 0x00:
                raise ConnectionError("upstream_socks_auth_failed")
        elif resp[1] != 0x00:
            raise ConnectionError("upstream_socks_method_rejected")
        host_bytes = target_host.encode("idna")
        w.write(bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", target_port))
        await w.drain()
        reply = await asyncio.wait_for(r.readexactly(4), timeout=_CONNECT_TIMEOUT)
        if reply[1] != 0x00:
            raise ConnectionError(f"upstream_socks_connect_failed:{reply[1]}")
        atyp = reply[3]
        if atyp == 1:
            await asyncio.wait_for(r.readexactly(6), timeout=_CONNECT_TIMEOUT)
        elif atyp == 4:
            await asyncio.wait_for(r.readexactly(18), timeout=_CONNECT_TIMEOUT)
        elif atyp == 3:
            ln = (await asyncio.wait_for(r.readexactly(1), timeout=_CONNECT_TIMEOUT))[0]
            await asyncio.wait_for(r.readexactly(ln + 2), timeout=_CONNECT_TIMEOUT)
        return r, w
    except BaseException:
        w.close()
        raise


async def _dial_upstream_http_connect(
    up_host: str, up_port: int, up_user: str | None, up_pass: str | None,
    target_host: str, target_port: int, *, use_tls: bool = False,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ssl_ctx = ssl.create_default_context() if use_tls else None
    r, w = await asyncio.wait_for(asyncio.open_connection(up_host, up_port, ssl=ssl_ctx), timeout=_CONNECT_TIMEOUT)
    try:
        host_fmt = f"[{target_host}]" if ":" in target_host else target_host
        req = f"CONNECT {host_fmt}:{target_port} HTTP/1.1\r\nHost: {host_fmt}:{target_port}\r\n"
        auth = _basic_auth_header(up_user, up_pass)
        if auth:
            req += f"Proxy-Authorization: {auth}\r\n"
        req += "\r\n"
        w.write(req.encode("latin-1"))
        await w.drain()
        header = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=_CONNECT_TIMEOUT)
        status_line = header.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise ConnectionError(f"upstream_http_connect_failed:{status_line[:64]}")
        return r, w
    except BaseException:
        w.close()
        raise


async def _open_target(
    target_host: str, target_port: int, upstream_env: dict[str, str] | None, *, scheme: str = "https"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    upstream = _select_upstream(upstream_env, target_host, scheme=scheme)
    if upstream is not None:
        proto, up_host, up_port, up_user, up_pass = upstream
        if proto.startswith("socks"):
            return await _dial_upstream_socks5(up_host, up_port, up_user, up_pass, target_host, target_port)
        return await _dial_upstream_http_connect(
            up_host, up_port, up_user, up_pass, target_host, target_port, use_tls=(proto == "https")
        )
    # Direct connection: resolve and refuse private/loopback/link-local targets.
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM),
        timeout=_CONNECT_TIMEOUT,
    )
    safe_ip = None
    for family, socktype, proto, _, sockaddr in infos:
        ip = sockaddr[0]
        if not _is_disallowed_direct_ip(ip):
            safe_ip = (family, sockaddr)
            break
    if safe_ip is None:
        raise PermissionError("direct_private_ip_blocked")
    family, sockaddr = safe_ip
    return await asyncio.wait_for(
        asyncio.open_connection(sockaddr[0], sockaddr[1], family=family),
        timeout=_CONNECT_TIMEOUT,
    )


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    s = authority.strip()
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            raise ValueError("bad_authority")
        host = s[1:end]
        rest = s[end + 1:]
        if rest.startswith(":"):
            port = int(rest[1:])
        else:
            port = default_port
    elif ":" in s:
        host, port_s = s.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = s, default_port
    if not 1 <= port <= 65535:
        raise ValueError("bad_port")
    return host, port


@dataclass(frozen=True)
class ProxyBinding:
    exec_id: str
    http_port: int
    socks_port: int
    auth_secret: str

    @property
    def env_vars(self) -> dict[str, str]:
        http_url = f"http://gb:{self.auth_secret}@127.0.0.1:{self.http_port}"
        socks_url = f"socks5h://gb:{self.auth_secret}@127.0.0.1:{self.socks_port}"
        no_proxy = "localhost,127.0.0.1,::1"
        return {
            "HTTP_PROXY": http_url,
            "http_proxy": http_url,
            "HTTPS_PROXY": http_url,
            "https_proxy": http_url,
            "ALL_PROXY": socks_url,
            "all_proxy": socks_url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
        }


class _BoundServers:
    def __init__(self, http_server: asyncio.AbstractServer, socks_server: asyncio.AbstractServer):
        self.http_server = http_server
        self.socks_server = socks_server
        self.tasks: set[asyncio.Task] = set()
        self.writers: set[asyncio.StreamWriter] = set()


class EgressProxyManager:
    """Hosts per-command loopback HTTP/CONNECT and SOCKS5 proxies on one asyncio thread."""

    def __init__(self, store: ViolationStore):
        self.store = store
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._bindings: dict[str, _BoundServers] = {}
        self._lock = threading.Lock()
        self._started = False

    @property
    def healthy(self) -> bool:
        return self._started and self._thread is not None and self._thread.is_alive() and self._loop is not None

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
            self._thread = threading.Thread(target=self._run_loop, name="egress-proxy", daemon=True)
            self._thread.start()
        self._ready.wait(timeout=5.0)

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

    def stop(self) -> None:
        with self._lock:
            loop = self._loop
            thread = self._thread
            bindings = list(self._bindings.keys())
            self._started = False
        if loop is not None and not loop.is_closed():
            for exec_id in bindings:
                self.release(exec_id)
            try:
                loop.call_soon_threadsafe(loop.stop)
            except RuntimeError:
                pass
        if thread is not None:
            thread.join(timeout=3.0)
        with self._lock:
            self._ready.clear()
            self._loop = None
            self._thread = None

    def allocate(
        self,
        exec_id: str,
        allowed_domains: list[str] | tuple[str, ...] | set[str],
        upstream_env: dict[str, str] | None = None,
    ) -> ProxyBinding:
        if not self.healthy:
            self.start()
        if not self.healthy or self._loop is None:
            raise RuntimeError("egress_proxy_unavailable")
        allow = tuple(dict.fromkeys(normalize_host(d) for d in allowed_domains if d))
        upstream = dict(upstream_env or {})
        fut = asyncio.run_coroutine_threadsafe(
            self._allocate_async(exec_id, allow, upstream),
            self._loop,
        )
        return fut.result(timeout=5.0)

    def release(self, exec_id: str) -> None:
        with self._lock:
            bound = self._bindings.pop(exec_id, None)
            loop = self._loop
        if bound is None or loop is None or loop.is_closed():
            return
        try:
            fut = asyncio.run_coroutine_threadsafe(self._close_bound(bound), loop)
            fut.result(timeout=2.0)
        except Exception:
            pass

    @staticmethod
    async def _close_bound(bound: _BoundServers) -> None:
        bound.http_server.close()
        bound.socks_server.close()
        for srv in (bound.http_server, bound.socks_server):
            if hasattr(srv, "close_clients"):
                try:
                    srv.close_clients()
                except Exception:
                    pass
        for w in list(bound.writers):
            try:
                w.close()
            except OSError:
                pass
        tasks = list(bound.tasks)
        for t in tasks:
            t.cancel()
        if tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=1.0)
            except asyncio.TimeoutError:
                pass
        for srv in (bound.http_server, bound.socks_server):
            if hasattr(srv, "abort_clients"):
                try:
                    srv.abort_clients()
                except Exception:
                    pass
        try:
            await asyncio.wait_for(
                asyncio.gather(
                    bound.http_server.wait_closed(),
                    bound.socks_server.wait_closed(),
                    return_exceptions=True,
                ),
                timeout=1.0,
            )
        except asyncio.TimeoutError:
            pass

    def _record_block(self, exec_id: str, host: str, port: int, detail: str = "") -> None:
        self.store.record(Violation(
            ts=time.time(),
            exec_id=exec_id,
            source="egress_proxy",
            operation="network-outbound",
            target=f"{host}:{port}",
            process="egress-proxy",
            raw=detail[:256] or f"MCP-Sandbox-Blocked: domain={host}",
        ))

    async def _allocate_async(
        self, exec_id: str, allow: tuple[str, ...], upstream_env: dict[str, str]
    ) -> ProxyBinding:
        auth_secret = secrets.token_hex(16)
        bound_ref: list[_BoundServers] = []

        async def http_cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            bound = bound_ref[0] if bound_ref else None
            task = asyncio.current_task()
            if bound is not None:
                bound.writers.add(w)
                if task is not None:
                    bound.tasks.add(task)
            try:
                await self._handle_http(r, w, exec_id, allow, upstream_env, auth_secret)
            finally:
                if bound is not None:
                    bound.writers.discard(w)
                    if task is not None:
                        bound.tasks.discard(task)

        async def socks_cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            bound = bound_ref[0] if bound_ref else None
            task = asyncio.current_task()
            if bound is not None:
                bound.writers.add(w)
                if task is not None:
                    bound.tasks.add(task)
            try:
                await self._handle_socks5(r, w, exec_id, allow, upstream_env, auth_secret)
            finally:
                if bound is not None:
                    bound.writers.discard(w)
                    if task is not None:
                        bound.tasks.discard(task)

        http_server = await asyncio.start_server(http_cb, "127.0.0.1", 0, limit=_HEADER_LIMIT)
        socks_server = await asyncio.start_server(socks_cb, "127.0.0.1", 0, limit=_HEADER_LIMIT)
        bound = _BoundServers(http_server, socks_server)
        bound_ref.append(bound)
        http_port = http_server.sockets[0].getsockname()[1]
        socks_port = socks_server.sockets[0].getsockname()[1]
        with self._lock:
            self._bindings[exec_id] = bound
        return ProxyBinding(exec_id=exec_id, http_port=http_port, socks_port=socks_port, auth_secret=auth_secret)

    async def _send_http_error(self, w: asyncio.StreamWriter, code: int, reason: str,
                               body: str, *, blocked_host: str | None = None,
                               extra_headers: list[str] | None = None) -> None:
        payload = body.encode("utf-8")
        lines = [
            f"HTTP/1.1 {code} {reason}",
            "Content-Type: text/plain; charset=utf-8",
            f"Content-Length: {len(payload)}",
            "Connection: close",
        ]
        if extra_headers:
            lines.extend(extra_headers)
        if blocked_host is not None:
            safe_host = "".join(ch for ch in blocked_host if 0x20 <= ord(ch) < 0x7F)[:253]
            lines.append(f"X-MCP-Sandbox-Blocked: domain={safe_host}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + payload
        w.write(raw)
        await w.drain()

    @staticmethod
    def _verify_basic_proxy_auth(lines: list[str], auth_secret: str) -> bool:
        expected = f"gb:{auth_secret}".encode("utf-8")
        for ln in lines[1:]:
            if not ln:
                continue
            k, sep, v = ln.partition(":")
            if sep and k.strip().lower() == "proxy-authorization":
                parts = v.strip().split(" ", 1)
                if len(parts) == 2 and parts[0].lower() == "basic":
                    try:
                        decoded = base64.b64decode(parts[1].strip(), validate=True)
                    except (ValueError, Exception):
                        return False
                    return hmac.compare_digest(decoded, expected)
                return False
        return False

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        exec_id: str,
        allow: tuple[str, ...],
        upstream_env: dict[str, str],
        auth_secret: str,
    ) -> None:
        try:
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_CONNECT_TIMEOUT)
            if len(header_bytes) > _HEADER_LIMIT:
                await self._send_http_error(writer, 431, "Request Header Fields Too Large", "headers too large\n")
                return
            lines = header_bytes.decode("latin-1").split("\r\n")
            req_line = lines[0]
            parts = req_line.split(" ")
            if len(parts) < 3:
                await self._send_http_error(writer, 400, "Bad Request", "malformed request\n")
                return
            if not self._verify_basic_proxy_auth(lines, auth_secret):
                await self._send_http_error(
                    writer, 407, "Proxy Authentication Required",
                    "proxy authentication required\n",
                    extra_headers=['Proxy-Authenticate: Basic realm="gemini-bridge"'],
                )
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            if method == "CONNECT":
                host, port = _split_host_port(target, 443)
                host = normalize_host(host)
                if not domain_allowed(host, allow):
                    self._record_block(exec_id, host, port)
                    await self._send_http_error(
                        writer, 403, "Forbidden",
                        f"MCP-Sandbox-Blocked: domain={host}\n",
                        blocked_host=host,
                    )
                    return
                try:
                    up_r, up_w = await _open_target(host, port, upstream_env, scheme="https")
                except PermissionError:
                    self._record_block(exec_id, host, port, "private_ip_blocked")
                    await self._send_http_error(
                        writer, 403, "Forbidden",
                        f"MCP-Sandbox-Blocked: domain={host}\n",
                        blocked_host=host,
                    )
                    return
                except (OSError, ConnectionError, asyncio.TimeoutError):
                    await self._send_http_error(writer, 502, "Bad Gateway", "upstream connection failed\n")
                    return
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await _relay(reader, writer, up_r, up_w)
                return

            # Absolute-form plain HTTP request only; HTTPS must use CONNECT.
            parsed = urlsplit(target)
            if parsed.scheme != "http" or not parsed.hostname:
                await self._send_http_error(writer, 400, "Bad Request", "absolute http URL required\n")
                return
            host = normalize_host(parsed.hostname)
            port = parsed.port or 80
            if not 1 <= port <= 65535:
                await self._send_http_error(writer, 400, "Bad Request", "invalid port\n")
                return

            # Parse headers strictly to prevent domain fronting & HTTP request smuggling.
            parsed_headers: list[tuple[str, str, str]] = []
            hop_by_hop: set[str] = {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "upgrade"}
            content_lengths: list[int] = []
            transfer_encodings: list[str] = []
            for ln in lines[1:]:
                if not ln:
                    continue
                k, sep, v = ln.partition(":")
                if not sep:
                    await self._send_http_error(writer, 400, "Bad Request", "malformed header\n")
                    return
                name = k.strip().lower()
                val = v.strip()
                parsed_headers.append((name, ln, val))
                if name == "connection":
                    for tok in val.split(","):
                        t = tok.strip().lower()
                        if t:
                            hop_by_hop.add(t)
                elif name == "host":
                    h_val, _ = _split_host_port(val, port)
                    if normalize_host(h_val) != host:
                        await self._send_http_error(writer, 400, "Bad Request", "host header mismatch\n")
                        return
                elif name == "content-length":
                    if not val.isdigit():
                        await self._send_http_error(writer, 400, "Bad Request", "invalid content-length\n")
                        return
                    content_lengths.append(int(val))
                elif name == "transfer-encoding":
                    transfer_encodings.append(val.lower())

            if content_lengths and transfer_encodings:
                await self._send_http_error(writer, 400, "Bad Request", "ambiguous framing\n")
                return
            if len(set(content_lengths)) > 1:
                await self._send_http_error(writer, 400, "Bad Request", "conflicting content-length\n")
                return
            is_chunked = False
            if transfer_encodings:
                if transfer_encodings != ["chunked"]:
                    await self._send_http_error(writer, 400, "Bad Request", "unsupported transfer-encoding\n")
                    return
                is_chunked = True
            content_length = content_lengths[0] if content_lengths else None

            if not domain_allowed(host, allow):
                self._record_block(exec_id, host, port)
                await self._send_http_error(
                    writer, 403, "Forbidden",
                    f"MCP-Sandbox-Blocked: domain={host}\n",
                    blocked_host=host,
                )
                return
            upstream = _select_upstream(upstream_env, host, scheme="http")
            up_w: asyncio.StreamWriter | None = None
            try:
                if upstream and upstream[0] in ("http", "https"):
                    up_proto, up_host, up_port, up_user, up_pass = upstream
                    ssl_ctx = ssl.create_default_context() if up_proto == "https" else None
                    up_r, up_w = await asyncio.wait_for(
                        asyncio.open_connection(up_host, up_port, ssl=ssl_ctx),
                        timeout=_CONNECT_TIMEOUT,
                    )
                    filtered = [ln for name, ln, _ in parsed_headers if name not in hop_by_hop]
                    auth = _basic_auth_header(up_user, up_pass)
                    if auth:
                        filtered.append(f"Proxy-Authorization: {auth}")
                    filtered.append("Connection: close")
                    out_head = f"{method} {target} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                    up_w.write(out_head.encode("latin-1"))
                    await up_w.drain()
                else:
                    up_r, up_w = await _open_target(host, port, upstream_env, scheme="http")
                    origin_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
                    filtered = [ln for name, ln, _ in parsed_headers if name not in hop_by_hop]
                    filtered.append("Connection: close")
                    out_head = f"{method} {origin_path} {version}\r\n" + "\r\n".join(filtered) + "\r\n\r\n"
                    up_w.write(out_head.encode("latin-1"))
                    await up_w.drain()
            except PermissionError:
                self._record_block(exec_id, host, port, "private_ip_blocked")
                await self._send_http_error(
                    writer, 403, "Forbidden",
                    f"MCP-Sandbox-Blocked: domain={host}\n",
                    blocked_host=host,
                )
                return
            except (OSError, ConnectionError, asyncio.TimeoutError):
                await self._send_http_error(writer, 502, "Bad Gateway", "upstream connection failed\n")
                return
            try:
                # Forward strictly one request body and half-close upstream write side
                # so pipelined requests can never bypass allowlist checks.
                await _forward_http_body(reader, up_w, content_length, is_chunked)
                try:
                    if up_w.can_write_eof():
                        up_w.write_eof()
                except OSError:
                    pass
                await _pipe(up_r, writer)
            finally:
                try:
                    up_w.close()
                except OSError:
                    pass
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ValueError, OSError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    async def _handle_socks5(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        exec_id: str,
        allow: tuple[str, ...],
        upstream_env: dict[str, str],
        auth_secret: str,
    ) -> None:
        try:
            ver_nmeth = await asyncio.wait_for(reader.readexactly(2), timeout=_CONNECT_TIMEOUT)
            if ver_nmeth[0] != 0x05:
                return
            methods = await asyncio.wait_for(reader.readexactly(ver_nmeth[1]), timeout=_CONNECT_TIMEOUT)
            if 0x02 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x02")
            await writer.drain()
            # RFC 1929 username/password subnegotiation.
            auth_ver_ulen = await asyncio.wait_for(reader.readexactly(2), timeout=_CONNECT_TIMEOUT)
            if auth_ver_ulen[0] != 0x01:
                writer.write(b"\x01\x01")
                await writer.drain()
                return
            user_bytes = await asyncio.wait_for(reader.readexactly(auth_ver_ulen[1]), timeout=_CONNECT_TIMEOUT)
            plen = (await asyncio.wait_for(reader.readexactly(1), timeout=_CONNECT_TIMEOUT))[0]
            pass_bytes = await asyncio.wait_for(reader.readexactly(plen), timeout=_CONNECT_TIMEOUT)
            if not (hmac.compare_digest(user_bytes, b"gb") and hmac.compare_digest(pass_bytes, auth_secret.encode("utf-8"))):
                writer.write(b"\x01\x01")
                await writer.drain()
                return
            writer.write(b"\x01\x00")
            await writer.drain()
            req = await asyncio.wait_for(reader.readexactly(4), timeout=_CONNECT_TIMEOUT)
            if req[0] != 0x05 or req[1] != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            atyp = req[3]
            if atyp == 0x01:
                raw_addr = await asyncio.wait_for(reader.readexactly(4), timeout=_CONNECT_TIMEOUT)
                host = socket.inet_ntop(socket.AF_INET, raw_addr)
            elif atyp == 0x03:
                ln = (await asyncio.wait_for(reader.readexactly(1), timeout=_CONNECT_TIMEOUT))[0]
                raw_addr = await asyncio.wait_for(reader.readexactly(ln), timeout=_CONNECT_TIMEOUT)
                host = raw_addr.decode("utf-8", errors="replace")
            elif atyp == 0x04:
                raw_addr = await asyncio.wait_for(reader.readexactly(16), timeout=_CONNECT_TIMEOUT)
                host = socket.inet_ntop(socket.AF_INET6, raw_addr)
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            port = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), timeout=_CONNECT_TIMEOUT))[0]
            host = normalize_host(host)
            if not domain_allowed(host, allow):
                self._record_block(exec_id, host, port)
                writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            try:
                up_r, up_w = await _open_target(host, port, upstream_env, scheme="https")
            except PermissionError:
                self._record_block(exec_id, host, port, "private_ip_blocked")
                writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            except (OSError, ConnectionError, asyncio.TimeoutError):
                writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await _relay(reader, writer, up_r, up_w)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

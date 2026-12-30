"""Local stand-ins for everything camoureq talks to: protected sites behind a proxy, and
CaptchaKraken's token API. Nothing here leaves the machine."""

from __future__ import annotations

import base64
import gzip
import itertools
import json
import select
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
EXIT_IP = "203.0.113.7"

# What each vendor answers before it is solved: status, headers, page, and the cookie that clears it.
CHALLENGES: dict[str, tuple[int, dict[str, str], str, str]] = {
    "cloudflare": (403, {"server": "cloudflare", "cf-mitigated": "challenge"},
                   "<title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/h/b/orchestrate/"
                   "chl_page/v1'></script>", "cf_clearance"),
    "datadome": (403, {"x-datadome": "protected", "x-dd-b": "1"},
                 "<script>var dd={'rt':'c','cid':'AHrlqAAA','hsh':'E6A3','t':'fe','s':4242,"
                 "'host':'geo.captcha-delivery.com'}</script>"
                 "<script src='https://ct.captcha-delivery.com/c.js'></script>", "datadome"),
    "perimeterx": (403, {}, "<div id='px-captcha'></div><script>window._pxAppId='PXq2a3b4c5';</script>",
                   "_px3"),
    "akamai": (403, {"server": "AkamaiGHost"},
               "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don't have "
               "permission to access this server.<P>Reference&#32;&#35;18.6f3c1002.1766000000.1a2b3c4d</BODY>",
               "_abck"),
    "imperva": (200, {"x-cdn": "Imperva"},
                "<html><head><meta name='robots' content='noindex,nofollow'><script "
                "src='/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3'></script></head>"
                "<body></body></html>", "reese84"),
    "aws_waf": (202, {"x-amzn-waf-action": "challenge"},
                '<script>window.gokuProps = {"key":"AQIDAHjcYu+GWj","iv":"CgAHbCe2","context":"Zm9vYmFy"};'
                "</script><script src='https://a1b2c3.edge.sdk.awswaf.com/a1b2c3/challenge.js'></script>",
                "aws-waf-token"),
    "kasada": (429, {"x-kpsdk-ct": "0"},
               "<script src='/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/"
               "ips.js'></script>", "KP_UIDz"),
}
TASKS = {"AntiCloudflareTask": "cloudflare", "DataDomeSliderTask": "datadome", "AntiAwsWafTask": "aws_waf",
         "AntiPerimeterXTask": "perimeterx", "AntiImpervaTask": "imperva"}


def host(vendor: str) -> str:
    return f"{vendor.replace('_', '-')}.shop.example"


def _serve(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


class _Json(BaseHTTPRequestHandler):
    def log_message(self, *_: Any) -> None:
        pass

    def _headers(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def _json(self) -> dict[str, Any]:
        return json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")

    def _reply(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Sites:
    """An HTTP proxy in front of a protected site per vendor (<vendor>.shop.example) and an open one
    (open.shop.example), reached by CONNECT or an absolute URL. A site lets a request through when it
    carries the vendor's clearance with the user agent it was earned with."""

    def __init__(self) -> None:
        self.credentials = {"user:pass"}
        self.requests: list[dict[str, Any]] = []
        sites = self

        class Handler(BaseHTTPRequestHandler):
            # Inside a CONNECT tunnel: the target (host:port) and the proxy user who opened it.
            tunnel: tuple[str, str] | None = None

            def log_message(self, *_: Any) -> None:
                pass

            def do_CONNECT(self) -> None:
                user = self._proxy_user()
                if user not in sites.credentials:
                    return self._send(407, {"proxy-authenticate": "Basic"}, "")
                self.send_response(200)
                self.end_headers()
                target, _, port = self.path.rpartition(":")
                if target == "localhost":
                    # A test's own server on this machine: tunnel to it as a proxy does.
                    with socket.create_connection(("127.0.0.1", int(port))) as upstream:
                        _relay(self.connection, upstream)
                    self.close_connection = True
                    return
                tunnelled = type("Tunnelled", (Handler,), {"tunnel": (self.path, user), "protocol_version": "HTTP/1.1"})
                tunnelled(self.connection, self.client_address, self.server)
                self.close_connection = True

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def _proxy_user(self) -> str:
                auth = self.headers.get("proxy-authorization", "")
                return base64.b64decode(auth.split(" ", 1)[1]).decode() if auth.startswith("Basic ") else ""

            def _handle(self) -> None:
                if self.tunnel is not None:
                    target, user = self.tunnel
                    full = f"http://{target.removesuffix(':80')}{self.path}"
                else:
                    full, user = self.path, self._proxy_user()
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                url = urlsplit(full)
                headers = {k.lower(): v for k, v in self.headers.items()}
                sites.requests.append({"method": self.command, "url": full, "proxy_user": user,
                                       "headers": headers, "body": body})
                if user not in sites.credentials:
                    return self._send(407, {"proxy-authenticate": "Basic"}, "")
                vendor = url.hostname.split(".")[0].replace("-", "_") if url.hostname else ""
                if vendor in CHALLENGES:
                    status, headers, page, cookie = CHALLENGES[vendor]
                    cleared = f"{cookie}=ok-{vendor}" in self.headers.get("cookie", "")
                    if not (cleared and self.headers.get("user-agent") == UA):
                        return self._send(status, headers, page)
                    if url.path == "/renew":  # vendors replace their cookie while a visitor browses
                        renewed = f"{cookie}=ok-{vendor}-renewed; Path=/"
                        return self._send(200, {"set-cookie": renewed}, "<h1>Products</h1>")
                if url.path == "/login":
                    return self._send(302, {"location": "/products", "set-cookie": "sid=1; Path=/"}, "")
                if url.path == "/mail":
                    return self._send(302, {"location": "mailto:shop@shop.example"}, "")
                if url.path == "/gzip":
                    return self._send(200, {"content-encoding": "gzip"}, gzip.compress(b"<h1>Products</h1>"))
                self._send(200, {"content-type": "text/html; charset=utf-8"}, "<h1>Products</h1>")

            def _send(self, status: int, headers: dict[str, str], body: str | bytes) -> None:
                raw = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._server = _serve(Handler)
        self.port = self._server.server_address[1]
        self.proxy = f"http://user:pass@127.0.0.1:{self.port}"

    def close(self) -> None:
        self._server.shutdown()


def _relay(a: socket.socket, b: socket.socket) -> None:
    """Copy bytes both ways until either side closes."""
    while True:
        ready, _, _ = select.select([a, b], [], [], 10)
        if not ready:
            return
        for src in ready:
            data = src.recv(65536)
            if not data:
                return
            (b if src is a else a).sendall(data)


class Socks5:
    """A SOCKS5 proxy (RFC 1928) with username/password authentication, CONNECT and UDP ASSOCIATE,
    which is what carries QUIC. It reaches only this machine: every target is 127.0.0.1."""

    def __init__(self) -> None:
        self.udp_targets: list[tuple[str, int]] = []
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.url = f"socks5://user:pass@127.0.0.1:{self.port}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            f = conn.makefile("rb")
            _, n = f.read(2)
            if 2 not in f.read(n):
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            _, ulen = f.read(2)
            user = f.read(ulen)
            password = f.read(f.read(1)[0])
            if (user, password) != (b"user", b"pass"):
                conn.sendall(b"\x01\x01")
                return
            conn.sendall(b"\x01\x00")
            _, cmd, _, atyp = f.read(4)
            _read_address(f, atyp)
            if cmd == 1:
                with socket.create_connection(("127.0.0.1", struct.unpack(">H", f.read(2))[0])) as upstream:
                    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x00")
                    _relay(conn, upstream)
            elif cmd == 3:
                f.read(2)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.bind(("127.0.0.1", 0))
                    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                                 + struct.pack(">H", udp.getsockname()[1]))
                    self._associate(conn, udp)

    def _associate(self, control: socket.socket, udp: socket.socket) -> None:
        """Relay datagrams until the client closes the TCP connection that asked for them."""
        client: tuple[str, int] | None = None
        while True:
            ready, _, _ = select.select([control, udp], [], [], 10)
            if not ready or control in ready and not control.recv(1):
                return
            if udp not in ready:
                continue
            data, sender = udp.recvfrom(65536)
            if client is None or sender == client:
                client = sender
                head = 4 + {1: 4, 4: 16}.get(data[3], 1 + data[4] if data[3] == 3 else 0)
                port = struct.unpack(">H", data[head:head + 2])[0]
                self.udp_targets.append(("127.0.0.1", port))
                udp.sendto(data[head + 2:], ("127.0.0.1", port))
            else:
                udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(sender[0]) + struct.pack(">H", sender[1]) + data,
                           client)

    def close(self) -> None:
        self._sock.close()


def _read_address(f: Any, atyp: int) -> bytes:
    if atyp == 1:
        return f.read(4)
    if atyp == 4:
        return f.read(16)
    return f.read(f.read(1)[0])


class FakeCaptchaKraken:
    """The customer API of the token contract: createTask, getTaskResult, getBalance."""

    def __init__(self) -> None:
        self.tasks: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self.browser_version = "159.0"
        self.processing_polls = 0
        # How many times it forgets a task it was asked about, as a restart makes it.
        self.restarts = 0
        self.dropped_polls = 0  # result calls it hangs up on without an answer
        # Answers a task that is not `fresh` with a clearance the site no longer takes.
        self.reuses_a_dead_clearance = False
        self.create_error: str | None = None
        self.result_error: str | None = None
        ids = itertools.count(1)
        fake = self

        class Handler(_Json):
            def do_POST(self) -> None:
                body = self._json()
                fake.calls.append({"path": self.path, "headers": self._headers(), "body": body})
                if body.get("clientKey") != "ck_live_test":
                    return self._error("ERROR_KEY_DOES_NOT_EXIST")
                if self.path == "/createTask":
                    if fake.create_error:
                        return self._error(fake.create_error)
                    task_id = f"task-{next(ids)}"
                    fake.tasks[task_id] = {"task": body["task"], "polls": 0}
                    return self._reply(200, {"errorId": 0, "taskId": task_id})
                if self.path == "/getTaskResult":
                    if fake.dropped_polls:
                        fake.dropped_polls -= 1
                        self.close_connection = True
                        return
                    if fake.restarts:
                        fake.restarts -= 1
                        fake.tasks.clear()
                    entry = fake.tasks.get(body.get("taskId"))
                    if entry is None:
                        return self._error("ERROR_NO_SUCH_CAPCHA_ID")
                    entry["polls"] += 1
                    if entry["polls"] <= fake.processing_polls:
                        return self._reply(200, {"errorId": 0, "status": "processing"})
                    if fake.result_error:
                        return self._error(fake.result_error)
                    solution = fake.solution(entry["task"])
                    if fake.reuses_a_dead_clearance and not entry["task"]["fresh"]:
                        solution["cookieList"] = [{**c, "value": "dead"} for c in solution["cookieList"]]
                        return self._reply(200, {"errorId": 0, "status": "ready", "cost": "0.00000", "reused": True,
                                                 "solution": solution})
                    return self._reply(200, {"errorId": 0, "status": "ready", "cost": "0.002", "solution": solution})
                if self.path == "/getBalance":
                    return self._reply(200, {"errorId": 0, "balance": 12.3456})
                self._reply(404, {})

            def _error(self, code: str) -> None:
                self._reply(200, {"errorId": 1, "errorCode": code, "errorDescription": code.lower()})

        self._server = _serve(Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def solution(self, task: dict[str, Any]) -> dict[str, Any]:
        vendor = TASKS[task["type"]]
        name, value = CHALLENGES[vendor][3], f"ok-{vendor}"
        return {
            "userAgent": UA,
            "browser": {"name": "firefox", "version": self.browser_version},
            "exitIp": EXIT_IP,
            "cookies": {name: value},
            "cookieList": [{"name": name, "value": value, "domain": urlsplit(task["websiteURL"]).hostname,
                            "path": "/", "expires": 4102444800, "httpOnly": True, "secure": False}],
            "shortLived": False,
        }

    def close(self) -> None:
        self._server.shutdown()

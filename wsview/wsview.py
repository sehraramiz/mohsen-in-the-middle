"""Live WebSocket message stream in the browser.

One merged, time-ordered feed of every text WebSocket message that passes
through mitmproxy. No interception, no replay, no disk history.

Start the server on demand with the `:ws` command, then watch the page.
Binary messages are dropped before they leave this addon.
"""

import json
import queue
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import command
from mitmproxy import ctx
from mitmproxy import http

HTML_PATH = Path(__file__).with_name("wsview.html")

MAX_TEXT_BYTES = 128 * 1024
MAX_QUEUE = 2000
BATCH_WINDOW = 0.1
KEEPALIVE = 15.0

_seq = count(1)
_VIEW: "WsView | None" = None


class WsView:
    def __init__(self) -> None:
        global _VIEW
        _VIEW = self
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port: int = 0
        self._started_at: float = 0.0
        self._clients: set[queue.Queue] = set()
        self._lock = threading.Lock()
        self._sent = 0
        self._dropped = 0

    def load(self, loader) -> None:
        loader.add_option(
            name="wsview_port",
            typespec=int,
            default=8099,
            help="Loopback port for the wsview browser page.",
        )

    def done(self) -> None:
        self._stop()

    def _base(self, flow: http.HTTPFlow) -> dict:
        req = flow.request
        return {
            "ts": time.time(),
            "seq": next(_seq),
            "conn": flow.id,
            "host": req.pretty_host,
            "path": req.path,
            "url": req.pretty_url,
        }

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        if not flow.websocket:
            return
        event = self._base(flow)
        event.update(kind="open", dir="", text="", size=0)
        self._publish(event)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        ws = flow.websocket
        if not ws:
            return
        event = self._base(flow)
        event.update(
            kind="close",
            dir="",
            text="",
            size=0,
            close_code=ws.close_code,
            close_reason=ws.close_reason,
        )
        self._publish(event)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        ws = flow.websocket
        if not ws or not ws.messages:
            return
        msg = ws.messages[-1]
        if not msg.is_text:
            return
        size = len(msg.content)
        content = msg.content[:MAX_TEXT_BYTES]
        event = self._base(flow)
        event.update(
            ts=msg.timestamp,
            kind="msg",
            dir="c2s" if msg.from_client else "s2c",
            text=content.decode("utf-8", "replace"),
            size=size,
            truncated=size > MAX_TEXT_BYTES,
            dropped=msg.dropped,
            injected=msg.injected,
        )
        self._publish(event)

    def _publish(self, event: dict) -> None:
        try:
            payload = json.dumps(event, ensure_ascii=False)
        except (TypeError, ValueError):
            return
        with self._lock:
            clients = list(self._clients)
        self._sent += 1
        for q in clients:
            try:
                q.put_nowait(payload)
            except queue.Full:
                try:
                    q.get_nowait()
                    self._dropped += 1
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    self._dropped += 1

    def _url(self) -> str:
        return f"http://127.0.0.1:{self._port}/"

    def _start(self, port: int | None = None) -> str | None:
        if self._server is not None:
            return self._url()
        if port is None:
            port = int(ctx.options.wsview_port)
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        except OSError as exc:
            ctx.log.error(f"wsview: cannot bind 127.0.0.1:{port}: {exc}")
            return None
        server.daemon_threads = True
        self._server = server
        self._port = port
        self._started_at = time.time()
        self._thread = threading.Thread(
            target=server.serve_forever, name="wsview-http", daemon=True
        )
        self._thread.start()
        ctx.log.info(f"wsview: listening on {self._url()}")
        return self._url()

    def _stop(self) -> None:
        server, thread = self._server, self._thread
        if server is None:
            return
        self._server = None
        self._thread = None
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass
        server.shutdown()
        server.server_close()
        if thread and thread.is_alive():
            thread.join(timeout=2)
        ctx.log.info("wsview: stopped")

    def add_client(self, q: queue.Queue) -> None:
        with self._lock:
            self._clients.add(q)

    def remove_client(self, q: queue.Queue) -> None:
        with self._lock:
            self._clients.discard(q)

    def status(self) -> dict:
        with self._lock:
            clients = len(self._clients)
        return {
            "running": self._server is not None,
            "url": self._url() if self._server is not None else None,
            "clients": clients,
            "messages": self._sent,
            "dropped": self._dropped,
            "uptime": round(time.time() - self._started_at, 1)
            if self._started_at
            else 0,
        }

    @command.command("ws")
    def ws(self) -> None:
        """Open the live WebSocket message stream in the browser."""
        url = self._start()
        if not url:
            return
        ctx.log.alert(f"wsview: {url}")
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()

    @command.command("ws.status")
    def ws_status(self) -> None:
        """Show wsview server state and counters."""
        st = self.status()
        if not st["running"]:
            ctx.log.info("wsview: not running. Use :ws to start it.")
            return
        ctx.log.info(
            f"wsview: {st['url']} clients={st['clients']} "
            f"messages={st['messages']} dropped={st['dropped']} "
            f"uptime={st['uptime']}s"
        )

    @command.command("ws.stop")
    def ws_stop(self) -> None:
        """Stop the wsview server."""
        self._stop()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "wsview"

    def log_message(self, fmt: str, *args) -> None:
        pass

    def do_GET(self) -> None:
        view = _VIEW
        if view is None:
            self._send(503, "text/plain; charset=utf-8", b"wsview not ready")
            return
        path = urlsplit(self.path).path
        if path == "/":
            self._page()
        elif path == "/stream":
            self._stream(view)
        elif path == "/status":
            self._send(
                200,
                "application/json",
                json.dumps(view.status()).encode(),
            )
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def _page(self) -> None:
        try:
            body = HTML_PATH.read_bytes()
        except OSError as exc:
            self._send(
                500,
                "text/plain; charset=utf-8",
                f"wsview.html missing: {exc}".encode(),
            )
            return
        self._send(200, "text/html; charset=utf-8", body)

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _stream(self, view: WsView) -> None:
        q: queue.Queue = queue.Queue(maxsize=MAX_QUEUE)
        view.add_client(q)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(b"retry: 1000\n\n")
            self.wfile.flush()
            last = time.monotonic()
            while True:
                batch: list[str] = []
                stop = False
                try:
                    item = q.get(timeout=BATCH_WINDOW)
                    if item is None:
                        stop = True
                    else:
                        batch.append(item)
                        while len(batch) < 512:
                            try:
                                item = q.get_nowait()
                            except queue.Empty:
                                break
                            if item is None:
                                stop = True
                                break
                            batch.append(item)
                except queue.Empty:
                    pass
                if batch:
                    chunk = "".join(f"data: {p}\n\n" for p in batch)
                    self.wfile.write(chunk.encode())
                    self.wfile.flush()
                    last = time.monotonic()
                if stop:
                    break
                if not batch and time.monotonic() - last > KEEPALIVE:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    last = time.monotonic()
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            view.remove_client(q)
            self.close_connection = True


addons = [WsView()]

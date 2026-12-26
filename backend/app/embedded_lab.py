"""Embedded loopback lab target launcher for single-container cloud deployments."""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
_started = False
_lock = threading.Lock()


def _start_banner_server(port: int, banner: bytes, label: str) -> None:
    def _serve() -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((HOST, port))
            srv.listen(16)
        except OSError:
            srv.close()
            return
        try:
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    break
                try:
                    conn.settimeout(1.0)
                    conn.sendall(banner)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass
        finally:
            srv.close()

    threading.Thread(target=_serve, name=f"embedded-{label}-{port}", daemon=True).start()


def _start_http_server(port: int, server_header: str, extra_headers: dict[str, str], title: str) -> None:
    class EmbeddedLabHTTPHandler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def version_string(self) -> str:
            return server_header

        def _send_common(self, include_body: bool) -> None:
            body = f"<html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra_headers.items():
                self.send_header(k, v)
            self.end_headers()
            if include_body:
                self.wfile.write(body)

        def do_HEAD(self) -> None:
            self._send_common(include_body=False)

        def do_GET(self) -> None:
            self._send_common(include_body=True)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    try:
        httpd = ThreadingHTTPServer((HOST, port), EmbeddedLabHTTPHandler)
    except OSError:
        return
    threading.Thread(target=httpd.serve_forever, name=f"embedded-http-{port}", daemon=True).start()


def start_embedded_lab_services() -> None:
    """Start safe loopback-only demo services inside the container if not already running."""
    global _started
    with _lock:
        if _started:
            return
        _started = True

    _start_banner_server(18021, b"220 (vsFTPd 2.3.4)\r\n", "ftp")
    _start_banner_server(18022, b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n", "ssh")
    _start_http_server(18080, "Apache/2.4.49 (Unix)", {}, "Lab Web App (Apache 2.4.49)")
    _start_http_server(18081, "nginx", {}, "Hardened Proxy (Version Hidden)")
    _start_http_server(18082, "Apache", {"X-Powered-By": "PHP/7.3.1"}, "Legacy PHP Portal (PHP 7.3.1)")

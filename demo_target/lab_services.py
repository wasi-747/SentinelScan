"""
SentinelScan Authorized Local Lab Target Simulator
--------------------------------------------------
Spawns safe, non-exploitable mock TCP & HTTP listeners strictly bound to
127.0.0.1 (localhost) that emit realistic service banners and HTTP headers.

Purpose (CSE 4531 Live Demo):
  - Port 18021: vsFTPd 2.3.4 banner       -> Triggers real NIST NVD CVE matches
  - Port 18022: OpenSSH 7.2p2 banner      -> Triggers real NIST NVD CVE matches
  - Port 18080: Apache/2.4.49 HTTP header -> Triggers high/critical NVD CVEs
  - Port 18081: nginx (version hidden)    -> Proves false-positive suppression
  - Port 18082: PHP/7.3.1 X-Powered-By    -> Proves multi-header extraction
"""

from __future__ import annotations

import argparse
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"


def _start_banner_server(
    host: str, port: int, banner: bytes, label: str, stop_event: threading.Event
) -> threading.Thread:
    def _serve() -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(16)
        srv.settimeout(0.5)
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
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

    t = threading.Thread(target=_serve, name=f"banner-{label}-{port}", daemon=True)
    t.start()
    return t


def _make_http_handler(server_header: str, extra_headers: dict[str, str], page_title: str):
    class MockLabHTTPHandler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""

        def version_string(self) -> str:
            return server_header

        def _send_common(self, include_body: bool) -> None:
            body = (
                f"<!doctype html><html><head><title>{page_title}</title></head>"
                f"<body><h1>{page_title}</h1>"
                f"<p>SentinelScan Authorized Lab Target on {HOST}.</p></body></html>"
            ).encode("utf-8")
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

    return MockLabHTTPHandler


def _start_http_server(
    host: str, port: int, server_header: str, extra_headers: dict[str, str], title: str
) -> ThreadingHTTPServer:
    handler = _make_http_handler(server_header, extra_headers, title)
    httpd = ThreadingHTTPServer((host, port), handler)
    t = threading.Thread(target=httpd.serve_forever, name=f"http-{port}", daemon=True)
    t.start()
    return httpd


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelScan Authorized Lab Target Simulator")
    parser.add_argument(
        "--host",
        default=HOST,
        help="Bind address (default: 127.0.0.1; use 0.0.0.0 only on an isolated lab hotspot/LAN)",
    )
    args = parser.parse_args()
    bind_host = args.host

    stop_event = threading.Event()
    http_servers: list[ThreadingHTTPServer] = []

    _start_banner_server(bind_host, 18021, b"220 (vsFTPd 2.3.4)\r\n", "ftp", stop_event)
    _start_banner_server(bind_host, 18022, b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n", "ssh", stop_event)

    http_servers.append(
        _start_http_server(bind_host, 18080, "Apache/2.4.49 (Unix)", {}, "Lab Web App (Apache 2.4.49)")
    )
    http_servers.append(
        _start_http_server(bind_host, 18081, "nginx", {}, "Hardened Reverse Proxy (Version Hidden)")
    )
    http_servers.append(
        _start_http_server(
            bind_host,
            18082,
            "Apache",
            {"X-Powered-By": "PHP/7.3.1"},
            "Legacy PHP Portal (PHP 7.3.1)",
        )
    )

    print("=" * 72)
    print(f" SentinelScan Authorized Lab Target Simulator (Bound to {bind_host})")
    print("=" * 72)
    print(f"  {bind_host}:18021 -> FTP Banner   : 220 (vsFTPd 2.3.4)")
    print(f"  {bind_host}:18022 -> SSH Banner   : SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8")
    print(f"  {bind_host}:18080 -> HTTP Server  : Apache/2.4.49 (Unix)")
    print(f"  {bind_host}:18081 -> HTTP Server  : nginx  [Version Hidden -> False-Positive Guard]")
    print(f"  {bind_host}:18082 -> HTTP Header  : X-Powered-By: PHP/7.3.1")
    print("=" * 72)
    print("Press Ctrl+C to stop all lab services.")
    sys.stdout.flush()

    def _shutdown(*_args) -> None:
        stop_event.set()
        for srv in http_servers:
            srv.shutdown()
            srv.server_close()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    except KeyboardInterrupt:
        _shutdown()
    print("\nLab target simulator stopped cleanly.")


if __name__ == "__main__":
    main()

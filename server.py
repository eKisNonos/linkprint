#!/usr/bin/env python3
"""
coverage: a self-hosted leak test for what your proxy or VPN actually covers.

Run this on a server you control, open the port, and visit it from the device you
want to check. The page it serves measures three things and shows them back to you:

  1. the address the server sees your connection come from, over IPv4 and IPv6
  2. what WebRTC reveals, which can be your real IP even behind a VPN
  3. the fingerprint a plain link already learns about your device

Nothing is hidden from the visitor. The page shows you your own report; the server
just writes the same thing to a log so you can compare runs. It is the self-hosted
version of the "am I leaking" sites, so you are not handing your test to anyone else.

Test your own device, your own server, your own account.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def unmap(ip: str) -> tuple[str, str]:
    """Return (clean_ip, family). Linux dual-stack reports IPv4 as ::ffff:1.2.3.4."""
    if ip.startswith("::ffff:") and "." in ip:
        return ip[7:], "IPv4"
    if ":" in ip:
        return ip, "IPv6"
    return ip, "IPv4"


class C:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


class Report:
    """Builds and prints the coverage report for one visit."""

    def __init__(self, log_path: str, color: C):
        self.log_path = log_path
        self.c = color
        self.lock = threading.Lock()
        self.n = 0

    def record(self, conn_ip: str, family: str, client: dict) -> dict:
        webrtc = client.get("webrtc", {}) or {}
        host_ips = webrtc.get("host", []) or []
        public_ips = webrtc.get("public", []) or []
        fp = client.get("fingerprint", {}) or {}
        fp_hash = hashlib.sha256(
            json.dumps(fp, sort_keys=True).encode()
        ).hexdigest()[:16] if fp else ""

        leaked = sorted({ip for ip in public_ips if ip and ip != conn_ip})
        report = {
            "ts": now(),
            "connection_ip": conn_ip,
            "connection_family": family,
            "webrtc_host": host_ips,
            "webrtc_public": public_ips,
            "webrtc_leaked_extra": leaked,
            "fingerprint": fp,
            "fingerprint_id": fp_hash,
            "user_agent": client.get("ua", ""),
        }
        with self.lock:
            self.n += 1
            with open(self.log_path, "a") as fh:
                fh.write(json.dumps(report, ensure_ascii=False) + "\n")
            self._print(report)
        return report

    def _print(self, r: dict) -> None:
        c = self.c
        line = c("38;5;240", "  " + "-" * 56)
        print()
        print(line)
        print("  " + c("1;38;5;51", "COVERAGE REPORT") + c("38;5;240", f"   visit #{self.n}   {r['ts']}"))
        print(line)
        print("  " + c("38;5;245", "seen from     ")
              + c("1;97", f"{r['connection_ip']}") + c("38;5;240", f"   ({r['connection_family']}, from the socket)"))
        host = ", ".join(r["webrtc_host"]) or c("38;5;240", "none")
        pub = ", ".join(r["webrtc_public"]) or c("38;5;240", "none")
        print("  " + c("38;5;245", "webrtc local  ") + host)
        print("  " + c("38;5;245", "webrtc public ") + (c("1;31", pub) if r["webrtc_public"] else pub))
        if r["webrtc_leaked_extra"]:
            print("  " + c("1;31", "LEAK          ")
                  + c("1;97", ", ".join(r["webrtc_leaked_extra"]))
                  + c("38;5;240", "  (an address the plain connection did not show)"))
        fp = r["fingerprint"]
        if fp:
            print("  " + c("38;5;245", "device        ")
                  + f"{fp.get('platform', '?')}  {fp.get('screen', '?')}  {fp.get('timezone', '?')}  "
                  + f"{fp.get('languages', '?')}")
            print("  " + c("38;5;245", "fingerprint   ") + c("38;5;221", r["fingerprint_id"]))
        print(line)


class Handler(BaseHTTPRequestHandler):
    server_version = "coverage/1.0"
    report: Report = None  # set on the server instance's class at runtime

    def _ip(self) -> tuple[str, str]:
        return unmap(self.client_address[0])

    def _send(self, code: int, body: bytes = b"", ctype: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        ip, family = self._ip()
        if self.path in ("/", "/index.html"):
            try:
                with open(os.path.join(HERE, "report.html"), "rb") as fh:
                    self._send(200, fh.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                self._send(200, b"report.html not found next to server.py\n")
        elif self.path.startswith("/ip"):
            self._send(200, json.dumps({"ip": ip, "family": family}).encode(), "application/json")
        else:
            self._send(404, b"not here\n")

    def do_POST(self) -> None:
        ip, family = self._ip()
        if self.path != "/collect":
            self._send(404, b"not here\n")
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            client = json.loads(raw or b"{}")
        except ValueError:
            client = {}
        client.setdefault("ua", self.headers.get("User-Agent", ""))
        report = self.report.record(ip, family, client)
        self._send(200, json.dumps(report).encode(), "application/json")

    def log_message(self, *a) -> None:
        pass


class DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self) -> None:
        # accept both IPv6 and IPv4 on one socket where the OS allows it
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except (AttributeError, OSError):
            pass
        super().server_bind()


def build_server(port: int, report: Report) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"report": report})
    try:
        return DualStackServer(("::", port), handler)
    except OSError:
        # no IPv6 on this host, fall back to IPv4 only
        srv = ThreadingHTTPServer(("0.0.0.0", port), handler)
        return srv


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="coverage", description="Self-hosted leak test. Your device, your server.")
    p.add_argument("-p", "--port", type=int, default=8080, help="port to listen on (default 8080)")
    p.add_argument("-o", "--log", default="coverage.log", help="log file path (default coverage.log)")
    p.add_argument("--no-color", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    color = C(on=not args.no_color and os.environ.get("NO_COLOR") is None)
    report = Report(args.log, color)
    srv = build_server(args.port, report)
    fam = "IPv6 + IPv4" if srv.address_family == socket.AF_INET6 else "IPv4"

    print(color("1;38;5;51", "coverage") + f"  listening on :{args.port} ({fam}), logging to {args.log}")
    print(color("38;5;240", "open the port to the internet, then visit it from the device you want to check"))
    print(color("38;5;240", "waiting. Ctrl+C to stop."))

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    stop.wait()
    srv.shutdown()
    print(color("38;5;240", f"\n{report.n} visits recorded. bye"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

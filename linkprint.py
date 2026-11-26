#!/usr/bin/env python3
"""
linkprint: a connection-level self-test for what your proxy or VPN actually covers.

You run this on a server you control. It listens for connections and writes down
the raw TCP source address of whoever reaches it, plus the first bytes, the HTTP
headers, and the SOCKS5 handshake if there is one. Then you send yourself a link,
open it on the device you want to check, and read the log. The address that shows
up is the one the rest of the internet sees when you open that link.

The point is the source IP from accept(). It is the connection itself, not an
X-Forwarded-For header a tunnel could add or rewrite, so there is nothing to argue
away afterwards.

Test your own device, your own server, your own account. Nothing here is an attack
on anyone else, and pointing it at other people is both pointless and not the idea.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone

SECRET_PLACEHOLDER = "dd" + "00" * 16  # harmless MTProto secret, just makes the link valid


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class Colors:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


class Recorder:
    """Thread-safe sink: pretty line to the console, one JSON object per line to disk."""

    def __init__(self, log_path: str, color: Colors):
        self.log_path = log_path
        self.c = color
        self.lock = threading.Lock()
        self.total = 0
        self.ips: Counter[str] = Counter()

    def event(self, kind: str, ip: str, **fields) -> None:
        rec = {"ts": now(), "kind": kind, "ip": ip, **fields}
        with self.lock:
            self.total += 1
            if ip:
                self.ips[ip] += 1
            with open(self.log_path, "a") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self._print(kind, ip, fields)

    def _print(self, kind: str, ip: str, fields: dict) -> None:
        c = self.c
        if kind == "connect":
            print()
            print(c("1;31", "  CONNECTION CAPTURED") + c("38;5;240", "  (before any app encryption)"))
            print("  " + c("38;5;245", "peer ip   ") + c("1;97", ip or "?")
                  + c("38;5;240", "   source address from accept(), not a header"))
            print("  " + c("38;5;245", "port      ") + str(fields.get("port", "?")))
            print("  " + c("38;5;245", "time      ") + now())
        elif kind == "first-bytes":
            print("  " + c("38;5;245", "first     ") + fields.get("ascii", "")[:60].replace("\n", " "))
        elif kind == "socks":
            dst = fields.get("dst", "")
            print("  " + c("38;5;221", "socks     ") + f"cmd={fields.get('cmd')} dst={dst}:{fields.get('dst_port')}")
        elif kind == "http":
            print("  " + c("38;5;51", "http      ")
                  + f"{fields.get('method')} {fields.get('path')}  ua={fields.get('ua', '')[:48]}")
            xff = fields.get("xff")
            if xff:
                print("  " + c("38;5;245", "xff       ") + c("38;5;208", xff)
                      + c("38;5;240", "  (header value, weaker than the socket above)"))

    def summary(self) -> None:
        with self.lock:
            if not self.total:
                print(self.c("38;5;240", "  no connections yet"))
                return
            print()
            print(self.c("38;5;221", f"  {self.total} connections, unique source IPs:"))
            for ip, n in self.ips.most_common():
                print(f"    {ip:<42} x{n}")


class TCPListener(threading.Thread):
    """The core. Logs the peer IP on accept, reads the first bytes, and if the
    client speaks SOCKS5 it answers the handshake so a t.me/proxy test completes."""

    daemon = True

    def __init__(self, port: int, rec: Recorder):
        super().__init__()
        self.port = port
        self.rec = rec

    def run(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.port))
        srv.listen(128)
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(conn, addr), daemon=True).start()

    def _client(self, conn: socket.socket, addr) -> None:
        ip, port = addr[0], addr[1]
        self.rec.event("connect", ip, port=port)
        try:
            conn.settimeout(6)
            data = conn.recv(256)
            if not data:
                return
            self.rec.event("first-bytes", ip, hex=data.hex(),
                           ascii=data.decode("latin-1", "replace"), length=len(data))
            if len(data) >= 2 and data[0] == 0x05:
                self._socks5(conn, ip, data)
            elif data[:3] in (b"GET", b"POS", b"HEA"):
                self._http_like(conn, ip, data)
        except Exception as exc:  # noqa: BLE001 - we never want one client to kill the listener
            self.rec.event("error", ip, err=repr(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _socks5(self, conn: socket.socket, ip: str, greeting: bytes) -> None:
        conn.sendall(b"\x05\x00")  # accept "no auth" so the client sends its request
        req = conn.recv(4)
        if len(req) != 4 or req[0] != 0x05:
            return
        cmd, atyp = req[1], req[3]
        if atyp == 0x01:
            dst = socket.inet_ntoa(conn.recv(4))
        elif atyp == 0x03:
            dst = conn.recv(conn.recv(1)[0]).decode("latin-1", "replace")
        elif atyp == 0x04:
            dst = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
        else:
            dst = "?"
        dport = struct.unpack("!H", conn.recv(2))[0]
        self.rec.event("socks", ip, cmd=cmd, dst=dst, dst_port=dport)
        conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00")  # "succeeded", dummy bind

    def _http_like(self, conn: socket.socket, ip: str, first: bytes) -> None:
        # Minimal HTTP read so a browser request on this port is logged too.
        raw = first
        while b"\r\n\r\n" not in raw and len(raw) < 8192:
            chunk = conn.recv(1024)
            if not chunk:
                break
            raw += chunk
        head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
        lines = head.split("\r\n")
        method, path = (lines[0].split(" ") + ["", ""])[:2]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        self.rec.event("http", ip, method=method, path=path,
                       ua=headers.get("user-agent", ""), xff=headers.get("x-forwarded-for", ""))
        body = b"you reached the test server. your address is in its log.\n"
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
        )


def proxy_link(host: str, port: int) -> str:
    return f"https://t.me/proxy?server={host}&port={port}&secret={SECRET_PLACEHOLDER}"


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="linkprint",
        description="Log the real source address of whoever opens your link. Self-test only.",
    )
    p.add_argument("-p", "--port", type=int, default=9000, help="TCP port to listen on (default 9000)")
    p.add_argument("-o", "--log", default="linkprint.log", help="log file path (default linkprint.log)")
    p.add_argument("--link", metavar="HOST:PORT", help="print the t.me/proxy link for this public host:port and exit")
    p.add_argument("--keep", action="store_true", help="append to the log instead of truncating it")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    color = Colors(on=not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None)

    if args.link:
        host, _, port = args.link.partition(":")
        print(proxy_link(host, port or str(args.port)))
        return 0

    if not args.keep and os.path.exists(args.log):
        os.remove(args.log)

    rec = Recorder(args.log, color)
    TCPListener(args.port, rec).start()

    print(color("38;5;51", "linkprint") + f"  listening on 0.0.0.0:{args.port}, logging to {args.log}")
    print(color("38;5;240", "open the port to the internet (a tunnel or a port forward), build a link, and tap it"))
    print(color("38;5;240", "  plain page : ") + f"http://<public-host>:{args.port}/")
    print(color("38;5;240", "  proxy link : ") + f"linkprint --link <public-host>:{args.port}")
    print(color("38;5;240", "waiting for a connection. Ctrl+C for a summary and exit."))

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    stop.wait()

    rec.summary()
    print(color("38;5;240", "\nbye"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

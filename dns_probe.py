#!/usr/bin/env python3
"""
dns_probe: a tiny authoritative DNS server that catches which resolver your device uses.

Your browser never talks to a DNS server directly. It asks a resolver, that resolver
asks another, and so on until a query lands on whoever is authoritative for the name.
If you delegate a zone to this program and then look up a name inside it, the address
that reaches here is the resolver at the end of that chain. If that resolver is your
ISP while you believe a VPN is carrying everything, your DNS is leaking, and the sites
you visit by name are visible to someone you did not choose.

It speaks just enough DNS to answer an A query, by hand, on the standard library. Put a
unique token as the first label (token.leak.example.com) and the log ties the resolver
that asked back to that one test.

  delegate a zone to this host, e.g. in your DNS provider:
      leak.example.com.   NS   this-server.example.com.
      this-server.example.com.  A   <this host's IP>
  then look up  anytoken.leak.example.com  from the device you want to check.

Needs root (or CAP_NET_BIND_SERVICE) for port 53. Use --port 5354 to test unprivileged.
Your zone, your server, your device.
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import struct
import sys
import threading
from datetime import datetime, timezone

TYPE = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class C:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


def parse_question(data: bytes) -> tuple[str, int, int]:
    """Read the QNAME, QTYPE, QCLASS from a query. No compression in questions."""
    labels, i = [], 12
    while True:
        length = data[i]
        if length == 0:
            i += 1
            break
        labels.append(data[i + 1:i + 1 + length].decode("latin-1", "replace"))
        i += 1 + length
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    return ".".join(labels), qtype, qclass


def build_answer(query: bytes, answer_ip: str) -> bytes:
    """Minimal response: echo the question, add one A record via a name pointer."""
    txn = query[:2]
    flags = struct.pack("!H", 0x8400)             # QR=1, AA=1, RCODE=0
    counts = struct.pack("!HHHH", 1, 1, 0, 0)     # 1 question, 1 answer
    end = 12
    while query[end] != 0:
        end += 1 + query[end]
    question = query[12:end + 5]                   # QNAME + QTYPE + QCLASS
    rr = (b"\xc0\x0c"                              # pointer to the question's name
          + struct.pack("!HHI", 1, 1, 30)         # TYPE A, CLASS IN, TTL 30
          + struct.pack("!H", 4) + socket.inet_aton(answer_ip))
    return txn + flags + counts + question + rr


class Probe:
    def __init__(self, log_path: str, color: C):
        self.log_path = log_path
        self.c = color
        self.lock = threading.Lock()
        self.n = 0

    def log(self, resolver_ip: str, qname: str, qtype: int) -> None:
        token = qname.split(".")[0] if qname else ""
        line = f'{now()}\t{resolver_ip}\t{qname}\t{TYPE.get(qtype, qtype)}'
        c = self.c
        with self.lock:
            self.n += 1
            with open(self.log_path, "a") as fh:
                fh.write(line + "\n")
            print()
            print("  " + c("1;38;5;213", "DNS QUERY CAPTURED") + c("38;5;240", f"   query #{self.n}"))
            print("  " + c("38;5;245", "resolver   ") + c("1;97", resolver_ip)
                  + c("38;5;240", "   the server that asked, not your device"))
            print("  " + c("38;5;245", "name       ") + qname)
            print("  " + c("38;5;245", "type       ") + TYPE.get(qtype, str(qtype))
                  + (c("38;5;240", f"   token={token}") if token else ""))


def serve(port: int, answer_ip: str, probe: Probe, stop: threading.Event) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(512)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) < 13:
            continue
        try:
            qname, qtype, _ = parse_question(data)
        except (IndexError, struct.error):
            continue
        probe.log(addr[0], qname, qtype)
        try:
            sock.sendto(build_answer(data, answer_ip), addr)
        except OSError:
            pass
    sock.close()


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="dns_probe", description="Catch which resolver your device uses. Self-test only.")
    p.add_argument("-p", "--port", type=int, default=53, help="UDP port (default 53, needs root)")
    p.add_argument("-a", "--answer", default="127.0.0.1", help="A record to answer with (default 127.0.0.1)")
    p.add_argument("-o", "--log", default="dns_probe.log", help="log file (default dns_probe.log)")
    p.add_argument("--no-color", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    color = C(on=not args.no_color and os.environ.get("NO_COLOR") is None)
    probe = Probe(args.log, color)
    stop = threading.Event()

    try:
        t = threading.Thread(target=serve, args=(args.port, args.answer, probe, stop), daemon=True)
        t.start()
    except PermissionError:
        print(f"port {args.port} needs root; try --port 5354", file=sys.stderr)
        return 1

    print(color("1;38;5;213", "dns_probe") + f"  authoritative on udp/{args.port}, answering A {args.answer}, log {args.log}")
    print(color("38;5;240", "delegate a zone here, then look up <token>.<zone> from the device you want to check"))
    print(color("38;5;240", "waiting. Ctrl+C to stop."))

    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while not stop.is_set():
        stop.wait(0.3)
    print(color("38;5;240", f"\n{probe.n} queries seen. bye"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

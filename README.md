<div align="center">

# linkprint

**See exactly what a link learns about you, and what your proxy or VPN actually covers.**

A small, self-hosted suite that measures the real signals a page can read the moment you open it: the address your connection comes from, what WebRTC reveals, whether IPv6 slips past your tunnel, which DNS resolver your device trusted, and the fingerprint your browser hands over. You run it, you open it, and it shows you your own report. Nothing is hidden, and nothing leaves a server you control.

[![Python](https://img.shields.io/badge/python-3.8%2B-0B0E16?logo=python&logoColor=66FFFF)](https://www.python.org/)
[![deps](https://img.shields.io/badge/deps-none%20(stdlib%20only)-0B0E16)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-0B0E16)](LICENSE)
[![scope](https://img.shields.io/badge/scope-your%20device%20%C2%B7%20your%20server-ff6b81)](#use-it-only-on-yourself)

<br>
<img src="docs/report.png" alt="the linkprint report page, showing a WebRTC address leaking past a VPN" width="62%">

</div>

---

Most people treat a proxy or a VPN like a switch that covers everything they do. It rarely does, and the gaps are wider and quieter than they sound. `linkprint` lets you see them for yourself in a few minutes, on your own hardware, instead of trusting a marketing claim or an argument on the internet.

Every measurement is the real thing, not a header a tunnel could rewrite. The connection address comes straight from the socket. The WebRTC address comes from your browser's own ICE gathering. The resolver address comes from a DNS query that actually reached a server you run. When these disagree with what you believe is protecting you, that disagreement is the finding.

## What it checks

| signal | what it answers | where it comes from |
| --- | --- | --- |
| **Connection IP** | the address the whole internet sees for your request | `accept()` on the socket, IPv4 and IPv6 |
| **Proxy path** | does your in-app proxy actually carry the request, or just the app's messages | a SOCKS5 handshake the server completes and logs |
| **WebRTC** | your real IP, which a page can read even behind a VPN | the browser's ICE candidates via STUN |
| **IPv6** | does your real v6 address leave while the tunnel only speaks v4 | a dual-stack listener that reports the family used |
| **DNS resolver** | which resolver your device trusted, and whether it is your ISP, not your VPN | an authoritative DNS server you delegate a zone to |
| **Fingerprint** | what a plain link already knows about your device | the browser's own `navigator` and `screen` |

## The whole idea, in about twenty lines

Before the suite, the one thing worth internalising. No framework, no magic, nothing clever. That is the uncomfortable part.

```python
import socket, sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(50)
print(f"listening on :{port} ... tap your link")

while True:
    conn, addr = srv.accept()
    print(f"captured  {addr[0]}:{addr[1]}")   # the source address, straight from accept()
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi\n")
    conn.close()
```

It is in [`minimal.py`](minimal.py). Run it, open the port, tap your own link, and the address that prints is you. Everything below is this same idea with the edges handled.

## The tools

Four small programs, standard library only, nothing to install.

### `server.py` + `report.html` — the coverage report

The centrepiece. `server.py` listens on IPv4 and IPv6, serves [`report.html`](report.html), and correlates what your browser measures with the address it actually connected from. The page runs the WebRTC and fingerprint checks in front of you and shows the verdict; the server prints the same report to your terminal and writes it to a log so you can compare runs and devices.

```bash
python3 server.py            # listens on :8080 over IPv4 + IPv6, serves the report page
```

### `dns_probe.py` — the DNS leak catcher

A complete authoritative DNS server written by hand on the standard library. Delegate a zone to it, look up `<token>.<zone>` from the device you are checking, and the address that reaches it is the resolver at the end of your device's DNS chain. If that resolver is your ISP while you believe a VPN is carrying everything, the names of the sites you visit are leaking to someone you did not choose.

```bash
sudo python3 dns_probe.py -a <this host's public IP>    # authoritative on udp/53
```

### `linkprint.py` — the connection-level logger

The focused tool for the proxy test: it logs the source IP, answers a SOCKS5 handshake so a `t.me/proxy` connectivity test completes, and parses a plain HTTP hit, keeping `X-Forwarded-For` separate because a header is weaker evidence than the socket.

```bash
python3 linkprint.py                      # listen on :9000, log to linkprint.log
python3 linkprint.py --link HOST:9000     # print a t.me/proxy link for your public host
```

## The proxy test that makes it clear

Run `linkprint.py`, expose the port, and try it three times from the same device, on cellular:

| run | setup | what you should see |
| --- | --- | --- |
| 1 | app proxy **ON**, open the `t.me/proxy` link | your real address |
| 2 | app proxy **OFF**, same link | the same address (the proxy was never in that path) |
| 3 | app proxy **ON**, open the plain `http://` page in the in-app browser | the same address, with no prompt at all |

If all three match, the proxy you set inside the app covers the app's own messages and not the requests it makes when you open a link. Nothing tells you about that gap.

## What this is, and isn't

A self-test, not a vulnerability and not an exploit. A server seeing who connects to it, a browser revealing an IP over WebRTC, a resolver finishing a lookup: these are how the internet works, not bugs in any one app. A few honest edges, so the result stays credible:

- the addresses are usually your carrier's, your network's, or your resolver's, threads someone can pull, not your name
- it does not defeat Tor or a properly configured system VPN; route everything through those and each signal shows the exit, not you
- every signal reaches a server **you chose to run**, not an attacker sitting on the wire

## Closing the gaps

A proxy set **inside an app** only ever covers that app's own traffic. Link-level privacy needs a **system VPN**, set in the OS, with a **kill switch** that cuts traffic the instant the tunnel drops instead of quietly going direct. Then verify, with exactly these tools, that it actually covers WebRTC, that IPv6 does not leave by the side door, and that DNS resolves through the tunnel. "I have a VPN on" and "I am actually covered" are two different sentences, and this suite is how you tell them apart.

## Use it only on yourself

Your device, your server, your account, your zone. This exists to check your own setup and to make a point that is easier to see than to say. Pointing it at other people is both useless for that and not the idea.

## License

MIT. See [LICENSE](LICENSE).

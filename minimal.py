#!/usr/bin/env python3
# linkprint, the whole idea. Run it, open the port, tap your own link.
# The address it prints is the one the internet sees when you open that link.
import socket
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", port))
srv.listen(50)
print(f"listening on :{port} ... tap your link")

while True:
    conn, addr = srv.accept()
    print(f"captured  {addr[0]}:{addr[1]}")   # the source address, straight from accept()
    try:
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi\n")
    finally:
        conn.close()

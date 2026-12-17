#!/usr/bin/env python3
"""Tiny proxy servers for testing NetGuard's proxy support (no dependencies).
   python3 tools/testproxy.py            -> echo :19000, socks5 :19001, socks5+auth :19002 (u/p), socks4 :19003,
                                            http :19004, http+auth :19005 (u/p)
"""
import socket, struct, threading, base64, sys

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass

def relay(c, up):
    t = threading.Thread(target=pipe, args=(c, up), daemon=True); t.start()
    pipe(up, c); t.join(timeout=5)
    for s in (c, up):
        try: s.close()
        except OSError: pass

def recvn(c, n):
    d = b""
    while len(d) < n:
        x = c.recv(n - len(d))
        if not x: raise OSError("eof")
        d += x
    return d

def serve(port, handler):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(64)
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=lambda: safe(handler, c), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

def safe(h, c):
    try: h(c)
    except Exception: 
        try: c.close()
        except OSError: pass

def echo(c):
    while True:
        d = c.recv(65536)
        if not d: break
        c.sendall(d)
    c.close()

def socks5(auth):
    def h(c):
        ver, n = recvn(c, 2); methods = recvn(c, n)
        if auth:
            if 2 not in methods: c.sendall(b"\x05\xff"); c.close(); return
            c.sendall(b"\x05\x02")
            recvn(c, 1); ul = recvn(c, 1)[0]; u = recvn(c, ul); pl = recvn(c, 1)[0]; p = recvn(c, pl)
            if (u, p) != (b"u", b"p"): c.sendall(b"\x01\x01"); c.close(); return
            c.sendall(b"\x01\x00")
        else:
            c.sendall(b"\x05\x00")
        v, cmd, _, at = recvn(c, 4)
        if at == 1: host = socket.inet_ntoa(recvn(c, 4))
        elif at == 3: host = recvn(c, recvn(c, 1)[0]).decode()
        else: c.sendall(b"\x05\x08\x00\x01" + bytes(6)); c.close(); return
        port = struct.unpack(">H", recvn(c, 2))[0]
        try: up = socket.create_connection((host, port), 5)
        except OSError: c.sendall(b"\x05\x05\x00\x01" + bytes(6)); c.close(); return
        c.sendall(b"\x05\x00\x00\x01" + bytes(6))
        relay(c, up)
    return h

def socks4(c):
    v, cmd = recvn(c, 2); port = struct.unpack(">H", recvn(c, 2))[0]; ip = recvn(c, 4)
    while recvn(c, 1) != b"\x00": pass
    if ip[:3] == b"\x00\x00\x00" and ip[3] != 0:
        host = b""
        while True:
            ch = recvn(c, 1)
            if ch == b"\x00": break
            host += ch
        host = host.decode()
    else: host = socket.inet_ntoa(ip)
    try: up = socket.create_connection((host, port), 5)
    except OSError: c.sendall(b"\x00\x5b" + bytes(6)); c.close(); return
    c.sendall(b"\x00\x5a" + bytes(6))
    relay(c, up)

def http(auth):
    def h(c):
        buf = b""
        while b"\r\n\r\n" not in buf: buf += c.recv(1)
        head = buf.decode(errors="replace"); first = head.split("\r\n")[0].split()
        if first[0] != "CONNECT": c.sendall(b"HTTP/1.1 405 no\r\n\r\n"); c.close(); return
        if auth:
            want = "Basic " + base64.b64encode(b"u:p").decode()
            if ("Proxy-Authorization: " + want) not in head:
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"); c.close(); return
        host, port = first[1].rsplit(":", 1)
        try: up = socket.create_connection((host, int(port)), 5)
        except OSError: c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"); c.close(); return
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        relay(c, up)
    return h

if __name__ == "__main__":
    serve(19000, echo); serve(19001, socks5(False)); serve(19002, socks5(True)); serve(19003, socks4)
    serve(19004, http(False)); serve(19005, http(True))
    print("test proxies up", flush=True)
    threading.Event().wait(float(sys.argv[1]) if len(sys.argv) > 1 else 3600)

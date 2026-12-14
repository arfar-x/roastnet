"""Test servers that run in the peer namespace P (see run.sh)."""
import socket, ssl, sys, threading, time

CTL = "/tmp/rn/ctl"      # lines: mode=normal|garbage|hang  ip=<address>
COUNT = "/tmp/rn/count"  # total bytes received on port 9000


def ctl():
    d = {"mode": "normal", "ip": "203.0.113.50"}
    try:
        for l in open(CTL):
            if "=" in l:
                k, v = l.strip().split("=", 1)
                d[k] = v
    except OSError:
        pass
    return d


def https(addr, fam, ctx):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 443)); s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=https_conn, args=(c, ctx), daemon=True).start()


def https_conn(c, ctx):
    try:
        c.settimeout(5)
        t = ctx.wrap_socket(c, server_side=True)
        t.recv(2048)
        d = ctl()
        if d["mode"] == "hang":
            time.sleep(10)
            return
        body = "<html>not an ip</html>" if d["mode"] == "garbage" else d["ip"] + "\n"
        t.sendall(("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)).encode())
        t.close()
    except Exception:
        pass


def plain(addr, fam, port, count):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port)); s.listen(16)
    while True:
        c, _ = s.accept()
        if count:
            threading.Thread(target=counter, args=(c,), daemon=True).start()
        else:
            c.close()


def counter(c):
    while True:
        try:
            b = c.recv(100)
        except OSError:
            return
        if not b:
            return
        with open(COUNT, "a") as f:
            f.write("x" * len(b))


def udp_echo(addr, fam, port):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, port))
    while True:
        d, a = s.recvfrom(100)
        s.sendto(d, a)


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/rn/srv.pem", "/tmp/rn/srv.key")
v4, v6 = socket.AF_INET, socket.AF_INET6
for target, args in [
    (https, ("198.51.100.7", v4, ctx)), (https, ("2001:db8:100::7", v6, ctx)),
    (plain, ("0.0.0.0", v4, 8080, False)), (plain, ("::", v6, 8080, False)),
    (plain, ("10.64.0.1", v4, 9000, True)), (plain, ("fd00:64::1", v6, 9000, True)),
    (udp_echo, ("203.0.113.10", v4, 51820)), (udp_echo, ("2001:db8:200::10", v6, 51820)),
]:
    threading.Thread(target=target, args=args, daemon=True).start()
print("READY", flush=True)
time.sleep(3600)

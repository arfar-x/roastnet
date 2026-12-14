"""Small client for the tests: tcp, udp and a slow stream, optionally with the check mark."""
import socket, sys, time

MARK = 0x726f6173
mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
mark = "mark" in sys.argv[4:]
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
if mode == "tcp":
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(1.5)
    if mark:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
    try:
        s.connect((host, port)); print("CONNECTED")
    except Exception as e:
        print("FAILED", type(e).__name__)
elif mode == "udp":
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(1.5)
    s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", 51820))
    try:
        s.sendto(b"ping", (host, port)); s.recvfrom(100); print("REPLY")
    except Exception as e:
        print("NO-REPLY", type(e).__name__)
elif mode == "stream":   # keep one connection open and send a byte every 0.2 s
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(2); s.connect((host, port))
    end = time.time() + float(sys.argv[4])
    while time.time() < end:
        try: s.send(b"x")
        except Exception: pass
        time.sleep(0.2)

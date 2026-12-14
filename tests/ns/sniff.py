"""Prints one line per IPv4/IPv6 packet that arrives on an interface (used inside a namespace).
usage: sniff.py IFACE SECONDS"""
import socket, struct, sys, time

iface, secs = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((iface, 0)); s.settimeout(0.2)
end = time.time() + secs
while time.time() < end:
    try:
        f, a = s.recvfrom(65535)
    except socket.timeout:
        continue
    if a[2] == 4:   # packets we sent ourselves
        continue
    et = struct.unpack("!H", f[12:14])[0]; p = f[14:]
    if et == 0x0800:
        pr = p[9]; ihl = (p[0] & 15) * 4
        o = "v4 %s>%s proto=%d" % (socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), pr)
        if pr in (6, 17): o += " dp=%d" % struct.unpack("!H", p[ihl + 2:ihl + 4])[0]
        print(o, flush=True)
    elif et == 0x86dd:
        print("v6 %s>%s nh=%d" % (socket.inet_ntop(socket.AF_INET6, p[8:24]), socket.inet_ntop(socket.AF_INET6, p[24:40]), p[6]), flush=True)

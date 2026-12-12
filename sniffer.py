#!/usr/bin/env python3
import argparse
import datetime
import ipaddress
import select
import signal
import socket
import struct
import sys
import time

FLAGS = ((1, "F"), (2, "S"), (4, "R"), (8, "P"), (16, "."), (32, "U"), (64, "E"), (128, "W"))


def fmt_flags(f):
    s = "".join(c for m, c in FLAGS if f & m)
    return f"[{s}]" if s else "[]"


def fmt_mac(b):
    return ":".join(f"{x:02x}" for x in b)


def fmt_ip(ip, port, v6):
    if port is None:
        return ip or ""
    return f"[{ip}]:{port}" if v6 else f"{ip}:{port}"


def parse_l4(p, d, proto, v6, mf, trunc):
    if trunc:
        return
    if proto == 6 and len(d) >= 20:
        sp, dp, seq, ack, doff_r, fl, win, cksum, _ = struct.unpack("!HHIIBBHHH", d[:20])
        doff = (doff_r >> 4) * 4
        if doff < 20 or len(d) < doff:
            return
        fs = fmt_flags(fl)
        p["sport"] = sp
        p["dport"] = dp
        p["l4_ok"] = True
        p["proto"] = "TCP"
        p["info"] = fs
        p["layers"].append(f"TCP: sport={sp} dport={dp} seq={seq} ack={ack} flags={fs} win={win} cksum=0x{cksum:04x}")
    elif proto == 17 and len(d) >= 8:
        sp, dp, ulen, cksum = struct.unpack("!HHHH", d[:8])
        if ulen < 8 or (not mf and len(d) < ulen):
            return
        p["sport"] = sp
        p["dport"] = dp
        p["l4_ok"] = True
        p["proto"] = "UDP"
        p["layers"].append(f"UDP: sport={sp} dport={dp} len={ulen} cksum=0x{cksum:04x}")


def parse_pkt(buf):
    p = {"len": len(buf), "layers": [], "proto": f"RAW(len={len(buf)})", "info": "", "eth": None, "ip_proto": None, "l4_ok": False, "sip": None, "dip": None, "sport": None, "dport": None, "v6": False}
    if len(buf) < 14:
        return p
    et = struct.unpack("!H", buf[12:14])[0]
    p["eth"] = et
    p["proto"] = f"ETH(type=0x{et:04x})"
    p["layers"].append(f"Ethernet: src={fmt_mac(buf[6:12])} dst={fmt_mac(buf[:6])} type=0x{et:04x}")
    pay = buf[14:]

    if et == 0x0800 and len(pay) >= 20 and (pay[0] >> 4) == 4:
        tlen, ident, ff = struct.unpack("!HHH", pay[2:8])
        ttl = pay[8]
        pr = pay[9]
        cksum = struct.unpack("!H", pay[10:12])[0]
        ihl = (pay[0] & 0x0F) * 4
        if ihl < 20 or len(pay) < ihl or tlen < ihl:
            return p
        sip = socket.inet_ntop(socket.AF_INET, pay[12:16])
        dip = socket.inet_ntop(socket.AF_INET, pay[16:20])
        f_bits = (ff >> 13) & 7
        mf = bool(f_bits & 1)
        fl = "+".join(n for m, n in ((4, "R"), (2, "DF"), (1, "MF")) if f_bits & m) or "none"
        p["ip_proto"] = pr
        p["sip"] = sip
        p["dip"] = dip
        p["proto"] = f"IPv4(proto={pr})"
        p["layers"].append(f"IPv4: src={sip} dst={dip} ttl={ttl} proto={pr} len={tlen} id=0x{ident:04x} flags={fl} frag={ff & 0x1FFF} cksum=0x{cksum:04x}")
        if (ff & 0x1FFF) == 0:
            parse_l4(p, pay[ihl : min(len(pay), tlen)], pr, False, mf, len(pay) < tlen)

    elif et == 0x86DD and len(pay) >= 40:
        vtf, plen = struct.unpack("!IH", pay[:6])
        if (vtf >> 28) != 6:
            return p
        nh = pay[6]
        hl = pay[7]
        sip = socket.inet_ntop(socket.AF_INET6, pay[8:24])
        dip = socket.inet_ntop(socket.AF_INET6, pay[24:40])
        p["ip_proto"] = nh
        p["sip"] = sip
        p["dip"] = dip
        p["v6"] = True
        p["proto"] = f"IPv6(nh={nh})"
        p["layers"].append(f"IPv6: src={sip} dst={dip} hlim={hl} nh={nh} plen={plen} fl=0x{vtf & 0xFFFFF:05x}")
        if nh in (6, 17):
            parse_l4(p, pay[40 : min(len(pay), 40 + plen)], nh, True, False, len(pay) < 40 + plen)
    return p


def hexdump(data):
    lines = []
    for i in range(0, len(data), 16):
        ch = data[i : i + 16]
        hx = " ".join(f"{b:02x}" for b in ch)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in ch)
        lines.append(f"{i:04x}  {hx:<47}  {asc}")
    return "\n".join(lines)


class Pcap:
    def __init__(self, path):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def write(self, ts, raw):
        sec = int(ts)
        usec = min(999999, int((ts - sec) * 1_000_000))
        self.f.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)) + raw)

    def close(self):
        if not self.f.closed:
            self.f.flush()
            self.f.close()


def m_host(p, addr, dr):
    t = ipaddress.ip_address(addr)
    s = ipaddress.ip_address(p["sip"]) if p["sip"] else None
    d = ipaddress.ip_address(p["dip"]) if p["dip"] else None
    return (s == t if dr == "src" else d == t if dr == "dst" else s == t or d == t)


def m_net(p, cidr, dr):
    n = ipaddress.ip_network(cidr, strict=False)
    s = ipaddress.ip_address(p["sip"]) if p["sip"] else None
    d = ipaddress.ip_address(p["dip"]) if p["dip"] else None
    hit = lambda ip: ip is not None and ip.version == n.version and ip in n
    return hit(s) if dr == "src" else hit(d) if dr == "dst" else (hit(s) or hit(d))


def m_port(p, pt, dr):
    if not p["l4_ok"]:
        return False
    return p["sport"] == pt if dr == "src" else p["dport"] == pt if dr == "dst" else (p["sport"] == pt or p["dport"] == pt)


class Parser:
    def __init__(self, expr):
        self.toks = []
        self.i = 0
        cur = []
        for ch in expr:
            if ch.isspace() or ch in "()":
                if cur:
                    self.toks.append("".join(cur))
                    cur = []
                if ch in "()":
                    self.toks.append(ch)
            else:
                cur.append(ch)
        if cur:
            self.toks.append("".join(cur))

    def pk(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def nx(self):
        t = self.pk()
        if t is not None:
            self.i += 1
        return t

    def parse(self):
        if not self.toks:
            return lambda _: True
        fn = self.or_()
        if self.pk() is not None:
            raise ValueError(f"Unexpected token: {self.pk()}")
        return fn

    def or_(self):
        f = self.and_()
        while self.pk() == "or":
            self.nx()
            g = self.and_()
            f = (lambda a, b: lambda p: a(p) or b(p))(f, g)
        return f

    def and_(self):
        f = self.not_()
        while self.pk() == "and":
            self.nx()
            g = self.not_()
            f = (lambda a, b: lambda p: a(p) and b(p))(f, g)
        return f

    def not_(self):
        if self.pk() == "not":
            self.nx()
            g = self.not_()
            return lambda p: not g(p)
        return self.prim()

    def prim(self):
        t = self.pk()
        if not t:
            raise ValueError("Unexpected end")
        if t == "(":
            self.nx()
            fn = self.or_()
            if self.nx() != ")":
                raise ValueError("Missing ')'")
            return fn
        if t in ("tcp", "udp", "ip", "ip6"):
            self.nx()
            return {
                "tcp": lambda p: p["l4_ok"] and p["ip_proto"] == 6,
                "udp": lambda p: p["l4_ok"] and p["ip_proto"] == 17,
                "ip": lambda p: p["eth"] == 0x0800,
                "ip6": lambda p: p["eth"] == 0x86DD,
            }[t]
        dr = self.nx() if t in ("src", "dst") else None
        kw = self.nx()
        val = self.nx()
        if not val:
            raise ValueError(f"Missing arg after {kw}")
        if kw == "host":
            ipaddress.ip_address(val)
            return lambda p, v=val, d=dr: m_host(p, v, d)
        if kw == "net":
            ipaddress.ip_network(val, strict=False)
            return lambda p, v=val, d=dr: m_net(p, v, d)
        if kw == "port" and val.isdigit() and 0 <= int(val) <= 65535:
            return lambda p, pt=int(val), d=dr: m_port(p, pt, d)
        raise ValueError(f"Bad primitive: {kw} {val}")


def main():
    ap = argparse.ArgumentParser(prog="sniffer")
    ap.add_argument("-i", "--iface", dest="ifaces", action="append", required=True)
    ap.add_argument("-w", dest="out")
    ap.add_argument("-c", dest="cnt", type=int)
    ap.add_argument("-v", action="store_true")
    ap.add_argument("-x", action="store_true")
    ap.add_argument("--proto", choices=["tcp", "udp"])
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("expr", nargs="*")
    args = ap.parse_args()

    if args.cnt is not None and args.cnt <= 0:
        ap.error("-c must be > 0")
    if args.port is not None and not (0 <= args.port <= 65535):
        ap.error("bad --port")
    if args.host:
        try:
            ipaddress.ip_address(args.host)
        except ValueError as e:
            ap.error(str(e))
    try:
        bpf = Parser(" ".join(args.expr)).parse()
    except ValueError as e:
        ap.error(str(e))

    def match(p):
        if args.proto == "tcp" and not (p["l4_ok"] and p["ip_proto"] == 6):
            return False
        if args.proto == "udp" and not (p["l4_ok"] and p["ip_proto"] == 17):
            return False
        if args.host and not m_host(p, args.host, None):
            return False
        if args.port is not None and not m_port(p, args.port, None):
            return False
        return bpf(p)

    run = True

    def stop(_s, _f):
        nonlocal run
        run = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    pcap = None
    socks = []
    n = 0

    try:
        if args.out:
            pcap = Pcap(args.out)
        for ifc in args.ifaces:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.bind((ifc, 0))
            s.setblocking(False)
            socks.append((s, ifc))
        smap = {s.fileno(): (s, ifc) for s, ifc in socks}

        while run and (args.cnt is None or n < args.cnt):
            try:
                rl = select.select(list(smap), [], [], 0.2)[0]
            except InterruptedError:
                break
            for fd in rl:
                if not run or (args.cnt is not None and n >= args.cnt):
                    break
                s = smap[fd][0]
                ifc = smap[fd][1]
                try:
                    raw = s.recv(65535)
                except BlockingIOError:
                    continue
                except OSError:
                    continue
                ts = time.time()
                p = parse_pkt(raw)
                if not match(p):
                    continue
                n += 1
                if pcap:
                    pcap.write(ts, raw)
                tm = datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")
                src_s = fmt_ip(p["sip"], p["sport"], p["v6"])
                dst_s = fmt_ip(p["dip"], p["dport"], p["v6"])
                if not p["sip"] and len(raw) >= 14:
                    src_s = fmt_mac(raw[6:12])
                    dst_s = fmt_mac(raw[:6])
                info = f" {p['info']}" if p["info"] else ""
                print(f"{tm} {ifc} {p['proto']} {src_s} > {dst_s} {p['len']}{info}", flush=True)
                if args.v:
                    for layer in p["layers"]:
                        print(f"    {layer}", flush=True)
                if args.x:
                    print(hexdump(raw), flush=True)
    except PermissionError:
        print("Permission denied", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        for s, _ in socks:
            try:
                s.close()
            except OSError:
                pass
        if pcap:
            try:
                pcap.close()
            except OSError as e:
                print(f"PCAP close error: {e}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
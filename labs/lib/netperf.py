#!/usr/bin/env python3
"""Tiny measurement tool shared by every baseline (bare IP, WireGuard, Outsy).

  netperf.py tcp-server PORT
  netperf.py tcp-client HOST PORT SECS [STREAMS]   -> JSON goodput
  netperf.py udp-echo PORT
  netperf.py udp-rtt HOST PORT SECS INTERVAL_MS    -> JSON RTT percentiles
  netperf.py tcp-echo PORT
  netperf.py tcp-rtt HOST PORT SECS INTERVAL_MS    -> JSON request/response percentiles
Same code on every path so results are comparable.
"""
import json, socket, sys, threading, time


def pct(v, p):
    v = sorted(v)
    return v[round((len(v) - 1) * p)] if v else float("nan")


def tcp_server(port):
    s = socket.socket(socket.AF_INET6 if ":" in sys.argv[3:4].__str__() else socket.AF_INET)
    s = socket.create_server(("::" if len(sys.argv) > 3 and sys.argv[3] == "6" else "0.0.0.0", port),
                             family=socket.AF_INET6 if len(sys.argv) > 3 and sys.argv[3] == "6" else socket.AF_INET,
                             reuse_port=False)
    def h(c):
        while c.recv(1 << 20):
            pass
        c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=h, args=(c,), daemon=True).start()


def tcp_client(host, port, secs, streams):
    total = [0] * streams
    stop = time.time() + secs
    buf = b"x" * (1 << 17)

    def w(i):
        s = socket.create_connection((host, port))
        while time.time() < stop:
            s.sendall(buf)
            total[i] += len(buf)
        s.close()
    t0 = time.time()
    ts = [threading.Thread(target=w, args=(i,)) for i in range(streams)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    el = time.time() - t0
    print(json.dumps({"test": "tcp", "streams": streams, "goodput_mbps": sum(total) * 8 / el / 1e6}))


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(d, a)


def udp_rtt(host, port, secs, interval_ms):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    rt, sent = [], 0
    end = time.time() + secs
    while time.time() < end:
        t = time.perf_counter()
        s.sendto(b"p" * 64, (host, port))
        sent += 1
        try:
            s.recvfrom(2048)
            rt.append((time.perf_counter() - t) * 1e3)
        except socket.timeout:
            pass
        time.sleep(interval_ms / 1000)
    print(json.dumps({"test": "udp_rtt", "sent": sent, "received": len(rt), "p50_ms": pct(rt, .5),
                      "p95_ms": pct(rt, .95), "p99_ms": pct(rt, .99)}))


def tcp_echo(port):
    s = socket.create_server(("0.0.0.0", port))

    def h(c):
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
        c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=h, args=(c,), daemon=True).start()


def tcp_rtt(host, port, secs, interval_ms):
    s = socket.create_connection((host, port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rt, sent = [], 0
    end = time.time() + secs
    while time.time() < end:
        t = time.perf_counter()
        s.sendall(b"p" * 64)
        sent += 1
        try:
            got = 0
            while got < 64:
                got += len(s.recv(64 - got))
            rt.append((time.perf_counter() - t) * 1e3)
        except (socket.timeout, OSError):
            break
        time.sleep(interval_ms / 1000)
    print(json.dumps({"test": "tcp_rtt", "sent": sent, "received": len(rt), "p50_ms": pct(rt, .5),
                      "p95_ms": pct(rt, .95), "p99_ms": pct(rt, .99)}))


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "tcp-server":
        tcp_server(int(sys.argv[2]))
    elif c == "tcp-client":
        tcp_client(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 1)
    elif c == "udp-echo":
        udp_echo(int(sys.argv[2]))
    elif c == "udp-rtt":
        udp_rtt(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))
    elif c == "tcp-echo":
        tcp_echo(int(sys.argv[2]))
    elif c == "tcp-rtt":
        tcp_rtt(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))

#!/usr/bin/env python3
"""Drive the privileged helper directly with typed requests (lab use).

  helperctl.py SOCKET req '{"op":"status"}'
  helperctl.py SOCKET apply  ID GEN VALID_SECS CIDR [CIDR...] [--confirm N] [--digest D]
  helperctl.py SOCKET preview ID GEN VALID_SECS CIDR [CIDR...]
Prints the single JSON response line.
"""
import json, socket, sys, time


def call(sock, req):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(sock)
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(65536)
        if not c:
            break
        buf += c
    return buf.decode().strip()


def plan(pid, gen, valid, cidrs):
    return {
        "id": pid,
        "generation": int(gen),
        "valid_until": int(time.time()) + int(valid),
        "tun": {"name": "outsy0", "mtu": 1380, "addrs": ["198.18.0.9/32"], "owner_uid": None},
        "routes": [{"dst": c, "src": "198.18.0.9"} for c in cidrs],
        "gateway": None,
        "dns": None,
    }


def main():
    sock, kind = sys.argv[1], sys.argv[2]
    if kind == "req":
        print(call(sock, json.loads(sys.argv[3])))
        return
    pid, gen, valid = sys.argv[3], sys.argv[4], sys.argv[5]
    rest = sys.argv[6:]
    confirm = digest = None
    cidrs = []
    i = 0
    while i < len(rest):
        if rest[i] == "--confirm":
            confirm = int(rest[i + 1]); i += 2
        elif rest[i] == "--digest":
            digest = rest[i + 1]; i += 2
        else:
            cidrs.append(rest[i]); i += 1
    p = plan(pid, gen, valid, cidrs)
    if kind == "apply":
        print(call(sock, {"op": "apply", "plan": p, "expect_digest": digest, "confirm_within": confirm}))
    elif kind == "preview":
        print(call(sock, {"op": "preview", "plan": p}))
    else:
        sys.exit("unknown kind")


main()

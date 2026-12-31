#!/usr/bin/env python3
"""Check two short-lived relay allocations on this host. No external peer or microphone."""
import argparse
import base64
from contextlib import ExitStack, suppress
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import struct
import sys
import time

MAGIC = 0x2112A442


def need(ok, message):
    if not ok:
        raise ValueError(message)


def attr(key, value):
    return struct.pack("!HH", key, len(value)) + value + bytes(-len(value) % 4)


def packet(kind, data, key=None):
    size = len(data) + (24 if key else 0)
    msg = struct.pack("!HHI", kind, size, MAGIC) + secrets.token_bytes(12) + data
    if key:
        msg += attr(8, hmac.digest(key, msg, "sha1"))
    return msg


def fields(msg, key=None):
    need(len(msg) >= 20, "Truncated TURN header")
    kind, size, magic = struct.unpack("!HHI", msg[:8])
    need(magic == MAGIC and size == len(msg)-20 and size % 4 == 0, "Invalid TURN frame")
    data = {}
    i = 20
    while i < len(msg):
        k, n = struct.unpack_from("!HH", msg, i)
        need(i+4+n <= len(msg), "Truncated attribute")
        data[k] = msg[i+4:i+4+n]
        if k == 8 and key:
            prefix = msg[:2] + struct.pack("!H", i+24-20) + msg[4:i]
            need(hmac.compare_digest(hmac.digest(key, prefix, "sha1"), data[8]), "Bad response integrity")
            break
        i += 4+n+(-n % 4)
    need(not key or 8 in data, "Unsigned reply")
    return kind, data


def exact(sock, length):
    out = bytearray()
    while len(out) < length:
        chunk = sock.recv(length-len(out))
        need(chunk, "Relay closed connection")
        out.extend(chunk)
    return bytes(out)


def receive(sock):
    if sock.type == socket.SOCK_DGRAM:
        return sock.recv(65535)
    header = exact(sock, 20)
    return header + exact(sock, int.from_bytes(header[2:4], "big"))


def allocate(stack, cfg, transport):
    ip = cfg["relay-ip"]
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM))
    sock.settimeout(4)
    # On this host, replies to a public client address would hit the
    # relay-only output guard. Keep client traffic distinct from peer data.
    sock.bind(("127.0.0.1", 0))
    sock.connect((ip, int(cfg["tls-listening-port" if transport == "tls" else "listening-port"])))
    if transport == "tls":
        sock = stack.enter_context(ssl.create_default_context().wrap_socket(sock, server_hostname=cfg["realm"]))
    user = (str(int(time.time()) + 120) + ":" + secrets.token_hex(6)).encode()
    password = base64.b64encode(hmac.digest(cfg["static-auth-secret"].encode(), user, "sha1"))
    request = attr(25, b"\x11\0\0\0") + attr(13, struct.pack("!I", 60))

    def exchange(kind, data, key=None):
        req = packet(kind, data, key)
        sock.sendall(req)
        msg = receive(sock)
        need(msg[8:20] == req[8:20], "Unexpected transaction")
        response, props = fields(msg, key if msg[:2] == struct.pack('!H', kind + 0x100) else None)
        if 9 in props:
            code = props[9][2]*100+props[9][3]
            need(not key and response == 0x113 and code == 401, f"TURN request rejected ({code})")
        else:
            need(key and response == kind + 0x100, "Unexpected authentication response")
        return props

    challenge = exchange(3, request)
    realm = challenge[20]
    need(realm == cfg["realm"].encode(), "Unexpected realm")
    # RFC 5389 long-term credential format required by coturn's TURN REST mode.
    key = hashlib.md5(b":".join((user, realm, password))).digest()
    auth = attr(6, user) + attr(20, realm) + attr(21, challenge[21])
    addr = exchange(3, auth + request, key)[22]
    need(len(addr) == 8 and addr[:2] == b"\0\1", "Need an IPv4 relay")
    port = int.from_bytes(addr[2:4], "big") ^ (MAGIC >> 16)
    host = ipaddress.IPv4Address(int.from_bytes(addr[4:], "big") ^ MAGIC)
    need(str(host) == ip and int(cfg["min-port"]) <= port <= int(cfg["max-port"]), "Unexpected relay endpoint")

    def release():
        with suppress(OSError):
            sock.sendall(packet(4, auth+attr(13, bytes(4)), key))
    stack.callback(release)

    def permit(peer):
        exchange(8, auth + attr(18, peer), key)
    return sock, addr, permit


def check(cfg, transport):
    with ExitStack() as stack:
        left, right = [allocate(stack, cfg, transport) for _ in range(2)]
        need(left[1] != right[1], "Duplicate allocation")
        left[2](right[1])
        right[2](left[1])
        for sender, receiver in [(left, right), (right, left)]:
            payload = secrets.token_bytes(24)
            sender[0].sendall(packet(0x16, attr(18, receiver[1])+attr(19, payload)))
            kind, result = fields(receive(receiver[0]))
            need(kind == 0x17 and result.get(18) == sender[1] and result.get(19) == payload, "Peer data mismatch")
    print(transport.upper(), "two-way relay passed")


def read_config(path):
    meta = path.lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o037, "Check config ownership and permissions")
    cfg = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line and not line.startswith("#"))
    ip = str(ipaddress.IPv4Address(cfg["relay-ip"]))
    need(cfg["listening-ip"] == ip, "This probe requires a directly assigned local IPv4 address")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((ip, 0))
    return cfg


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("/etc/turnserver.conf"))
    parser.add_argument("--transport", choices=["udp", "tcp", "tls", "all"], default="all")
    args = parser.parse_args()
    try:
        cfg = read_config(args.config)
        for mode in ("udp", "tcp", "tls") if args.transport == "all" else (args.transport,):
            check(cfg, mode)
    except (OSError, ValueError, KeyError, IndexError, struct.error) as exc:
        sys.exit(str(exc) if type(exc) is ValueError else "Relay check failed. Review the local config, service, TLS and firewall.")

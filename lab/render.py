#!/usr/bin/env python3
"""Build protected files only on a dedicated teaching host. No shell or network services are started."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import secrets
import socket
import sys

TEMPLATES = Path(__file__).resolve().parent
OUTPUT = Path("/etc/turn-lab")


def render(host, ip, uid, shared, example=False):
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host) or len(host)>253:
        raise ValueError("Use a lowercase fully qualified DNS name.")
    address = ipaddress.IPv4Address(ip)
    if example:
        if host != "relay.example.org" or ip != "192.0.2.10" or shared != "EXAMPLE_ONLY":
            raise ValueError("Example inputs must be fictional.")
    elif (not address.is_global or address.is_multicast or host.endswith((".example.org", ".example.com", ".example.net"))
          or not re.fullmatch(r"[A-Za-z0-9_-]{40,128}", shared)):
        raise ValueError("Use a real classroom domain, assigned public IPv4 and a generated private key.")
    if type(uid) is not int or not 0 < uid < 65534:
        raise ValueError("Expected a dedicated unprivileged service UID.")
    def fill(file):
        return (TEMPLATES/file).read_text().replace("@DOMAIN@",host).replace("@IP@",ip).replace(
            "@UID@",str(uid)).replace("@KEY@",shared)
    return fill("relay.conf.in"), fill("guard.nft.in")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--example",action="store_true")
    parser.add_argument("--install",action="store_true")
    parser.add_argument("--host")
    parser.add_argument("--ip")
    args=parser.parse_args()
    if args.example and not args.install:
        print(*render("relay.example.org", "192.0.2.10", 450, "EXAMPLE_ONLY",True),sep="\n")
        return
    if not args.install or args.example or not args.host or not args.ip:
        parser.error("Choose --example or --install --host YOUR_NAME --ip YOUR_IPV4")
    if not hasattr(os,"geteuid") or os.geteuid()!=0:
        raise ValueError("Install only on your fresh Linux lab machine as root.")
    import pwd
    who=pwd.getpwnam("labrelay")
    if (who.pw_shell != "/usr/sbin/nologin" or who.pw_gid == 0
            or set(os.getgrouplist("labrelay",who.pw_gid))!={who.pw_gid}):
        raise ValueError("Check the labrelay service account.")
    config, guard=render(args.host,args.ip,who.pw_uid,secrets.token_urlsafe(36))
    ips={v[4][0] for v in socket.getaddrinfo(args.host,3478,type=socket.SOCK_DGRAM)}
    if ips!={args.ip}:
        raise ValueError("Check DNS and stale IPv6 entries.")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((args.ip,0))
    os.umask(0o077)
    # Refuse to clobber a previous setup or rotate a live classroom key.
    OUTPUT.mkdir(mode=0o700)
    os.chown(OUTPUT,0,who.pw_gid)
    for file,content in [("turnserver.conf",config),("guard.nft",guard)]:
        with (OUTPUT/file).open("x") as writer:
            writer.write(content)
            if file.endswith(".conf"):
                os.fchown(writer.fileno(),0,who.pw_gid)
                os.fchmod(writer.fileno(),0o640)
    os.chmod(OUTPUT,0o750)
    print("Created the relay and guard files. The server is still stopped.")


if __name__=="__main__":
    try:
        main()
    except FileExistsError:
        sys.exit("Existing lab directory. Inspect it first. No overwrite authorized.")
    except (OSError,KeyError,ValueError) as e:
        sys.exit(str(e) if type(e) is ValueError else "Check the host account, DNS, local IPv4 and file access.")

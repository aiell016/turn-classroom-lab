import hashlib
import hmac
import importlib.util
import ipaddress
from pathlib import Path
import socket
import struct
import threading
import unittest
from unittest.mock import patch
import base64

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location("local_" + Path(name).stem, ROOT/name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


probe=module("lab/check_relay.py")
renderer=module("lab/render.py")


class Exercise(unittest.TestCase):
    def test_local_client_route(self):
        from contextlib import ExitStack
        from unittest.mock import call
        cfg = {"relay-ip": "192.0.2.7", "listening-port": "3478", "tls-listening-port": "5349"}
        for transport, port in (("udp", 3478), ("tcp", 3478), ("tls", 5349)):
            with self.subTest(transport=transport), ExitStack() as stack, patch.object(probe.socket, "socket") as factory:
                client = factory.return_value.__enter__.return_value
                client.connect.side_effect = ConnectionRefusedError
                with self.assertRaises(ConnectionRefusedError):
                    probe.allocate(stack, cfg, transport)
                client.assert_has_calls([call.bind(("127.0.0.1", 0)), call.connect((cfg["relay-ip"], port))])

    def test_frames(self):
        a=probe.attr(6, b"user1")
        key=b"sample"
        packet=probe.packet(3,a,key)
        self.assertEqual(probe.fields(packet,key)[1][6],b"user1")
        with self.assertRaises(ValueError):
            probe.fields(packet[:-1],key)
        with self.assertRaises(ValueError):
            probe.fields(packet,b"other")

    def test_local_relay(self):
        # A loopback-only protocol fixture. It emulates the server challenge,
        # requires both permissions and delivers exactly two test datagrams.
        replies=[]
        users={}
        allowed=set()
        errors=[]
        secret=b"fixture"
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1",0))
            s.settimeout(3)
            cfg={"realm":"relay.example.org","static-auth-secret":secret.decode(),"relay-ip":"127.0.0.1",
                 "min-port":"55000","max-port":"55063","listening-port":str(s.getsockname()[1])}

            def server():
                try:
                    while len(replies)<2:
                        raw,client=s.recvfrom(4096)
                        kind,attrs=probe.fields(raw)
                        if kind==0x16:
                            peer=attrs[18]
                            self.assertIn((users[client],peer),allowed)
                            self.assertIn((peer,users[client]),allowed)
                            dest=next(addr for addr in users if users[addr]==peer)
                            data=probe.attr(18,users[client])+probe.attr(19,attrs[19])
                            s.sendto(probe.packet(0x17,data),dest)
                            replies.append(attrs[19])
                            continue
                        realm=cfg["realm"].encode()
                        key=None
                        if 6 not in attrs:
                            code=0x113
                            data=probe.attr(9,b"\x00\x00\x04\x01")+probe.attr(20,realm)+probe.attr(21,b"nonce")
                        else:
                            user=attrs[6]
                            self.assertEqual(attrs[21],b"nonce")
                            pwd=base64.b64encode(hmac.digest(secret,user,"sha1"))
                            key=hashlib.md5(b":".join([user,realm,pwd])).digest()
                            probe.fields(raw,key)
                            code=kind+0x100
                            if kind==3:
                                port=(55000+len(users))^(probe.MAGIC>>16)
                                ip=int(ipaddress.IPv4Address("127.0.0.1"))^probe.MAGIC
                                users[client]=struct.pack("!HHI",1,port,ip)
                                data=probe.attr(22,users[client])
                            else:
                                self.assertEqual(kind,8)
                                allowed.add((users[client],attrs[18]))
                                data=b""
                        header=struct.pack("!HHI",code,len(data)+(24 if key else 0),probe.MAGIC)+raw[8:20]
                        msg=header+data
                        if key:
                            msg+=probe.attr(8,hmac.digest(key,msg,"sha1"))
                        s.sendto(msg,client)
                except Exception as exc:
                    errors.append(exc)
            thread=threading.Thread(target=server,daemon=True)
            thread.start()
            probe.check(cfg,"udp")
            thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors,[])
            self.assertEqual(len(set(replies)),2)

    def test_framing(self):
        data=probe.packet(8,probe.attr(20,b"demo"))
        a,b=socket.socketpair()
        with a,b:
            a.sendall(data+data)
            self.assertEqual(probe.receive(b),data)
            self.assertEqual(probe.receive(b),data)

    def test_config(self):
        args=("relay.example.org","192.0.2.10",450,"EXAMPLE_ONLY")
        cfg,guard=renderer.render(*args,example=True)
        self.assertIn("use-auth-secret",cfg)
        self.assertIn("no-tcp-relay",cfg)
        self.assertIn("denied-peer-ip=169.254.",cfg)
        self.assertIn("udp sport 55000-55063 udp dport 55000-55063",guard)
        self.assertIn("skuid 450 ip daddr 192.0.2.10 counter drop",guard)
        self.assertNotIn("allow-loopback-peers",cfg)
        for case in (args,("bad\nhost","127.0.0.1",1,"x"*48),("x.invalid","192.168.0.1",4,"x"*48)):
            with self.assertRaises(ValueError):
                renderer.render(*case)
        with self.assertRaises(ValueError):
            renderer.render(args[0],args[1],0,args[3],example=True)


if __name__=="__main__":
    unittest.main()

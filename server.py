"""Small dedicated IPv4 responder. A TCP handshake is not authenticated."""
import argparse
import ipaddress
import secrets
import selectors
import socket
import time
from pathlib import Path
from core import VIDEO_PORTS, parse_ports, reply


class Responder:
    def __init__(self, bind, ports, token, allow=None):
        self.selector = selectors.DefaultSelector()
        self.token, self.allow = token, allow
        self.ports = []
        try:
            for port in ports:
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    s = socket.socket(socket.AF_INET, kind)
                    try:
                        if kind == socket.SOCK_STREAM:
                            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                            else:
                                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        s.bind((bind, port))
                        port = s.getsockname()[1]
                        if kind == socket.SOCK_STREAM:
                            s.listen(16)
                        s.setblocking(False)
                        self.selector.register(s, selectors.EVENT_READ, kind)
                    except Exception:
                        s.close()
                        raise
                self.ports.append(port)
        except Exception:
            self.close()
            raise

    def serve(self, stop):
        second, count = 0, 0
        while not stop.is_set():
            for key, _ in self.selector.select(.1):
                sock = key.fileobj
                try:
                    if key.data == socket.SOCK_STREAM:
                        conn, _ = sock.accept()
                        conn.close()
                        continue
                    data, addr = sock.recvfrom(128)
                    if self.allow and addr[0] not in self.allow:
                        continue
                    now = int(time.monotonic())
                    if now != second:
                        second, count = now, 0
                    if count >= 40:
                        continue
                    result = reply(data, self.token)
                    if result:
                        sock.sendto(result, addr)
                        count += 1
                except (BlockingIOError, ConnectionError, TimeoutError):
                    continue

    def close(self):
        for key in list(self.selector.get_map().values()):
            key.fileobj.close()
        self.selector.close()


if __name__ == '__main__':
    import threading
    p = argparse.ArgumentParser(description='PortCheck Pro 0.2 | TCP + UDP')
    p.add_argument('--bind', type=ipaddress.IPv4Address, default='127.0.0.1')
    p.add_argument('--ports', default=VIDEO_PORTS)
    p.add_argument('--allow', action='append', type=ipaddress.IPv4Address,
                   help='UDP source IPv4. Restrict TCP at the firewall.')
    p.add_argument('--key-file', type=Path)
    args = p.parse_args()
    try:
        ports = parse_ports(args.ports)
        token = args.key_file.read_text(encoding='utf-8').strip() if args.key_file else secrets.token_urlsafe(32)
        if len(token) < 16:
            p.error('テスト鍵が短すぎます。')
        server = Responder(str(args.bind), ports, token, {str(x) for x in args.allow or []})
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    print('TCP + UDP', args.bind, server.ports, flush=True)
    if not args.key_file:
        print('UDPテスト鍵（再起動で変更）', token, flush=True)
    try:
        server.serve(threading.Event())
    except KeyboardInterrupt:
        pass
    finally:
        server.close()

"""PortCheck Pro local browser interface. Python 3.10+, standard library."""
import ipaddress
import json
import os
import secrets
import threading
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core import check, parse_ports, as_csv, SERVICES
from server import Responder

ROOT = Path(__file__).resolve().parent


def validate(data):
    if not isinstance(data, dict):
        raise ValueError('設定を確認してください。')
    mode = data.get('mode')
    if mode == 'self':
        return '127.0.0.1', [0], ['TCP','UDP'], secrets.token_urlsafe(32)
    if mode != 'remote':
        raise ValueError('接続先を選択してください。')
    try:
        address = ipaddress.IPv4Address(str(data.get('host','')).strip())
        if address.is_unspecified or address.is_multicast or address.is_reserved or address.is_link_local:
            raise ValueError()
    except ValueError:
        raise ValueError('応答サーバーのIPv4アドレスを入力してください。') from None
    ports = parse_ports(str(data.get('ports','')))
    proto = data.get('proto')
    if proto not in ('TCP','UDP','both'):
        raise ValueError('方式を選択してください。')
    key = str(data.get('key','')).strip()
    if proto != 'TCP' and not 16 <= len(key) <= 256:
        raise ValueError('応答サーバーのUDPテスト鍵を入力してください。')
    return str(address), ports, ['TCP','UDP'] if proto == 'both' else [proto], key


def measure(settings, stop, emit):
    host, ports, protocols, key = settings
    local = None
    end = threading.Event()
    if ports == [0]:
        local = Responder(host, ports, key)
        ports = local.ports
        thread = threading.Thread(target=local.serve, args=(end,), daemon=True)
        thread.start()
    try:
        def job(item):
            port, proto = item
            if not stop.is_set():
                return check(host, port, proto, 1.2, key, attempts=2)
        tasks = [(p, proto) for p in ports for proto in protocols]
        with ThreadPoolExecutor(max_workers=4) as pool:
            for result in pool.map(job, tasks):
                if stop.is_set():
                    break
                if result:
                    emit(result)
    finally:
        if local:
            end.set()
            thread.join()
            local.close()


class Local(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(('127.0.0.1',0), Handler)
        self.address = '127.0.0.1:%s' % self.server_port
        self.csrf = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.state = {'phase':'idle','results':[], 'total':0}
        self.csv = None

    def begin(self, settings):
        with self.lock:
            if self.state['phase'] == 'running':
                return False
            self.stop.clear()
            self.csv = None
            host, ports, protos, _ = settings
            self.state = dict(phase='running', host=host, total=len(ports)*len(protos),
                              results=[], stamp=datetime.now().astimezone().isoformat(timespec='seconds'),
                              mode='self' if ports == [0] else 'remote')
            threading.Thread(target=self.work, args=(settings,), daemon=True).start()
            return True

    def work(self, settings):
        rows = []
        def emit(row):
            rows.append(row)
            with self.lock:
                self.state['results'].append(dict(**asdict(row), service=SERVICES.get(row.port,'指定ポート')))
        try:
            measure(settings, self.stop, emit)
            with self.lock:
                if rows:
                    self.csv = as_csv(self.state['host'], rows, self.state['stamp'], self.state['mode'])
                self.state['phase'] = 'stopped' if self.stop.is_set() else 'done'
        except Exception:
            with self.lock:
                self.state['phase'] = 'error'


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def send(self, data, kind='application/json', code=200):
        if not isinstance(data, bytes):
            data = json.dumps(data,ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind+'; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
        self.end_headers()
        self.wfile.write(data)

    def route(self, post=False):
        server = self.server
        if self.headers.get('Host') != server.address:
            return self.send({},code=403)
        if not post and self.path in ('/','/app.js','/style.css'):
            path = ROOT / (self.path[1:] or 'index.html')
            kind = {'.html':'text/html','.js':'text/javascript','.css':'text/css'}[path.suffix]
            content = path.read_bytes().replace(b'__SESSION__',server.csrf.encode())
            return self.send(content,kind)
        if self.headers.get('X-Session') != server.csrf:
            return self.send({},code=403)
        if not post:
            with server.lock:
                if self.path == '/state':
                    return self.send(server.state)
                if self.path == '/csv' and server.csv:
                    return self.send(server.csv,'text/csv')
        elif self.headers.get('Origin') != 'http://'+server.address:
            return self.send({},code=403)
        elif self.path == '/start':
            try:
                n = int(self.headers['Content-Length'] or 0)
                if not 0 < n <= 4096:
                    raise ValueError('設定を確認してください。')
                settings = validate(json.loads(self.rfile.read(n)))
            except (TypeError,ValueError) as e:
                return self.send({'error':str(e)},code=400)
            if not server.begin(settings):
                return self.send({'error':'診断中です。'},code=409)
            return self.send({})
        elif self.path == '/stop':
            server.stop.set()
            return self.send({})
        elif self.path == '/quit':
            server.stop.set()
            self.send({})
            threading.Thread(target=server.shutdown,daemon=True).start()
            return
        return self.send({},code=404)

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route(True)


if __name__ == '__main__':
    with Local() as app:
        url = 'http://' + app.address + '/'
        print('PortCheck Pro', url, flush=True)
        if not os.environ.get('PORTCHECK_HEADLESS'):
            webbrowser.open(url)
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            app.stop.set()

import json
import re
import secrets
import threading
import time
import unittest
from http.client import HTTPConnection
from app import Local, validate
from core import check, parse_ports
from server import Responder


class Diagnostics(unittest.TestCase):
    def test_configuration(self):
        self.assertEqual(parse_ports('9000,9000,10000'), [9000, 10000])
        for text in ('0', '', '-1', '65536', '9000-9020'):
            with self.assertRaises(ValueError):
                parse_ports(text)
        with self.assertRaises(ValueError):
            validate(dict(mode='remote',host='127.0.0.1',ports='9000',proto='UDP',key=''))

    def test_peer(self):
        token = secrets.token_urlsafe()
        host = '127.0.0.1'
        peer = Responder(host,[0],token)
        port = peer.ports[0]
        stop = threading.Event()
        worker = threading.Thread(target=peer.serve,args=(stop,))
        worker.start()
        try:
            for proto in ('UDP','TCP'):
                self.assertEqual(check(host,port,proto,.5,token).status,'成功')
            self.assertEqual(check(host,port,'UDP',.15,secrets.token_urlsafe(),1).status,'判定不能')
        finally:
            stop.set()
            worker.join()
            peer.close()
        self.assertEqual(check(host,port,'TCP',.5).status,'拒否')

    def test_browser_api(self):
        with Local() as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            self.addCleanup(thread.join,2)
            try:
                headers = {}
                def request(path, code=200, body=None):
                    conn = HTTPConnection(server.address,timeout=3)
                    try:
                        conn.request('GET' if body is None else 'POST',path,
                                     None if body is None else json.dumps(body),headers)
                        response = conn.getresponse()
                        self.assertEqual(response.status,code)
                        return response.read()
                    finally:
                        conn.close()
                home = request('/')
                request('/app.js')
                request('/style.css')
                request('/state',403)
                headers['X-Session'] = re.search(b'name="session" content="([^"]+)"',home)[1].decode()
                request('/start',403,{'mode':'self'})
                headers['Origin'] = 'http://' + server.address
                request('/start',400,{})
                request('/start',200,{'mode':'self'})
                for _ in range(50):
                    state = json.loads(request('/state'))
                    if state['phase'] != 'running':
                        break
                    time.sleep(.05)
                self.assertEqual(state['phase'],'done')
                self.assertEqual([r['status'] for r in state['results']],['成功','成功'])
                report = request('/csv').decode('utf-8-sig')
                self.assertIn('PC内の動作確認',report)
                self.assertNotIn(headers['X-Session'],report)
                request('/quit',200,{})
            finally:
                server.shutdown()

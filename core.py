"""PortCheck Pro — authorized IPv4 connectivity diagnostics."""
from __future__ import annotations
import csv
import errno
import io
import hmac
import secrets
import socket
import time
from dataclasses import dataclass
from datetime import datetime

SERVICES = {21:'FTP',22:'SSH',25:'SMTP',53:'DNS',80:'HTTP',123:'NTP',443:'HTTPS / QUIC',554:'RTSP',1935:'RTMP',3389:'RDP',5000:'SRT (例)',5004:'RTP',5005:'RTCP',8080:'HTTP alternate',9000:'SRT (例)',10000:'映像伝送 (例)'}
VIDEO_PORTS = '5000,5004,5005,9000,10000'
MAGIC = b'PCP1'
SIZE = 4 + 16 + 32

def parse_ports(spec, limit=12):
    ports = set()
    for part in spec.split(','):
        part = part.strip()
        if not part: continue
        bounds = part.split('-')
        if len(bounds) > 2 or not all(x.strip().isdigit() for x in bounds):
            raise ValueError('ポートは 443,5000,9000-9010 の形式で指定してください。')
        lo, hi = int(bounds[0]), int(bounds[-1])
        if not 1 <= lo <= hi <= 65535:
            raise ValueError('ポート番号は 1～65535 の昇順で指定してください。')
        ports.update(range(lo, hi+1))
        if len(ports)>limit: raise ValueError(f'一度に指定できるのは {limit} ポートまでです。')
    if not ports: raise ValueError('ポートを指定してください。')
    return sorted(ports)

def packet(token, nonce, kind):
    return MAGIC + nonce + hmac.digest(token.encode(), kind + MAGIC + nonce, 'sha256')

def reply(packet_in, token):
    if len(packet_in)!=SIZE or not packet_in.startswith(MAGIC): return None
    nonce = packet_in[4:20]
    if not hmac.compare_digest(packet_in, packet(token, nonce, b'Q')): return None
    return packet(token, nonce, b'A')

@dataclass
class Result:
    protocol: str
    port: int
    status: str
    rtt: float | None
    detail: str

def check(host, port, protocol, timeout=1.0, token='', attempts=2):
    start = time.monotonic()
    mode = socket.SOCK_STREAM if protocol == 'TCP' else socket.SOCK_DGRAM
    try:
        with socket.socket(socket.AF_INET,mode) as s:
            s.settimeout(timeout)
            s.connect((host,port))
            if protocol=='TCP':
                return Result(protocol,port,'成功',round((time.monotonic()-start)*1000,1),'TCP接続確立')
            for _ in range(attempts):
                nonce = secrets.token_bytes(16)
                sent = time.monotonic()
                s.send(packet(token,nonce,b'Q'))
                deadline = sent+timeout
                while True:
                    remaining = deadline-time.monotonic()
                    if remaining<=0: break
                    s.settimeout(remaining)
                    try: data=s.recv(4096)
                    except socket.timeout: break
                    if hmac.compare_digest(data,packet(token,nonce,b'A')):
                        return Result(protocol,port,'成功',round((time.monotonic()-sent)*1000,1),'認証済みUDP往復応答')
            return Result(protocol,port,'判定不能',None,'応答なし（遮断・未待受・鍵不一致など）')
    except socket.timeout:
        return Result(protocol,port,'判定不能',None,'タイムアウト（遮断・経路障害など）')
    except OSError as e:
        if isinstance(e,ConnectionRefusedError) or e.errno in (errno.ECONNREFUSED,10061) or (protocol=='UDP' and getattr(e,'winerror',None)==10054):
            return Result(protocol,port,'拒否',None,'接続拒否 / ICMPポート到達不能の可能性')
        return Result(protocol,port,'エラー',None,str(e))

def as_csv(host, results, stamp, mode):
    f = io.StringIO(newline='')
    w = csv.writer(f)
    w.writerow(['測定開始','診断種別','宛先IPv4','方式','ポート','用途（例）','判定','RTT(ms)','詳細'])
    for r in results:
        w.writerow([stamp,'PC内の動作確認' if mode=='self' else '指定先との通信',host,r.protocol,r.port,SERVICES.get(r.port,''),r.status,
                    r.rtt if r.rtt is not None else '',r.detail])
    return f.getvalue().encode('utf-8-sig')

#!/bin/bash
set -eu
cd "$(dirname "$0")"
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3,9))'; then
  echo 'Python 3.9 以上が必要です。'
  exit 1
fi
echo 'PortCheck Pro | 応答サーバー'
iface=$(/sbin/route -n get default 2>/dev/null | awk '/interface:/{print $2;exit}')
addr=""
if [ -n "$iface" ]; then
  addr=$(/usr/sbin/ipconfig getifaddr "$iface" 2>/dev/null || true)
fi
if [ -z "$addr" ]; then
  read -r -p 'このMacのLAN側IPv4を入力してください > ' addr
fi
echo "待受先 $addr   TCP + UDP"
echo '外部からのテストにはルーターのポート転送が必要な場合があります。'
echo '停止は control + C。テスト鍵は公開しないでください。'
read -r -p 'ポート番号（例 9000,10000） 空欄で9000を使用 > ' ports
exec /usr/bin/caffeinate -i python3 server.py --bind "$addr" --ports "${ports:-9000}"

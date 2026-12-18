#!/bin/bash
# LocalProxy proxy-core acceptance tests: compiles ProxyEngine + ProxySession into a Mac command-line proxy and asserts each behavior with curl/nc.
# Usage: Tests/acceptance/run.sh      Requires: Xcode command-line tools, curl, nc, xxd, uv (for local HTTP servers)
# If the checks that need internet access (HTTPS via example.com) fail, check this Mac's network first. Exit code 0 = all passed.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); HERE="$ROOT/Tests/acceptance"
WORK=$(mktemp -d); PP=18082; AP=18083; HP=18090; LP=18092; EP=18093; KP=18094; OP=18095
P=http://127.0.0.1:$PP; S=127.0.0.1:$PP; fail=0; pids=()
cleanup(){ for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"; }
trap cleanup EXIT
check(){ if [[ "$2" == $3 ]]; then echo "PASS $1 ($2)"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }

for port in $PP $AP $HP $LP $EP $KP $OP; do
  lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null && { echo "Port $port is already in use; stop the process using it first"; exit 2; }
done
# Proxy core sources (no UI): exactly the same code as in the app
CORE=()
for f in ProxyEngine ProxySession ProxyCredentials SocksUDPAssociation; do CORE+=("$ROOT/LocalProxy/$f.swift"); done
swiftc -O -swift-version 5 -default-isolation MainActor "${CORE[@]}" "$HERE/proxy/main.swift" -o "$WORK/proxy" || exit 2
swiftc -O "$HERE/origin/main.swift" -o "$WORK/origin" || exit 2
swiftc -O "$HERE/paceval/main.swift" -o "$WORK/paceval" || exit 2
mkdir -p "$WORK/www/a b" && echo hi > "$WORK/www/a b/index.html"
(cd "$WORK/www" && exec uv run --no-project python -m http.server $HP --bind 127.0.0.1 >/dev/null 2>&1) & pids+=($!)
"$WORK/origin" $OP >/dev/null 2>&1 & pids+=($!)
"$WORK/proxy" >/dev/null 2>&1 & pids+=($!)
LP_PORT=$AP LP_USER=alice LP_PASS='s3cret:pw' "$WORK/proxy" >/dev/null 2>&1 & pids+=($!)
# Server that echoes request headers: checks that the proxy doesn't leak Proxy-Authorization to the target
uv run --no-project python -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = str(self.headers).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", '$EP'), H).serve_forever()' >/dev/null 2>&1 & pids+=($!)
# Server that ignores Connection: close and always keeps the connection open, logging every request it receives
uv run --no-project python -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        with open(sys.argv[1], "a") as f:
            f.write(self.requestline + " auth=" + str("Proxy-Authorization" in self.headers) + "\n")
        body = b"ok"
        self.send_response(200); self.send_header("Content-Length", "2"); self.send_header("Connection", "keep-alive"); self.end_headers(); self.wfile.write(body)
        self.close_connection = False
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", '$KP'), H).serve_forever()' "$WORK/keepalive.log" >/dev/null 2>&1 & pids+=($!)
# Non-standard HTTP server using bare \n line endings, with \r\n\r\n deliberately in the body
uv run --no-project python -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", '$LP')); s.listen()
while True:
    c, _ = s.accept(); c.recv(65536)
    c.sendall(b"HTTP/1.0 200 OK\nContent-Type: text/plain\n\nbody\r\n\r\nmore"); c.close()' >/dev/null 2>&1 & pids+=($!)
SC="uv run --no-project python $HERE/socks_client.py"
A=http://127.0.0.1:$AP; AS=127.0.0.1:$AP
sleep 3

check "HTTPS CONNECT" "$(curl -s -x $P https://example.com -o /dev/null -w '%{http_code}' --max-time 15)" 200
check "HTTP keeps encoding and trailing slash" "$(curl -s -x $P "http://127.0.0.1:$HP/a%20b/?x=1" -o /dev/null -w '%{http_code}')" 200
check "Switching host on the same connection" "$(curl -s -x $P http://127.0.0.1:$HP/a%20b/ http://localhost:$HP/a%20b/ -o /dev/null -o /dev/null -w '%{http_code} ')" "200 200 "
check "Malformed request" "$(printf 'GARBAGE\r\n\r\n' | nc -w 3 127.0.0.1 $PP | head -1 | tr -d '\r')" "HTTP/1.1 400 Bad Request"
check "Oversized request header" "$(head -c 40000 /dev/zero | nc -w 3 127.0.0.1 $PP | head -1 | tr -d '\r')" "HTTP/1.1 431*"
check "Target refuses" "$(curl -s -x $P http://127.0.0.1:1/ -o /dev/null -w '%{http_code}')" 502
check "SOCKS5 domain name" "$(curl -s --socks5-hostname $S http://localhost:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 200
check "SOCKS5 IPv4" "$(curl -s --socks5 $S http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 200
check "SOCKS5 IPv6" "$(curl -s --socks5 $S "http://[::1]:$OP/" -r 0-99 -o /dev/null -w '%{http_code}' --max-time 5)" 200
check "SOCKS5 HTTPS" "$(curl -s --socks5-hostname $S https://example.com -o /dev/null -w '%{http_code}' --max-time 15)" 200
check "SOCKS5 refused code" "$(printf '\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x01' | nc -w 3 127.0.0.1 $PP | xxd -p)" "05000505*"
check "SOCKS5 unsupported command" "$(printf '\x05\x01\x00\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x50' | nc -w 3 127.0.0.1 $PP | xxd -p)" "05000507*"
check "SOCKS5 no acceptable method (GSSAPI only)" "$(printf '\x05\x01\x01' | nc -w 3 127.0.0.1 $PP | xxd -p)" "05ff"
check "SOCKS5 without auth accepts user/pass-only clients" "$($SC auth $S anyone anything)" "0100"
# PAC: direct requests to the proxy port are answered locally and never forwarded by Host header (that would loop back to itself)
check "PAC status code" "$(curl -s http://127.0.0.1:$PP/proxy.pac -o "$WORK/p.pac" -w '%{http_code} %{content_type}')" "200 application/x-ns-proxy-autoconfig"
check "PAC proxies public hosts" "$("$WORK/paceval" "$WORK/p.pac" https://example.com/)" "PROXY 127.0.0.1:$PP; DIRECT"
check "PAC goes direct for private hosts" "$("$WORK/paceval" "$WORK/p.pac" http://192.168.1.5/) $("$WORK/paceval" "$WORK/p.pac" http://172.20.10.1/) $("$WORK/paceval" "$WORK/p.pac" http://printer/) $("$WORK/paceval" "$WORK/p.pac" http://mac.local/)" "DIRECT DIRECT DIRECT DIRECT"
check "PAC 172.32 is not private" "$("$WORK/paceval" "$WORK/p.pac" http://172.32.0.1/)" "PROXY*"
curl -s -H 'Host: x");alert(1);("' http://127.0.0.1:$PP/proxy.pac -o "$WORK/evil.pac"
check "PAC rejects Host header injection" "$(grep -c alert "$WORK/evil.pac") $("$WORK/paceval" "$WORK/evil.pac" https://example.com/)" "0 PROXY 127.0.0.1:$PP; DIRECT"
check "Direct request to proxy root does not loop" "$(curl -s http://127.0.0.1:$PP/ -o /dev/null -w '%{http_code}' --max-time 5)" 404
check "Proxy still works after root request" "$(curl -s -x $P http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}' --max-time 5)" 200
# Regression checks for issues found in review
check "Auth: CONNECT target starting with / cannot bypass" "$(printf 'CONNECT /x.127.0.0.1.nip.io:'$HP' HTTP/1.1\r\n\r\n' | nc -w 3 127.0.0.1 $AP | head -1 | tr -d '\r')" "HTTP/1.1 407*"
check "CONNECT target starting with / is rejected" "$(printf 'CONNECT /x:'$HP' HTTP/1.1\r\n\r\n' | nc -w 3 127.0.0.1 $PP | head -1 | tr -d '\r')" "HTTP/1.1 400 Bad Request"
resp=$(curl -s -D - -x $A --proxy-user 'alice:s3cret:pw' http://127.0.0.1:$KP/one http://localhost:$KP/two -o /dev/null)
check "Plain HTTP response forces Connection: close" "$(printf '%s' "$resp" | grep -ci '^connection: close')" 2
check "keep-alive server: no cross-host requests, no credential leak" "$(cat "$WORK/keepalive.log" | tr '\n' '|')" "GET /one HTTP/1.1 auth=False|GET /two HTTP/1.1 auth=False|"
: > "$WORK/keepalive.log"
pipelined=$(printf 'GET http://127.0.0.1:'$KP'/a HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0OnB3\r\n\r\nGET http://localhost:'$KP'/b HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0OnB3\r\n\r\n' | nc -w 2 127.0.0.1 $AP | head -1 | tr -d '\r'); sleep 0.5
check "Pipelining: second request not forwarded, no credential leak" "$pipelined | $(cat "$WORK/keepalive.log" | tr '\n' '|')" "HTTP/1.1 200 OK | GET /a HTTP/1.1 auth=False|"
check "Request body forwarded in full" "$(curl -s -x $P --data 'hello=world' http://127.0.0.1:$EP/)" "hello=world"
check "Request body forwarded in full (64KB)" "$(head -c 65536 /dev/zero | tr '\0' 'a' | curl -s -x $P --data-binary @- http://127.0.0.1:$EP/ | wc -c | tr -d ' ')" 65536
check "LF-only response is not corrupted" "$(curl -s -x $P http://127.0.0.1:$LP/ | xxd -p)" "626f64790d0a0d0a6d6f7265"
check "UDP spoofed port is rejected" "$($SC udp-spoof $S)" "legit=True spoof=blocked legit_after=True"
check "Session limit: excess of 600 connections rejected" "$($SC flood $S 600)" "ok-*"
check "Session limit: proxy recovers afterwards" "$(sleep 1; curl -s -x $P http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 200
# UDP relay (SOCKS5 UDP ASSOCIATE)
check "UDP echo IPv4 target" "$($SC udp $S --count 200 --size 64)" "200/200"
check "UDP echo domain target" "$($SC udp $S --domain --count 50)" "50/50"
check "UDP 1200-byte packets" "$($SC udp $S --count 50 --size 1200)" "50/50"
check "UDP stops after control connection closes" "$($SC udp-close $S)" "before=True after=stopped"
check "UDP real DNS query (needs internet)" "$($SC dns $S)" "ok"
# Authentication
check "Auth HTTP correct credentials" "$(curl -s -x $A --proxy-user 'alice:s3cret:pw' http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 200
check "Auth HTTP no credentials" "$(curl -s -x $A http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 407
check "Auth HTTP wrong password" "$(curl -s -x $A --proxy-user 'alice:wrong' http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 407
check "Auth CONNECT no credentials" "$(curl -s -x $A https://example.com -o /dev/null -w '%{http_connect}' --max-time 10)" 407
check "Auth HTTPS correct credentials (needs internet)" "$(curl -s -x $A --proxy-user 'alice:s3cret:pw' https://example.com -o /dev/null -w '%{http_code}' --max-time 15)" 200
check "Auth not leaked to target" "$(curl -s -x $A --proxy-user 'alice:s3cret:pw' http://127.0.0.1:$EP/ | grep -ci 'proxy-authorization')" 0
check "Auth PAC needs no credentials" "$(curl -s http://127.0.0.1:$AP/proxy.pac -o /dev/null -w '%{http_code}')" 200
check "Auth SOCKS5 correct credentials" "$(curl -s --socks5-hostname 'alice:s3cret%3Apw@'$AS http://127.0.0.1:$HP/a%20b/ -o /dev/null -w '%{http_code}')" 200
check "Auth SOCKS5 wrong password" "$($SC auth $AS alice wrong)" "0101"
check "Auth SOCKS5 no-auth only offered" "$($SC greet $AS 00)" "05ff"
check "Auth SOCKS5 UDP" "$($SC udp $AS alice 's3cret:pw' --count 50)" "50/50"
check "Auth throughput unaffected" "$(curl -s --socks5-hostname 'alice:s3cret%3Apw@'$AS http://127.0.0.1:$OP/ -o /dev/null -w '%{size_download}' --max-time 60)" 1073741824
for mode in "-x $P" "--socks5-hostname $S"; do
  read -r speed size < <(curl -s $mode http://127.0.0.1:$OP/ -o /dev/null -w '%{speed_download} %{size_download}' --max-time 60 | awk '{printf "%d %d", $1/1e6, $2}')
  check "Throughput >= 500 MB/s and full 1GB [$mode]" "$([ "$speed" -ge 500 ] && [ "$size" = 1073741824 ] && echo ok-$speed || echo bad-$speed-$size)" "ok-*"
done
exit $fail

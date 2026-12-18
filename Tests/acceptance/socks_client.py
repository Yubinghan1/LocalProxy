"""SOCKS5 test client for acceptance tests (standard library only). Each subcommand prints one result line for run.sh to assert on.

  udp       <proxy> [user pass] [--domain] [--count N] [--size N]   send via UDP ASSOCIATE to a local echo server
  udp-close <proxy> [user pass]                                    UDP relaying must stop after the control connection closes
  dns       <proxy> [user pass]                                    query example.com from 1.1.1.1 through the proxy
  greet     <proxy> <method bytes hex>                               send only the greeting, print the reply in hex
  auth      <proxy> <user> <pass>                                  print the auth subnegotiation reply in hex
  udp-spoof <proxy>                                                impersonate the client from another port; must get no replies
  flood     <proxy> <N>                                            open N connections at once, print how many were rejected immediately
"""

import socket
import struct
import sys
import threading


def parse_proxy(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def handshake(proxy, user=None, password=None):
    s = socket.create_connection(proxy, timeout=5)
    if user is None:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00", "method"
    else:
        s.sendall(b"\x05\x01\x02")
        assert s.recv(2) == b"\x05\x02", "method"
        u, p = user.encode(), password.encode()
        s.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
        assert s.recv(2) == b"\x01\x00", "auth"
    return s


def associate(proxy, user=None, password=None):
    s = handshake(proxy, user, password)
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = s.recv(4)
    assert head[:2] == b"\x05\x00", f"associate reply {head.hex()}"
    if head[3] == 1:
        addr = socket.inet_ntop(socket.AF_INET, s.recv(4))
    else:
        addr = socket.inet_ntop(socket.AF_INET6, s.recv(16))
    (port,) = struct.unpack("!H", s.recv(2))
    return s, (addr, port)


def udp_header(host, port, domain):
    if domain:
        h = host.encode()
        return b"\x00\x00\x00\x03" + bytes([len(h)]) + h + struct.pack("!H", port)
    return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def start_echo():
    """Dual-stack UDP echo server; returns its port"""
    srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    srv.bind(("::", 0))

    def loop():
        while True:
            data, peer = srv.recvfrom(65535)
            srv.sendto(data, peer)

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def relay_socket(relay):
    family = socket.AF_INET6 if ":" in relay[0] else socket.AF_INET
    u = socket.socket(family, socket.SOCK_DGRAM)
    u.settimeout(2)
    return u


def cmd_udp(proxy, creds, domain, count, size):
    echo_port = start_echo()
    ctrl, relay = associate(proxy, *creds)
    u = relay_socket(relay)
    header = udp_header("localhost" if domain else "127.0.0.1", echo_port, domain)
    received = 0
    for i in range(count):
        payload = struct.pack("!I", i) + bytes(size - 4)
        u.sendto(header + payload, relay)
        try:
            data, _ = u.recvfrom(65535)
        except socket.timeout:
            continue
        if data == header + payload:
            received += 1
    ctrl.close()
    print(f"{received}/{count}")


def cmd_udp_close(proxy, creds):
    echo_port = start_echo()
    ctrl, relay = associate(proxy, *creds)
    u = relay_socket(relay)
    header = udp_header("127.0.0.1", echo_port, False)
    u.sendto(header + b"before", relay)
    before = u.recvfrom(65535)[0].endswith(b"before")
    ctrl.close()
    threading.Event().wait(1.0)
    u.sendto(header + b"after", relay)
    try:
        u.recvfrom(65535)
        after = "still-relaying"
    except (socket.timeout, ConnectionRefusedError):
        after = "stopped"
    print(f"before={before} after={after}")


def cmd_udp_spoof(proxy):
    echo_port = start_echo()
    ctrl, relay = associate(proxy)
    header = udp_header("127.0.0.1", echo_port, False)
    legit = relay_socket(relay)
    legit.sendto(header + b"legit", relay)
    legit_ok = legit.recvfrom(65535)[0].endswith(b"legit")
    spoof = relay_socket(relay)  # same IP, different port
    spoof.sendto(header + b"spoof", relay)
    try:
        spoof.recvfrom(65535)
        spoof_result = "relayed"
    except (socket.timeout, ConnectionRefusedError):
        spoof_result = "blocked"
    legit.sendto(header + b"again", relay)
    still_ok = legit.recvfrom(65535)[0].endswith(b"again")
    ctrl.close()
    print(f"legit={legit_ok} spoof={spoof_result} legit_after={still_ok}")


def cmd_flood(proxy, n):
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(max(soft, n + 64), hard), hard))
    socks = []
    refused = 0
    for _ in range(n):
        try:
            socks.append(socket.create_connection(proxy, timeout=5))
        except OSError:  # connections over the limit may be reset during setup
            refused += 1
    threading.Event().wait(1.0)
    for s in socks:
        s.settimeout(0.05)
        try:
            if s.recv(1) == b"":
                refused += 1
        except socket.timeout:
            pass
        except OSError:
            refused += 1
    for s in socks:
        s.close()
    # At most 300 sessions per source IP; earlier checks may still hold connections, so at least n - 300 must be rejected and some must be accepted
    print(f"ok-{refused}" if n - 300 <= refused < n else f"bad-{refused}")


def cmd_dns(proxy, creds):
    ctrl, relay = associate(proxy, *creds)
    u = relay_socket(relay)
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    query += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\x00"
    query += struct.pack("!HH", 1, 1)
    header = udp_header("1.1.1.1", 53, False)
    u.sendto(header + query, relay)
    try:
        data = u.recvfrom(65535)[0][len(header):]
        answers = struct.unpack("!H", data[6:8])[0]
        print("ok" if data[:2] == b"\x12\x34" and answers > 0 else f"bad:{data[:12].hex()}")
    except socket.timeout:
        print("timeout")
    ctrl.close()


def cmd_greet(proxy, methods_hex):
    s = socket.create_connection(proxy, timeout=5)
    methods = bytes.fromhex(methods_hex)
    s.sendall(bytes([5, len(methods)]) + methods)
    print(s.recv(16).hex())


def cmd_auth(proxy, user, password):
    s = socket.create_connection(proxy, timeout=5)
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    u, p = user.encode(), password.encode()
    s.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
    print(s.recv(16).hex())


def main(argv):
    cmd, proxy = argv[0], parse_proxy(argv[1])
    rest = argv[2:]
    flags = {a for a in rest if a.startswith("--")}
    opts = {}
    positional = []
    i = 0
    while i < len(rest):
        if rest[i] in ("--count", "--size"):
            opts[rest[i]] = int(rest[i + 1])
            i += 2
            continue
        if not rest[i].startswith("--"):
            positional.append(rest[i])
        i += 1
    creds = tuple(positional[:2]) if len(positional) >= 2 else ()
    if cmd == "udp":
        cmd_udp(proxy, creds, "--domain" in flags, opts.get("--count", 50), opts.get("--size", 64))
    elif cmd == "udp-close":
        cmd_udp_close(proxy, creds)
    elif cmd == "dns":
        cmd_dns(proxy, creds)
    elif cmd == "greet":
        cmd_greet(proxy, positional[0])
    elif cmd == "udp-spoof":
        cmd_udp_spoof(proxy)
    elif cmd == "flood":
        cmd_flood(proxy, int(positional[0]))
    elif cmd == "auth":
        cmd_auth(proxy, positional[0], positional[1])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as exc:  # print on one line so run.sh's assertion shows the failure reason
        print(f"error:{exc}")

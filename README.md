# LocalProxy

Turn an iPhone into a LAN proxy server. Devices on the same hotspot or Wi-Fi (Mac, iPad, …) can use the iPhone's own network connection through standard HTTP / HTTPS / SOCKS5 proxying. The other devices don't need to install any app.

## Features

- HTTP, HTTPS (CONNECT) and SOCKS5 share a single port (default 1082)
- SOCKS5 supports both TCP and UDP (UDP ASSOCIATE), so DNS, HTTP/3, voice and other UDP traffic can be forwarded too
- Optional username/password authentication (RFC 1929 for SOCKS5, Basic for the HTTP proxy)
- Only accepts connections from private addresses (LAN, link-local, loopback), and never listens on the cellular interface
- Built-in PAC auto-configuration: `http://<iPhone address>:1082/proxy.pac`
- Live throughput, session totals, and a per-connection traffic list
- Keeps running when the screen is locked or the app is in the background (by looping silent audio)
- Mac script: switch the system proxy with one command, or route all traffic through a virtual network interface

## Installing the iPhone app

The app relies on background audio to stay alive, which App Store review does not allow, so you need to build and install it yourself with Xcode:

1. Open `LocalProxy.xcodeproj` in Xcode (Xcode 27 or later).
2. In target `LocalProxy` → Signing & Capabilities, choose your development team (a free Apple ID works) and change the Bundle Identifier to your own, e.g. `com.<your-name>.LocalProxy`.
3. Connect your iPhone and run. Allow "Local Network" access on first launch.

## Usage

1. Turn on Personal Hotspot on the iPhone and connect the Mac to it, or put both devices on the same Wi-Fi.
2. Tap "Start Proxy" in the app and note the address shown, e.g. `172.20.10.1:1082`.
3. Configure the proxy on the other device using any of these methods:

| Method | For | Setup |
|---|---|---|
| Auto proxy (PAC) | Browsers and most apps (recommended) | Set `http://172.20.10.1:1082/proxy.pac` in the system proxy settings, or run `scripts/localproxy pac` on the Mac |
| Manual proxy | Same as above | Set the HTTP, HTTPS or SOCKS proxy to `172.20.10.1`, port `1082`, or run `scripts/localproxy on` |
| Terminal | curl, git and other command-line tools | `eval "$(scripts/localproxy env)"` |
| Full-traffic mode | Programs that ignore the system proxy settings | `scripts/localproxy tun`, see below |

PAC rules: private addresses, `.local` and dotless host names go direct, everything else goes through the proxy; if the iPhone is unreachable, traffic falls back to direct.

### Mac script `scripts/localproxy`

```bash
scripts/localproxy pac      # Enable auto proxy for the current network (defaults to the default gateway, which is 172.20.10.1 on a hotspot)
scripts/localproxy on       # Manual proxy: point HTTP / HTTPS / SOCKS at the iPhone
scripts/localproxy off      # Turn off all of the above proxy settings
scripts/localproxy status   # Show current settings and test whether the iPhone proxy is reachable
scripts/localproxy tun      # Full-traffic mode
eval "$(scripts/localproxy env)"      # Set http_proxy / https_proxy / all_proxy in the current shell
eval "$(scripts/localproxy env-off)"  # Clear them
```

- If authentication is enabled in the app, set the environment variables `LOCALPROXY_USER` and `LOCALPROXY_PASS` first.
- With `LOCALPROXY_DRY_RUN=1` the script only prints the commands it would run and changes nothing.
- Changing the system proxy may require administrator privileges.

### Full-traffic mode (`tun`)

Some programs ignore the system proxy settings. Full-traffic mode uses [tun2proxy](https://github.com/tun2proxy/tun2proxy) to create a virtual network interface and hands the Mac's IPv4 traffic (TCP and UDP) to the SOCKS5 proxy on the iPhone.

```bash
cargo install tun2proxy        # one-time install
scripts/localproxy tun         # requires sudo; press Ctrl+C to stop
```

To avoid breaking the system's network configuration, the script:

- Does not delete the default route or change DNS settings. It only adds two routes pointing at the virtual interface (`0.0.0.0/1` and `128.0.0.0/1`). When tun2proxy exits the interface disappears and the system removes these routes automatically.
- Checks before starting that the iPhone is on a directly connected subnet, and refuses to start otherwise, so the proxy's own traffic can't be captured by the virtual interface and loop.
- Checks the iPhone proxy every 5 seconds and exits after 3 consecutive failures (e.g. hotspot disconnected or the app closed), so the Mac doesn't lose connectivity entirely.
- Uses a watchdog process to stop tun2proxy if the script is killed. If anything is still left over, run `sudo pkill tun2proxy-bin` to recover.

Limitations:
- IPv6 traffic does not go through the proxy.
- On a hotspot, the system DNS server is the iPhone itself (`172.20.10.1`), so DNS queries go straight to the iPhone, not through the proxy.
- With authentication enabled, tun2proxy only accepts the proxy address as a command-line argument, so the username and password appear in its process arguments and are visible to other users on the Mac.
- If your LAN itself uses `10.0.0.0/24`, it will conflict with the virtual interface's address.

### ssh / git (over SSH)

```
# ~/.ssh/config
Host *
    ProxyCommand nc -X 5 -x 172.20.10.1:1082 %h %p
```

The `nc` that ships with macOS doesn't support proxy authentication. If authentication is enabled in the app, use full-traffic mode instead.

## Security

- The proxy only accepts connections from private addresses (LAN, link-local, loopback) and never listens on the cellular interface (carrier networks also hand out private addresses such as 10.x).
- At most 512 concurrent sessions overall and 300 per source address; SOCKS5 UDP relaying only accepts packets from the device and port that set it up.
- On shared networks such as public Wi-Fi, enable "Authentication" in the app, otherwise anyone on the same network can use your proxy.
- The password is stored in the app's local settings and is never forwarded to target websites.

## How it works

The proxy terminates the client's TCP connection on the iPhone, and the app opens a new connection to the target server as a local iPhone process. HTTPS is relayed unchanged through a CONNECT tunnel; the proxy never decrypts anything. Data is forwarded one chunk at a time (send a chunk, then read the next), so memory use stays constant.

A plain-HTTP (non-HTTPS) connection carries only one request: the proxy forces `Connection: close` on both the request and the response, forwards only the first request's body as measured by `Content-Length`, and drops anything the client sends afterwards. This prevents requests meant for other sites (and the proxy credentials in them) from leaking to the first site. When the request body uses chunked encoding, or the request is a WebSocket upgrade, the body can't be cut by length and is forwarded as is.

## Disclaimer

This project is for sharing a network connection between your own devices. Check your carrier plan and the terms of the network you are using before using it. You are solely responsible for any consequences of using this project.

## Development and acceptance tests

```bash
Tests/acceptance/run.sh
```

The script compiles the proxy core (`LocalProxy/ProxyEngine.swift`, `ProxySession.swift`, `ProxyCredentials.swift`, `SocksUDPAssociation.swift`) into a Mac command-line program, then checks HTTP, SOCKS5, UDP, authentication, PAC, error codes and throughput one by one. Exit code 0 means everything passed. Requires the Xcode command-line tools, curl, nc and [uv](https://docs.astral.sh/uv/); a few checks need internet access.

## License

[MIT](LICENSE)

import Foundation
import Network
import Synchronization

// MARK: - Per-session traffic counters (read across queues, protected by a lock)

nonisolated final class SessionMeter: Sendable {
    struct Counts: Sendable {
        var target: String?
        var up: Int64 = 0
        var down: Int64 = 0
    }

    private let state = Mutex(Counts())

    var snapshot: Counts { state.withLock { $0 } }
    func setTarget(_ target: String) { state.withLock { $0.target = target } }
    func addUp(_ n: Int) { state.withLock { $0.up += Int64(n) } }
    func addDown(_ n: Int) { state.withLock { $0.down += Int64(n) } }
}

// MARK: - A single TCP proxy session (HTTP & HTTPS CONNECT)

/// All mutable state is read and written only on `queue`.
nonisolated final class ProxySession: @unchecked Sendable {
    var onClose: (@Sendable () -> Void)?
    let meter = SessionMeter()

    /// Maximum time to wait for the request header and the connection to the target
    private static let setupTimeout: TimeInterval = 30
    /// Maximum time with no data in either direction once the tunnel is up
    private static let idleTimeout: TimeInterval = 300

    private static let headerSeparator = Data([13, 10, 13, 10]) // \r\n\r\n
    private static let connectOK = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
    /// SOCKS5 success reply: VER=5 REP=0 RSV=0 ATYP=IPv4 BND=0.0.0.0:0
    private static let socksOK = Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    /// Maximum size of a single read. Larger chunks mean less scheduling overhead per byte.
    private static let chunkSize = 256 * 1024

    /// The protocol the client used, which decides the reply sent after connecting to the target
    private enum Handshake {
        case httpConnect, plainHTTP, socks5
    }

    /// Failure reason before the tunnel is up, translated into an HTTP status line or a SOCKS5 reply code depending on the protocol
    private enum Failure {
        case badRequest, headerTooLarge, refused, unreachable, timeout, commandNotSupported, addressTypeNotSupported

        var httpStatus: String {
            switch self {
            case .badRequest, .commandNotSupported, .addressTypeNotSupported: "400 Bad Request"
            case .headerTooLarge: "431 Request Header Fields Too Large"
            case .refused, .unreachable: "502 Bad Gateway"
            case .timeout: "504 Gateway Timeout"
            }
        }

        var socksCode: UInt8 {
            switch self {
            case .badRequest, .headerTooLarge: 0x01
            case .unreachable: 0x04
            case .refused: 0x05
            case .timeout: 0x06
            case .commandNotSupported: 0x07
            case .addressTypeNotSupported: 0x08
            }
        }
    }

    private let queue = DispatchQueue(label: "local.proxy.session")
    private let client: NWConnection
    private var remote: NWConnection?
    private var headerBuffer = Data()
    private var isSocks = false
    private var socksGreeted = false
    private var socksNeedsAuth = false
    private let credentials: ProxyCredentials?
    private var udpAssociation: SocksUDPAssociation?
    /// For plain HTTP, rewrite the target's response header; see rewriteResponse
    private var rewriteResponses = false
    /// For plain HTTP, the number of bytes still allowed from client to target (the rest of the first request's body); nil means unlimited
    private var upstreamAllowance: Int?
    private var responseBuffer = Data()
    private var didConnect = false
    private var isPiping = false
    private var finishedDirections = 0
    private var isClosed = false
    private var lastActivity = Date()
    private var watchdog: DispatchSourceTimer?

    /// A nil `credentials` means no authentication is required
    init(client: NWConnection, credentials: ProxyCredentials?) {
        self.client = client
        self.credentials = credentials
    }

    func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.client.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed, .cancelled: self?.closeLocked()
                default: break
                }
            }
            self.client.start(queue: self.queue)
            self.startWatchdog()
            self.readHandshake()
        }
    }

    func close() {
        queue.async { [weak self] in
            self?.closeLocked()
        }
    }

    private func closeLocked() {
        guard !isClosed else { return }
        isClosed = true
        watchdog?.cancel()
        watchdog = nil
        client.cancel()
        remote?.cancel()
        remote = nil
        udpAssociation?.cancel()
        udpAssociation = nil
        onClose?()
    }

    /// On failure before the tunnel is up, send the client an explicit error reply before closing, so it can show a reason instead of a bare disconnect.
    private func rejectLocked(_ failure: Failure) {
        guard !isClosed, !didConnect else {
            closeLocked()
            return
        }
        didConnect = true
        remote?.stateUpdateHandler = nil
        remote?.cancel()
        remote = nil
        let body = isSocks
            ? Data([5, failure.socksCode, 0, 1, 0, 0, 0, 0, 0, 0])
            : Data("HTTP/1.1 \(failure.httpStatus)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
        client.send(content: body, completion: .contentProcessed { [weak self] _ in
            self?.closeLocked()
        })
    }

    // MARK: Timeout watchdog

    private func startWatchdog() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 5)
        let startedAt = Date()
        timer.setEventHandler { [weak self] in
            guard let self, !self.isClosed else { return }
            if !self.isPiping {
                if Date().timeIntervalSince(startedAt) > Self.setupTimeout {
                    self.rejectLocked(.timeout)
                }
            } else if Date().timeIntervalSince(self.lastActivity) > Self.idleTimeout {
                self.closeLocked()
            }
        }
        timer.resume()
        watchdog = timer
    }

    // MARK: Handshake: a first byte of 0x05 means SOCKS5, otherwise parse as an HTTP proxy request

    private func readHandshake() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self, !self.isClosed else { return }

            if let data, !data.isEmpty {
                if self.headerBuffer.isEmpty, !self.socksGreeted, data.first == 0x05 { self.isSocks = true }
                self.headerBuffer.append(data)
                if self.isSocks ? self.processSocks() : self.processHTTP() { return }
                if self.headerBuffer.count > 16384 {
                    self.rejectLocked(.headerTooLarge)
                    return
                }
            }

            if isComplete || error != nil {
                self.closeLocked()
            } else {
                self.readHandshake()
            }
        }
    }

    /// Returns true when the handshake is done (succeeded or failed) and no more reading is needed
    private func processHTTP() -> Bool {
        guard let range = headerBuffer.range(of: Self.headerSeparator) else { return false }
        let headerData = Data(headerBuffer[..<range.lowerBound])
        let remainder = Data(headerBuffer[range.upperBound...])
        headerBuffer.removeAll(keepingCapacity: false)
        handleHeader(headerData: headerData, remainder: remainder)
        return true
    }

    /// SOCKS5 (RFC 1928): supports CONNECT and UDP ASSOCIATE.
    /// With credentials set, only username/password authentication (RFC 1929) is accepted; otherwise no-auth is preferred.
    private func processSocks() -> Bool {
        if !socksGreeted {
            // Greeting: VER NMETHODS METHODS...
            let b = [UInt8](headerBuffer)
            guard b.count >= 2 else { return false }
            let n = Int(b[1])
            guard b.count >= 2 + n else { return false }
            let methods = b[2..<(2 + n)]
            let method: UInt8
            if credentials != nil {
                method = methods.contains(0x02) ? 0x02 : 0xFF
            } else {
                method = methods.contains(0x00) ? 0x00 : (methods.contains(0x02) ? 0x02 : 0xFF)
            }
            guard method != 0xFF else {
                client.send(content: Data([5, 0xFF]), completion: .contentProcessed { [weak self] _ in
                    self?.closeLocked()
                })
                return true
            }
            client.send(content: Data([5, method]), completion: .idempotent)
            socksGreeted = true
            socksNeedsAuth = method == 0x02
            headerBuffer.removeFirst(2 + n)
        }

        if socksNeedsAuth {
            // Auth subnegotiation: VER(1) ULEN UNAME PLEN PASSWD
            let b = [UInt8](headerBuffer)
            guard b.count >= 2 else { return false }
            let ulen = Int(b[1])
            guard b.count >= 3 + ulen else { return false }
            let plen = Int(b[2 + ulen])
            guard b.count >= 3 + ulen + plen else { return false }
            let user = Data(b[2..<(2 + ulen)])
            let pass = Data(b[(3 + ulen)..<(3 + ulen + plen)])
            // If no credentials are set but username/password was negotiated (the client offered only that), accept any credentials
            let ok = b[0] == 1 && (credentials?.matches(user: user, password: pass) ?? true)
            guard ok else {
                didConnect = true
                client.send(content: Data([1, 1]), completion: .contentProcessed { [weak self] _ in
                    self?.closeLocked()
                })
                return true
            }
            client.send(content: Data([1, 0]), completion: .idempotent)
            socksNeedsAuth = false
            headerBuffer.removeFirst(3 + ulen + plen)
        }

        // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
        let b = [UInt8](headerBuffer)
        guard b.count >= 4 else { return false }
        guard b[0] == 5 else {
            rejectLocked(.badRequest)
            return true
        }

        let host: String
        let addrEnd: Int
        switch b[3] {
        case 0x01:
            guard b.count >= 10 else { return false }
            host = b[4..<8].map(String.init).joined(separator: ".")
            addrEnd = 8
        case 0x03:
            guard b.count >= 5 else { return false }
            let len = Int(b[4])
            guard b.count >= 5 + len + 2 else { return false }
            guard len > 0, let name = String(bytes: b[5..<(5 + len)], encoding: .utf8) else {
                rejectLocked(.badRequest)
                return true
            }
            host = name
            addrEnd = 5 + len
        case 0x04:
            guard b.count >= 22 else { return false }
            guard let addr = IPv6Address(Data(b[4..<20])) else {
                rejectLocked(.badRequest)
                return true
            }
            host = "\(addr)"
            addrEnd = 20
        default:
            rejectLocked(.addressTypeNotSupported)
            return true
        }

        if b[1] == 0x03 {
            headerBuffer.removeAll(keepingCapacity: false)
            // DST.PORT is the client's declared UDP source port; 0 means unknown
            startUDPAssociation(expectedPort: UInt16(b[addrEnd]) << 8 | UInt16(b[addrEnd + 1]))
            return true
        }
        guard b[1] == 0x01 else {
            rejectLocked(.commandNotSupported)
            return true
        }

        let port = UInt16(b[addrEnd]) << 8 | UInt16(b[addrEnd + 1])
        let remainder = Data(b[(addrEnd + 2)...])
        headerBuffer.removeAll(keepingCapacity: false)
        meter.setTarget("\(host):\(port) · SOCKS5")
        connectRemote(host: host, port: port, handshake: .socks5, initialPayload: remainder)
        return true
    }

    private func handleHeader(headerData: Data, remainder: Data) {
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            rejectLocked(.badRequest)
            return
        }

        let lines = headerText.components(separatedBy: "\r\n")
        let parts = (lines.first ?? "").split(separator: " ", maxSplits: 2)
        guard parts.count == 3 else {
            rejectLocked(.badRequest)
            return
        }

        let method = String(parts[0])
        let target = String(parts[1])
        let version = String(parts[2])

        let isConnect = method.uppercased() == "CONNECT"
        // Only non-CONNECT, path-only requests are addressed to the proxy itself (fetching the PAC) and need no authentication
        let isLocal = !isConnect && target.hasPrefix("/")
        if !isLocal, let credentials, !Self.isAuthorized(lines: lines, credentials: credentials) {
            rejectProxyAuth()
            return
        }

        if isConnect {
            guard !target.hasPrefix("/"), let (host, port) = Self.parseHostPort(target, defaultPort: 443) else {
                rejectLocked(.badRequest)
                return
            }
            meter.setTarget("\(host):\(port)")
            connectRemote(host: host, port: port, handshake: .httpConnect, initialPayload: remainder)
        } else if isLocal {
            // A path-only request is addressed to the proxy itself (proxy clients always send a full URL for plain HTTP).
            // Always answer locally and never forward by the Host header, otherwise the proxy would connect back to itself and loop forever.
            serveLocal(path: target, headerLines: lines)
        } else {
            guard let (host, port, relativePath) = Self.parseHTTPTarget(target: target) else {
                rejectLocked(.badRequest)
                return
            }

            // Plain HTTP forwards only this one request: later requests on the same client connection may target another host and still carry
            // Proxy-Authorization, while the established pipe only leads to the first host. So both request and response are forced to
            // Connection: close (except WebSocket upgrades), and only the first request's body is forwarded; anything the client sends afterwards is dropped.
            var rebuilt: [String] = ["\(method) \(relativePath) \(version)"]
            var isUpgrade = false
            var contentLength = 0
            var isChunked = false
            for line in lines.dropFirst() {
                let lower = line.lowercased()
                if lower.hasPrefix("content-length:") {
                    contentLength = max(0, Int(lower.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0)
                }
                if lower.hasPrefix("transfer-encoding:"), lower.contains("chunked") { isChunked = true }
                // Proxy-only headers are not forwarded to the target, especially Proxy-Authorization, which carries the password
                if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("keep-alive:") || lower.hasPrefix("proxy-authorization:") { continue }
                if lower.hasPrefix("connection:") {
                    if lower.contains("upgrade") {
                        isUpgrade = true
                        rebuilt.append(line)
                    }
                    continue
                }
                rebuilt.append(line)
            }
            // Always rewrite the response (101 upgrades are skipped during rewriting): even if the target refuses the upgrade, the client is kept from reusing the connection
            rewriteResponses = true
            var body = remainder
            if !isUpgrade {
                rebuilt.append("Connection: close")
                // The length of a chunked request body isn't known in advance, so it is forwarded as is (rare)
                if !isChunked {
                    body = Data(remainder.prefix(contentLength))
                    upstreamAllowance = contentLength - body.count
                }
            }

            var payload = Data((rebuilt.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            payload.append(body)
            meter.setTarget(port == 80 ? "http://\(host)" : "http://\(host):\(port)")
            connectRemote(host: host, port: port, handshake: .plainHTTP, initialPayload: payload)
        }
    }

    // MARK: Authentication

    private static func isAuthorized(lines: [String], credentials: ProxyCredentials) -> Bool {
        guard let line = lines.dropFirst().first(where: { $0.lowercased().hasPrefix("proxy-authorization:") }) else { return false }
        return credentials.matches(basicAuthorization: String(line.dropFirst("proxy-authorization:".count)))
    }

    private func rejectProxyAuth() {
        didConnect = true
        let body = Data("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"LocalProxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
        client.send(content: body, completion: .contentProcessed { [weak self] _ in
            self?.closeLocked()
        })
    }

    // MARK: SOCKS5 UDP relay

    private func startUDPAssociation(expectedPort: UInt16) {
        guard case .hostPort(let clientHost, _) = client.endpoint,
              case .hostPort(let localHost, _)? = client.currentPath?.localEndpoint
        else {
            rejectLocked(.badRequest)
            return
        }
        meter.setTarget("UDP relay · SOCKS5")
        let association = SocksUDPAssociation(queue: queue, allowedClient: clientHost, expectedPort: expectedPort, meter: meter) { [weak self] in
            self?.lastActivity = Date()
        }
        udpAssociation = association
        association.start { [weak self] port in
            guard let self, !self.isClosed else { return }
            guard let port else {
                self.rejectLocked(.unreachable)
                return
            }
            // The reply tells the client where to send UDP packets: this device's address on this connection + the newly opened port
            var reply = Data([5, 0, 0])
            switch localHost {
            case .ipv6(let addr) where addr.asIPv4 == nil:
                reply.append(4)
                reply.append(addr.rawValue)
            case .ipv6(let addr):
                reply.append(1)
                reply.append(addr.asIPv4!.rawValue)
            case .ipv4(let addr):
                reply.append(1)
                reply.append(addr.rawValue)
            default:
                self.rejectLocked(.badRequest)
                return
            }
            reply.append(contentsOf: [UInt8(port >> 8), UInt8(port & 0xFF)])
            self.didConnect = true
            self.isPiping = true
            self.lastActivity = Date()
            self.client.send(content: reply, completion: .contentProcessed { [weak self] error in
                guard let self, !self.isClosed else { return }
                if error != nil { self.closeLocked(); return }
                self.drainControlConnection()
            })
        }
    }

    /// No data is expected on the TCP control connection during a UDP association; read until it closes, which ends the whole association
    private func drainControlConnection() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] _, _, isComplete, error in
            guard let self, !self.isClosed else { return }
            if isComplete || error != nil {
                self.closeLocked()
            } else {
                self.drainControlConnection()
            }
        }
    }

    // MARK: Connect to the target and set up the pipe

    private func connectRemote(host: String, port: UInt16, handshake: Handshake, initialPayload: Data) {
        guard let nwPort = NWEndpoint.Port(rawValue: port), port != 0 else {
            rejectLocked(.badRequest)
            return
        }

        let remote = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        self.remote = remote

        remote.stateUpdateHandler = { [weak self] state in
            guard let self, !self.isClosed else { return }
            switch state {
            case .ready:
                guard !self.didConnect else { return }
                self.didConnect = true

                let reply: Data? = switch handshake {
                case .httpConnect: Self.connectOK
                case .socks5: Self.socksOK
                case .plainHTTP: nil
                }
                guard let reply else {
                    self.sendInitial(initialPayload, to: remote)
                    return
                }
                self.client.send(content: reply, completion: .contentProcessed { [weak self] error in
                    guard let self, !self.isClosed else { return }
                    if error != nil { self.closeLocked(); return }
                    self.sendInitial(initialPayload, to: remote)
                })

            // When the target refuses or is unreachable, Network.framework enters .waiting and retries forever; the proxy should fail immediately
            case .failed(let error), .waiting(let error):
                if case .posix(.ECONNREFUSED) = error {
                    self.rejectLocked(.refused)
                } else {
                    self.rejectLocked(.unreachable)
                }
            case .cancelled:
                self.closeLocked()
            default:
                break
            }
        }

        remote.start(queue: queue)
    }

    private func sendInitial(_ payload: Data, to remote: NWConnection) {
        guard !payload.isEmpty else {
            startPiping(remote: remote)
            return
        }
        meter.addUp(payload.count)
        remote.send(content: payload, completion: .contentProcessed { [weak self] error in
            guard let self, !self.isClosed else { return }
            if error != nil { self.closeLocked(); return }
            self.startPiping(remote: remote)
        })
    }

    private func startPiping(remote: NWConnection) {
        isPiping = true
        lastActivity = Date()
        pipe(from: client, to: remote, upstream: true)
        pipe(from: remote, to: client, upstream: false)
    }

    /// Send one chunk before reading the next: upstream is read only as fast as downstream drains (backpressure), so memory use stays constant.
    ///
    /// Note: send intermediate chunks with the default isComplete: true. Passing false on TCP makes Network.framework
    /// hold data waiting for "more content", adding a few milliseconds per chunk; measured throughput was capped at about 18 MB/s.
    /// End of stream is signalled only by sending a separate empty .finalMessage (half-close).
    private func pipe(from source: NWConnection, to destination: NWConnection, upstream: Bool) {
        source.receive(minimumIncompleteLength: 1, maximumLength: Self.chunkSize) { [weak self] data, _, isComplete, error in
            guard let self, !self.isClosed else { return }

            if let data, !data.isEmpty {
                self.lastActivity = Date()
                if upstream { self.meter.addUp(data.count) } else { self.meter.addDown(data.count) }

                var outgoing = data
                if upstream, let allowance = self.upstreamAllowance {
                    let allowed = min(allowance, data.count)
                    self.upstreamAllowance = allowance - allowed
                    guard allowed > 0 else {
                        // Data the client sends after the first request (such as the next pipelined request) is not forwarded
                        if isComplete {
                            self.finishDirection(to: destination)
                        } else {
                            self.pipe(from: source, to: destination, upstream: upstream)
                        }
                        return
                    }
                    outgoing = Data(data.prefix(allowed))
                }
                if !upstream, self.rewriteResponses {
                    if let rewritten = self.rewriteResponse(data) {
                        outgoing = rewritten
                    } else if isComplete {
                        // The source ended with an incomplete response header: send the buffered part as is
                        outgoing = self.responseBuffer
                        self.responseBuffer.removeAll()
                        self.rewriteResponses = false
                    } else {
                        // Response header not complete yet; keep reading
                        self.pipe(from: source, to: destination, upstream: upstream)
                        return
                    }
                }

                destination.send(content: outgoing, completion: .contentProcessed { [weak self] sendError in
                    guard let self, !self.isClosed else { return }
                    if sendError != nil {
                        self.closeLocked()
                    } else if isComplete {
                        self.finishDirection(to: destination)
                    } else {
                        self.pipe(from: source, to: destination, upstream: upstream)
                    }
                })
            } else if isComplete {
                if !upstream, !self.responseBuffer.isEmpty {
                    destination.send(content: self.responseBuffer, completion: .idempotent)
                    self.responseBuffer.removeAll()
                }
                self.finishDirection(to: destination)
            } else if error != nil {
                self.closeLocked()
            } else {
                self.pipe(from: source, to: destination, upstream: upstream)
            }
        }
    }

    /// The plain-HTTP proxy only rewrites the first request; after that both ends share a raw pipe. If the target ignores our Connection: close
    /// and keeps the connection open, the client may send its next request on it, possibly for another host and carrying Proxy-Authorization.
    /// So force Connection: close in the response header to stop the client from reusing this connection.
    /// Returns nil if the response header isn't complete yet; after a 1xx interim response the next header is rewritten too; 101 upgrades are left untouched.
    private func rewriteResponse(_ data: Data) -> Data? {
        responseBuffer.append(data)
        var output = Data()
        while rewriteResponses {
            // Non-standard response whose status line ends in a bare \n: searching for \r\n\r\n would find the wrong header end, so don't rewrite at all
            if let lf = responseBuffer.firstIndex(of: 0x0A),
               lf == responseBuffer.startIndex || responseBuffer[responseBuffer.index(before: lf)] != 0x0D {
                rewriteResponses = false
                break
            }
            guard let range = responseBuffer.range(of: Self.headerSeparator) else {
                if responseBuffer.count > 65536 {
                    rewriteResponses = false // Doesn't look like an HTTP response; forward as is
                    break
                }
                return output.isEmpty ? nil : output
            }
            // ISO-8859-1 maps bytes one to one, so rewriting won't corrupt non-ASCII bytes in the header
            let headerText = String(data: responseBuffer[..<range.lowerBound], encoding: .isoLatin1) ?? ""
            let lines = headerText.components(separatedBy: "\r\n")
            let status = lines.first?.split(separator: " ").dropFirst().first.map(String.init) ?? ""
            if status == "101" {
                rewriteResponses = false
                break
            }
            var kept = [lines[0]]
            for line in lines.dropFirst() {
                let lower = line.lowercased()
                if lower.hasPrefix("connection:") || lower.hasPrefix("keep-alive:") || lower.hasPrefix("proxy-connection:") { continue }
                kept.append(line)
            }
            kept.append("Connection: close")
            kept.append("Proxy-Connection: close")
            output.append((kept.joined(separator: "\r\n") + "\r\n\r\n").data(using: .isoLatin1) ?? Data())
            responseBuffer.removeSubrange(..<range.upperBound)
            if !status.hasPrefix("1") { rewriteResponses = false }
        }
        output.append(responseBuffer)
        responseBuffer.removeAll()
        return output
    }

    /// The source is done: pass EOF on to the other side (TCP half-close), and close the session once both directions have finished
    private func finishDirection(to destination: NWConnection) {
        destination.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] _ in
            self?.markHalfClosed()
        })
    }

    private func markHalfClosed() {
        guard !isClosed else { return }
        finishedDirections += 1
        if finishedDirections >= 2 {
            closeLocked()
        }
    }

    // MARK: Address parsing

    static func parseHostPort(_ raw: String, defaultPort: UInt16) -> (String, UInt16)? {
        if raw.hasPrefix("[") {
            guard let endBracket = raw.firstIndex(of: "]") else { return nil }
            let host = String(raw[raw.index(after: raw.startIndex)..<endBracket])
            let after = raw[raw.index(after: endBracket)...]
            if after.isEmpty { return host.isEmpty ? nil : (host, defaultPort) }
            guard after.hasPrefix(":"), let p = UInt16(after.dropFirst()) else { return nil }
            return host.isEmpty ? nil : (host, p)
        }
        if let colon = raw.lastIndex(of: ":") {
            guard let p = UInt16(raw[raw.index(after: colon)...]) else { return nil }
            let host = String(raw[..<colon])
            return host.isEmpty ? nil : (host, p)
        }
        return raw.isEmpty ? nil : (raw, defaultPort)
    }

    /// Absolute form: GET http://host:port/path?query HTTP/1.1
    static func parseHTTPTarget(target: String) -> (String, UInt16, String)? {
        guard target.lowercased().hasPrefix("http://"),
              let comps = URLComponents(string: target),
              var host = comps.host, !host.isEmpty,
              let port = UInt16(exactly: comps.port ?? 80)
        else { return nil }
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        // Use percentEncodedPath to keep the original encoding and trailing slash; url.path would decode and drop them
        var path = comps.percentEncodedPath.isEmpty ? "/" : comps.percentEncodedPath
        if let query = comps.percentEncodedQuery { path += "?\(query)" }
        return (host, port, path)
    }

    // MARK: Local responses: PAC auto-configuration

    private func serveLocal(path: String, headerLines: [String]) {
        didConnect = true
        let route = path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? path
        let status: String
        let contentType: String
        let body: String
        if route == "/proxy.pac" || route == "/wpad.dat", let address = proxyAddress(headerLines: headerLines) {
            meter.setTarget("Local · \(route)")
            status = "200 OK"
            contentType = "application/x-ns-proxy-autoconfig"
            body = Self.pacScript(proxy: address)
        } else {
            status = "404 Not Found"
            contentType = "text/plain; charset=utf-8"
            body = "LocalProxy: this is a proxy port. The auto-configuration script is at /proxy.pac\n"
        }
        let bodyData = Data(body.utf8)
        var response = Data("HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(bodyData.count)\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n".utf8)
        response.append(bodyData)
        meter.addDown(response.count)
        client.send(content: response, completion: .contentProcessed { [weak self] _ in
            self?.closeLocked()
        })
    }

    /// The address the client used to fetch the PAC is the one it can reach this proxy on: prefer the Host header (address characters only, to prevent PAC script injection),
    /// falling back to this connection's local address.
    private func proxyAddress(headerLines: [String]) -> String? {
        let localPort: UInt16
        if case .hostPort(_, let port)? = client.currentPath?.localEndpoint {
            localPort = port.rawValue
        } else {
            localPort = 1082
        }

        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]")
        if let hostLine = headerLines.dropFirst().first(where: { $0.lowercased().hasPrefix("host:") }) {
            let raw = hostLine.dropFirst(5).trimmingCharacters(in: .whitespaces)
            if !raw.isEmpty, raw.unicodeScalars.allSatisfy(allowed.contains),
               let (host, port) = Self.parseHostPort(raw, defaultPort: localPort) {
                return Self.formatHostPort(host, port)
            }
        }
        if case .hostPort(let host, let port)? = client.currentPath?.localEndpoint {
            switch host {
            case .ipv4(let addr): return Self.formatHostPort("\(addr)", port.rawValue)
            case .ipv6(let addr): return Self.formatHostPort("\(addr)", port.rawValue)
            default: return nil
            }
        }
        return nil
    }

    private static func formatHostPort(_ host: String, _ port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// Private addresses and dotless host names go direct, everything else goes through this proxy; fall back to direct if the proxy is unreachable, so the network keeps working.
    static func pacScript(proxy: String) -> String {
        """
        // LocalProxy auto-configuration
        function FindProxyForURL(url, host) {
          if (isPlainHostName(host) || dnsDomainIs(host, ".local") || host == "localhost") return "DIRECT";
          if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && (
              isInNet(host, "10.0.0.0", "255.0.0.0") ||
              isInNet(host, "172.16.0.0", "255.240.0.0") ||
              isInNet(host, "192.168.0.0", "255.255.0.0") ||
              isInNet(host, "127.0.0.0", "255.0.0.0") ||
              isInNet(host, "169.254.0.0", "255.255.0.0"))) return "DIRECT";
          return "PROXY \(proxy); DIRECT";
        }

        """
    }
}

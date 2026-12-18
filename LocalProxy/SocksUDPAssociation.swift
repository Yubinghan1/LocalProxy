import Foundation
import Network

/// Relay side of SOCKS5 UDP ASSOCIATE (RFC 1928, section 7).
///
/// The client sends packets to the UDP port opened here, with the target address in a header; outbound UDP connections are created per target to forward them,
/// and replies from the target are sent back to the client with the same header. Its lifetime follows the TCP control connection that set it up; ProxySession cancels it.
/// All mutable state is read and written only on `queue` (the owning session's queue).
nonisolated final class SocksUDPAssociation: @unchecked Sendable {
    /// Maximum number of targets per association, so one client can't exhaust resources
    private static let maxTargets = 256
    /// How long a target may stay idle before it is reclaimed
    private static let targetIdleTimeout: TimeInterval = 120

    private struct Target {
        let connection: NWConnection
        let header: Data
        var lastActive: Date
    }

    private let queue: DispatchQueue
    private let allowedClient: NWEndpoint.Host
    /// Source port the client declared in its request; if 0, lock to the first port that sends data
    private var expectedPort: UInt16
    private let meter: SessionMeter
    private let onActivity: () -> Void
    private var listener: NWListener?
    private var clientFlow: NWConnection?
    private var targets: [String: Target] = [:]
    private var sweeper: DispatchSourceTimer?
    private var isCancelled = false
    private var readyReported = false

    init(queue: DispatchQueue, allowedClient: NWEndpoint.Host, expectedPort: UInt16, meter: SessionMeter, onActivity: @escaping () -> Void) {
        self.queue = queue
        self.allowedClient = allowedClient
        self.expectedPort = expectedPort
        self.meter = meter
        self.onActivity = onActivity
    }

    /// Opens the UDP port; calls back with the port number when ready, or nil on failure
    func start(ready: @escaping (UInt16?) -> Void) {
        let listener: NWListener
        do {
            let params = NWParameters.udp
            params.prohibitedInterfaceTypes = [.cellular] // Same as the TCP listener: not exposed on cellular
            listener = try NWListener(using: params, on: .any)
        } catch {
            ready(nil)
            return
        }
        self.listener = listener
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            guard let self, !self.isCancelled, !self.readyReported else { return }
            switch state {
            case .ready:
                self.readyReported = true
                ready(listener?.port?.rawValue)
            case .failed, .cancelled:
                self.readyReported = true
                ready(nil)
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] flow in
            self?.accept(flow)
        }
        listener.start(queue: queue)

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in self?.sweepIdleTargets() }
        timer.resume()
        sweeper = timer
    }

    func cancel() {
        guard !isCancelled else { return }
        isCancelled = true
        sweeper?.cancel()
        sweeper = nil
        listener?.cancel()
        listener = nil
        clientFlow?.cancel()
        clientFlow = nil
        targets.values.forEach { $0.connection.cancel() }
        targets.removeAll()
    }

    // MARK: Client side

    private func accept(_ flow: NWConnection) {
        // Only accept packets from the device that set up the association and from the agreed port; once locked the port never changes,
        // so someone on the same subnet can't spoof the source IP and steal the replies
        guard case .hostPort(let host, let port) = flow.endpoint, Self.sameHost(host, allowedClient),
              clientFlow == nil, expectedPort == 0 || expectedPort == port.rawValue
        else {
            flow.cancel()
            return
        }
        expectedPort = port.rawValue
        clientFlow = flow
        flow.start(queue: queue)
        receiveFromClient(flow)
    }

    private func receiveFromClient(_ flow: NWConnection) {
        flow.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.isCancelled, self.clientFlow === flow else { return }
            if let data, !data.isEmpty {
                self.handleClientDatagram(data)
            }
            if error == nil {
                self.receiveFromClient(flow)
            }
        }
    }

    /// Header: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2), followed by the data
    private func handleClientDatagram(_ datagram: Data) {
        let b = [UInt8](datagram)
        guard b.count >= 4, b[2] == 0 else { return } // Fragmentation is not supported; drop as the RFC allows
        let host: String
        let addrEnd: Int
        switch b[3] {
        case 0x01:
            guard b.count >= 10 else { return }
            host = b[4..<8].map(String.init).joined(separator: ".")
            addrEnd = 8
        case 0x03:
            guard b.count >= 5 else { return }
            let len = Int(b[4])
            guard len > 0, b.count >= 5 + len + 2,
                  let name = String(bytes: b[5..<(5 + len)], encoding: .utf8) else { return }
            host = name
            addrEnd = 5 + len
        case 0x04:
            guard b.count >= 22, let addr = IPv6Address(Data(b[4..<20])) else { return }
            host = "\(addr)"
            addrEnd = 20
        default:
            return
        }
        let port = UInt16(b[addrEnd]) << 8 | UInt16(b[addrEnd + 1])
        guard port != 0, let nwPort = NWEndpoint.Port(rawValue: port) else { return }

        var header = Data(b[0..<(addrEnd + 2)])
        header[0] = 0
        header[1] = 0
        let payload = Data(b[(addrEnd + 2)...])
        let key = "\(host)|\(port)"

        if targets[key] == nil {
            guard targets.count < Self.maxTargets else { return }
            let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .udp)
            connection.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed, .cancelled:
                    if let self, self.targets[key]?.connection === connection {
                        self.targets.removeValue(forKey: key)
                    }
                default:
                    break
                }
            }
            targets[key] = Target(connection: connection, header: header, lastActive: Date())
            connection.start(queue: queue)
            receiveFromTarget(connection, key: key)
        }

        guard var target = targets[key] else { return }
        target.lastActive = Date()
        targets[key] = target
        meter.addUp(payload.count)
        onActivity()
        target.connection.send(content: payload, completion: .idempotent)
    }

    // MARK: Target side

    private func receiveFromTarget(_ connection: NWConnection, key: String) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.isCancelled, var target = self.targets[key], target.connection === connection else { return }
            if let data, !data.isEmpty, let flow = self.clientFlow {
                target.lastActive = Date()
                self.targets[key] = target
                self.meter.addDown(data.count)
                self.onActivity()
                var reply = target.header
                reply.append(data)
                flow.send(content: reply, completion: .idempotent)
            }
            if error == nil {
                self.receiveFromTarget(connection, key: key)
            }
        }
    }

    private func sweepIdleTargets() {
        let now = Date()
        for (key, target) in targets where now.timeIntervalSince(target.lastActive) > Self.targetIdleTimeout {
            target.connection.cancel()
            targets.removeValue(forKey: key)
        }
    }

    private static func sameHost(_ a: NWEndpoint.Host, _ b: NWEndpoint.Host) -> Bool {
        if a == b { return true }
        // The same IPv6 address may carry different interface suffixes; compare the address itself
        switch (a, b) {
        case (.ipv6(let x), .ipv6(let y)): return x.rawValue == y.rawValue
        case (.ipv4(let x), .ipv4(let y)): return x.rawValue == y.rawValue
        case (.ipv6(let x), .ipv4(let y)): return x.asIPv4?.rawValue == y.rawValue
        case (.ipv4(let x), .ipv6(let y)): return y.asIPv4?.rawValue == x.rawValue
        default: return false
        }
    }
}

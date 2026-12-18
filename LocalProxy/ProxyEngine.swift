import Foundation
import Network

// MARK: - Status snapshot for the UI

nonisolated struct ConnectionInfo: Sendable, Identifiable {
    let id: Int
    let target: String
    let up: Int64
    let down: Int64
}

nonisolated struct ProxySnapshot: Sendable {
    var running = false
    var status = "Not started"
    var activeConnections = 0
    var upRate: Double = 0      // bytes/second
    var downRate: Double = 0
    var totalUp: Int64 = 0      // cumulative since this start
    var totalDown: Int64 = 0
    var connections: [ConnectionInfo] = []
}

// MARK: - Proxy listener engine

/// All mutable state is read and written only on `queue`.
nonisolated final class ProxyEngine: @unchecked Sendable {
    var onSnapshot: (@Sendable (ProxySnapshot) -> Void)?

    private let queue = DispatchQueue(label: "local.proxy.engine")
    private var listener: NWListener?
    private var statsTimer: DispatchSourceTimer?
    private var sessions: [Int: ProxySession] = [:]
    /// Maximum concurrent sessions, so a single LAN device can't overwhelm the proxy
    private static let maxSessions = 512
    /// Per-source-IP session limit: above tun2proxy's default of 200 concurrent sessions, but low enough that one device can't take every slot
    private static let maxSessionsPerPeer = 300
    private var sessionPeers: [Int: String] = [:]
    private var peerCounts: [String: Int] = [:]
    private var nextSessionID = 0
    private var running = false
    private var credentials: ProxyCredentials?
    private var status = "Not started"

    // Traffic statistics
    private var closedUp: Int64 = 0
    private var closedDown: Int64 = 0
    private var lastTotals: (up: Int64, down: Int64, at: DispatchTime) = (0, 0, .now())
    private var upRate: Double = 0
    private var downRate: Double = 0

    /// A nil `credentials` means no authentication is required
    func start(port: UInt16, credentials: ProxyCredentials?) {
        queue.async { [weak self] in
            guard let self else { return }
            self.stopLocked()
            self.credentials = credentials
            self.resetStats()

            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                self.update(running: false, status: "Invalid port")
                return
            }

            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            // Carriers also assign private addresses such as 10.x on cellular networks, so strangers on the same carrier could connect; never listen on the cellular interface
            params.prohibitedInterfaceTypes = [.cellular]

            do {
                let listener = try NWListener(using: params, on: nwPort)
                listener.service = NWListener.Service(name: "LocalProxy", type: "_localproxy._tcp")
                self.listener = listener

                listener.stateUpdateHandler = { [weak self, weak listener] state in
                    // Late callbacks from an old listener (e.g. the previous one's .cancelled during a restart) must not overwrite the new state
                    guard let self, let listener, self.listener === listener else { return }
                    switch state {
                    case .ready:
                        self.update(running: true, status: "Running (:\(port))")
                    case .failed(let error):
                        self.stopLocked()
                        self.update(running: false, status: "Listener failed: \(error.localizedDescription)")
                    default:
                        break
                    }
                }

                listener.newConnectionHandler = { [weak self] connection in
                    self?.accept(connection)
                }

                listener.start(queue: self.queue)
                self.startStatsTimer()
            } catch {
                self.update(running: false, status: "Failed to start: \(error.localizedDescription)")
            }
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.stopLocked()
            self.update(running: false, status: "Stopped")
        }
    }

    private func stopLocked() {
        listener?.cancel()
        listener = nil
        statsTimer?.cancel()
        statsTimer = nil
        let active = Array(sessions.values)
        sessions.removeAll()
        sessionPeers.removeAll()
        peerCounts.removeAll()
        active.forEach {
            retire($0)
            $0.close()
        }
        upRate = 0
        downRate = 0
    }

    private func accept(_ connection: NWConnection) {
        // Only serve devices on the hotspot / LAN. Cellular IPv6 may be publicly reachable, and this must not become an open proxy.
        guard Self.isLocalPeer(connection.endpoint) else {
            connection.cancel()
            return
        }

        let peer = Self.peerKey(connection.endpoint)
        guard sessions.count < Self.maxSessions, peerCounts[peer, default: 0] < Self.maxSessionsPerPeer else {
            connection.cancel()
            return
        }

        let id = nextSessionID
        nextSessionID += 1
        let session = ProxySession(client: connection, credentials: credentials)
        sessions[id] = session
        sessionPeers[id] = peer
        peerCounts[peer, default: 0] += 1

        session.onClose = { [weak self] in
            self?.queue.async {
                guard let self, let session = self.sessions.removeValue(forKey: id) else { return }
                self.releasePeer(of: id)
                self.retire(session)
                self.publish()
            }
        }

        publish()
        session.start()
    }

    private func releasePeer(of id: Int) {
        guard let peer = sessionPeers.removeValue(forKey: id) else { return }
        let remaining = peerCounts[peer, default: 1] - 1
        peerCounts[peer] = remaining > 0 ? remaining : nil
    }

    private static func peerKey(_ endpoint: NWEndpoint) -> String {
        if case .hostPort(let host, _) = endpoint { return "\(host)" }
        return "\(endpoint)"
    }

    /// Adds a finished session's traffic to the totals
    private func retire(_ session: ProxySession) {
        let counts = session.meter.snapshot
        closedUp += counts.up
        closedDown += counts.down
    }

    // MARK: Statistics

    private func resetStats() {
        closedUp = 0
        closedDown = 0
        upRate = 0
        downRate = 0
        lastTotals = (0, 0, .now())
    }

    private func startStatsTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in
            self?.tick()
        }
        timer.resume()
        statsTimer = timer
    }

    private func tick() {
        let (up, down, _) = totalsAndConnections()
        let now = DispatchTime.now()
        let elapsed = Double(now.uptimeNanoseconds - lastTotals.at.uptimeNanoseconds) / 1_000_000_000
        if elapsed > 0 {
            upRate = Double(up - lastTotals.up) / elapsed
            downRate = Double(down - lastTotals.down) / elapsed
        }
        lastTotals = (up, down, now)
        publish()
    }

    private func totalsAndConnections() -> (Int64, Int64, [ConnectionInfo]) {
        var up = closedUp
        var down = closedDown
        var list: [ConnectionInfo] = []
        for (id, session) in sessions {
            let c = session.meter.snapshot
            up += c.up
            down += c.down
            list.append(ConnectionInfo(id: id, target: c.target ?? "Handshaking…", up: c.up, down: c.down))
        }
        list.sort { $0.up + $0.down > $1.up + $1.down }
        return (up, down, list)
    }

    private func update(running: Bool, status: String) {
        self.running = running
        self.status = status
        publish()
    }

    private func publish() {
        let (up, down, list) = totalsAndConnections()
        let snapshot = ProxySnapshot(
            running: running,
            status: status,
            activeConnections: sessions.count,
            upRate: upRate,
            downRate: downRate,
            totalUp: up,
            totalDown: down,
            connections: list
        )
        onSnapshot?(snapshot)
    }

    // MARK: Source address check

    static func isLocalPeer(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(let host, _) = endpoint else { return false }
        switch host {
        case .ipv4(let addr):
            return isPrivateIPv4(addr)
        case .ipv6(let addr):
            if addr.isLoopback || addr.isLinkLocal { return true }
            if let v4 = addr.asIPv4 { return isPrivateIPv4(v4) }
            // fc00::/7 unique local addresses
            return (addr.rawValue.first ?? 0) & 0xFE == 0xFC
        default:
            return false
        }
    }

    private static func isPrivateIPv4(_ addr: IPv4Address) -> Bool {
        let b = [UInt8](addr.rawValue)
        guard b.count == 4 else { return false }
        switch (b[0], b[1]) {
        case (10, _), (127, _), (192, 168), (169, 254): return true
        case (172, 16...31): return true
        default: return false
        }
    }
}

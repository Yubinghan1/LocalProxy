// Mac command-line proxy for acceptance tests: reuses the app's ProxyEngine / ProxySession directly.
// Environment: LP_PORT (default 18082), LP_USER + LP_PASS (authentication is enabled when both are set)
import Foundation

let env = ProcessInfo.processInfo.environment
let port = UInt16(env["LP_PORT"] ?? "") ?? 18082
let credentials = env["LP_USER"].flatMap { user in env["LP_PASS"].map { ProxyCredentials(username: user, password: $0) } }
let engine = ProxyEngine()
engine.onSnapshot = { s in
    print("SNAP running=\(s.running) status=\(s.status) active=\(s.activeConnections) up=\(s.totalUp) down=\(s.totalDown) conns=\(s.connections.map(\.target))")
    fflush(stdout)
}
engine.start(port: port, credentials: credentials)
dispatchMain()

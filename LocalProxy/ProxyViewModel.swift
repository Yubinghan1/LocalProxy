import SwiftUI
import Combine
import Darwin

struct InterfaceIP {
    let label: String
    let ip: String
}

@MainActor
final class ProxyViewModel: ObservableObject {
    @Published var snapshot = ProxySnapshot()
    @Published var localIPs: [InterfaceIP] = []
    @Published var keepAliveStatus = "Off"

    private let engine = ProxyEngine()
    private let keepAlive = BackgroundKeepAlive()

    init() {
        keepAlive.onStatusChange = { [weak self] status in
            self?.keepAliveStatus = status
        }
        engine.onSnapshot = { [weak self] snapshot in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.snapshot = snapshot
                // Keep the app alive in the background while the proxy runs; release the audio session when it stops or the listener fails
                if snapshot.running {
                    self.keepAlive.start()
                } else {
                    self.keepAlive.stop()
                }
            }
        }
    }

    func start(port: UInt16, credentials: ProxyCredentials?) {
        refreshIPs()
        engine.start(port: port, credentials: credentials)
    }

    func stop() {
        engine.stop()
    }

    func refreshIPs() {
        localIPs = Self.fetchLocalIPs()
    }

    private static func fetchLocalIPs() -> [InterfaceIP] {
        var result: [InterfaceIP] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return result }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let interface = ptr?.pointee {
            defer { ptr = interface.ifa_next }
            guard let addr = interface.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: interface.ifa_name)
            guard name == "bridge100" || name.hasPrefix("en") else { continue }

            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(
                addr,
                socklen_t(addr.pointee.sa_len),
                &hostname,
                socklen_t(hostname.count),
                nil,
                0,
                NI_NUMERICHOST
            ) == 0 {
                let ip = String(cString: hostname)
                let label = name == "bridge100" ? "Personal Hotspot (bridge100)" : "LAN (\(name))"
                result.append(InterfaceIP(label: label, ip: ip))
            }
        }
        return result.sorted { $0.label.contains("bridge100") && !$1.label.contains("bridge100") }
    }
}

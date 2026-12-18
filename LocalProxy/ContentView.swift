import SwiftUI

struct ContentView: View {
    @StateObject private var vm = ProxyViewModel()
    @State private var portText = "1082"
    @AppStorage("authEnabled") private var authEnabled = false
    @AppStorage("authUser") private var authUser = ""
    @AppStorage("authPass") private var authPass = ""

    private var s: ProxySnapshot { vm.snapshot }
    private var validPort: UInt16? {
        guard let port = UInt16(portText), port > 1024 else { return nil }
        return port
    }
    /// Returns nil when authentication is on but the username or password is empty; the start button is then disabled
    private var credentialsReady: Bool { !authEnabled || (!authUser.isEmpty && !authPass.isEmpty) }
    private var credentials: ProxyCredentials? {
        authEnabled ? ProxyCredentials(username: authUser, password: authPass) : nil
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        Text("Port")
                        Spacer()
                        TextField("1082", text: $portText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .disabled(s.running)
                            .frame(width: 80)
                    }

                    Button(action: toggleProxy) {
                        HStack {
                            Spacer()
                            Text(s.running ? "Stop Proxy" : "Start Proxy")
                                .fontWeight(.semibold)
                            Spacer()
                        }
                    }
                    .tint(s.running ? .red : .blue)
                    .disabled(!s.running && (validPort == nil || !credentialsReady))
                } header: {
                    Text("Proxy")
                } footer: {
                    if !s.running && validPort == nil {
                        Text("Port must be between 1025 and 65535")
                    } else if !s.running && !credentialsReady {
                        Text("Enter a username and password to enable authentication")
                    }
                }

                Section {
                    Toggle("Require username and password", isOn: $authEnabled)
                    if authEnabled {
                        TextField("Username", text: $authUser)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Password", text: $authPass)
                    }
                } header: {
                    Text("Authentication")
                } footer: {
                    Text("Recommended on shared networks such as public Wi-Fi; otherwise anyone on the same network can use your proxy. Restart the proxy after changing this.")
                }
                .disabled(s.running)

                Section("Status") {
                    LabeledContent("State", value: s.status)
                    LabeledContent("Background keep-alive", value: vm.keepAliveStatus)
                    LabeledContent("Active connections", value: "\(s.activeConnections)")
                    LabeledContent("Upload", value: Self.rate(s.upRate))
                    LabeledContent("Download", value: Self.rate(s.downRate))
                    LabeledContent("Session total", value: "↑ \(Self.bytes(s.totalUp))  ↓ \(Self.bytes(s.totalDown))")
                }

                Section("Enter one of these addresses on your iPad / Mac") {
                    if vm.localIPs.isEmpty {
                        Text("No hotspot or LAN IP found. Turn on Personal Hotspot first.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.localIPs, id: \.ip) { item in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(item.label)
                                    Spacer()
                                    Text("\(item.ip):\(portText)")
                                        .font(.system(.body, design: .monospaced))
                                        .textSelection(.enabled)
                                }
                                Text("Auto proxy (PAC): http://\(item.ip):\(portText)/proxy.pac")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    Button("Refresh IP Addresses") {
                        vm.refreshIPs()
                    }
                }

                if !s.connections.isEmpty {
                    Section("Connections (by traffic)") {
                        ForEach(s.connections.prefix(30)) { conn in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(conn.target)
                                    .font(.system(.callout, design: .monospaced))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("↑ \(Self.bytes(conn.up))  ↓ \(Self.bytes(conn.down))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                Section("Tips") {
                    Text("While the proxy runs, the app loops silent audio so forwarding continues after the screen locks or you switch apps. Clients can set their HTTP, HTTPS or SOCKS5 proxy to the IP and port above (all three share the same port). Only devices on the hotspot / LAN can connect.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Local Proxy")
            .onAppear { vm.refreshIPs() }
        }
    }

    private func toggleProxy() {
        if s.running {
            vm.stop()
        } else if let port = validPort, credentialsReady {
            vm.start(port: port, credentials: credentials)
        }
    }

    private static func bytes(_ n: Int64) -> String {
        n.formatted(.byteCount(style: .file))
    }

    private static func rate(_ bytesPerSecond: Double) -> String {
        "\(bytes(Int64(bytesPerSecond.rounded())))/s"
    }
}

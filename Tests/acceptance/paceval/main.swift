// Runs a PAC script with the macOS system PAC interpreter (CFNetwork) and prints the proxy a URL would use.
// Usage: paceval <pac file> <url>   prints e.g. "PROXY 127.0.0.1:18082; DIRECT"
import Foundation
import CFNetwork

let script = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
let url = URL(string: CommandLine.arguments[2])!
var error: Unmanaged<CFError>?
guard let result = CFNetworkCopyProxiesForAutoConfigurationScript(script as CFString, url as CFURL, &error)?.takeRetainedValue() as? [[CFString: Any]] else {
    print("ERROR \(error?.takeRetainedValue().localizedDescription ?? "unknown")")
    exit(1)
}
print(result.map { p -> String in
    let type = p[kCFProxyTypeKey] as! CFString
    if type == kCFProxyTypeNone { return "DIRECT" }
    let kind = type == kCFProxyTypeSOCKS ? "SOCKS" : "PROXY"
    return "\(kind) \(p[kCFProxyHostNameKey] ?? ""):\(p[kCFProxyPortNumberKey] ?? "")"
}.joined(separator: "; "))

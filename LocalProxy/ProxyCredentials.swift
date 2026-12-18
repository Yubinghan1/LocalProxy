import Foundation

/// Username and password for proxy authentication. SOCKS5 uses RFC 1929 username/password authentication; the HTTP proxy uses Proxy-Authorization: Basic.
nonisolated struct ProxyCredentials: Sendable, Equatable {
    let username: String
    let password: String

    func matches(user: Data, password pass: Data) -> Bool {
        // Compare both fields before combining the results, so response timing doesn't reveal which one was wrong
        let userOK = Self.constantTimeEqual(Data(username.utf8), user)
        let passOK = Self.constantTimeEqual(Data(password.utf8), pass)
        return userOK && passOK
    }

    /// Validates a Proxy-Authorization header value of the form "Basic base64(user:pass)"
    func matches(basicAuthorization value: String) -> Bool {
        let parts = value.trimmingCharacters(in: .whitespaces).split(separator: " ", maxSplits: 1)
        guard parts.count == 2, parts[0].lowercased() == "basic",
              let decoded = Data(base64Encoded: String(parts[1]).trimmingCharacters(in: .whitespaces)),
              let colon = decoded.firstIndex(of: UInt8(ascii: ":"))
        else { return false }
        return matches(user: Data(decoded[..<colon]), password: Data(decoded[decoded.index(after: colon)...]))
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        var diff = UInt8(truncatingIfNeeded: a.count ^ b.count)
        for i in 0..<max(a.count, b.count) {
            let x = i < a.count ? a[a.startIndex + i] : 0
            let y = i < b.count ? b[b.startIndex + i] : 0
            diff |= x ^ y
        }
        return diff == 0
    }
}

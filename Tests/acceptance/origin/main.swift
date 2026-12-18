// Origin server for acceptance tests: answers any request with 1 GB of zero bytes, to measure proxy throughput.
import Foundation
import Network

let total = 1 << 30
let chunk = Data(count: 1 << 20)
let listener = try! NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: UInt16(CommandLine.arguments[1])!)!)
let queue = DispatchQueue(label: "origin")
listener.newConnectionHandler = { c in
    c.start(queue: queue)
    var sent = 0
    func pump() {
        guard sent < total else {
            c.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in c.cancel() })
            return
        }
        sent += chunk.count
        c.send(content: chunk, completion: .contentProcessed { error in error == nil ? pump() : c.cancel() })
    }
    c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
        c.send(content: Data("HTTP/1.0 200 OK\r\nContent-Length: \(total)\r\n\r\n".utf8), completion: .contentProcessed { _ in pump() })
    }
}
listener.start(queue: queue)
dispatchMain()

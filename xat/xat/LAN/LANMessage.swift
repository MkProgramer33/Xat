import Foundation

/// A message between two phones on the same network.
nonisolated enum LANMessage: Equatable, Sendable {
    /// First message on every connection.
    case hello(nodeID: String)
    /// "I hold these notes."
    case inv(hashes: [String])
    case getNotes(hashes: [String])
    case notes([String: DagNote])
    /// Public nodes the sender knows, as "host:port".
    case peers(nodes: [String])
}

nonisolated enum LANCodecError: Error, Equatable {
    case badLength(Int)
    case malformed
}

/// Wire format: a 4-byte big-endian length, then that many bytes of JSON
/// (`{"type":"hello"|"inv"|"getnotes"|"notes"|"peers", ...}`).
nonisolated enum LANCodec {
    static let maxFrame = 4 * 1024 * 1024

    private struct Wire: Codable {
        var type: String
        var node_id: String?
        var hashes: [String]?
        var notes: [String: DagNote]?
        var nodes: [String]?
    }

    static func encode(_ message: LANMessage) throws -> Data {
        let wire = switch message {
        case .hello(let nodeID): Wire(type: "hello", node_id: nodeID)
        case .inv(let hashes): Wire(type: "inv", hashes: hashes)
        case .getNotes(let hashes): Wire(type: "getnotes", hashes: hashes)
        case .notes(let notes): Wire(type: "notes", notes: notes)
        case .peers(let nodes): Wire(type: "peers", nodes: nodes)
        }
        let body = try JSONEncoder().encode(wire)
        guard body.count <= maxFrame else { throw LANCodecError.badLength(body.count) }
        var frame = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) }
        frame.append(body)
        return frame
    }

    /// Returns nil for a message type we don't know, so that newer peers stay compatible.
    static func decode(body: Data) throws -> LANMessage? {
        guard let wire = try? JSONDecoder().decode(Wire.self, from: body) else { throw LANCodecError.malformed }
        func required<T>(_ value: T?) throws -> T {
            guard let value else { throw LANCodecError.malformed }
            return value
        }
        switch wire.type {
        case "hello": return .hello(nodeID: try required(wire.node_id))
        case "inv": return .inv(hashes: try required(wire.hashes))
        case "getnotes": return .getNotes(hashes: try required(wire.hashes))
        case "notes": return .notes(try required(wire.notes))
        case "peers": return .peers(nodes: try required(wire.nodes))
        default: return nil
        }
    }
}

/// Reassembles messages from a byte stream.
nonisolated struct LANFrameDecoder {
    private var buffer = Data()

    mutating func append(_ data: Data) {
        buffer.append(data)
    }

    /// The next complete message, or nil if more bytes are needed. Throws on a frame that
    /// is empty, too large or malformed; the connection must then be closed.
    mutating func next() throws -> LANMessage? {
        while buffer.count >= 4 {
            let length = buffer.prefix(4).reduce(0) { $0 << 8 | Int($1) }
            guard length > 0, length <= LANCodec.maxFrame else { throw LANCodecError.badLength(length) }
            guard buffer.count >= 4 + length else { return nil }
            let body = Data(buffer.dropFirst(4).prefix(length))
            buffer = Data(buffer.dropFirst(4 + length))
            if let message = try LANCodec.decode(body: body) { return message }
        }
        return nil
    }
}

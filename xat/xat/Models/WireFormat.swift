import Foundation

/// The plaintext that travels inside the encryption.
struct AppPayload: Codable, Equatable {
    var type: String   // "hello" | "text"
    var text: String
    var ts: Double
}

/// The `c` string of a bulletin-board note: compact JSON, in the shape of the Python reference.
struct NoteContent: Codable, Equatable {
    var ciphertext: Data   // base64 in JSON
    var header: Data       // base64 in JSON

    /// Compact JSON with sorted keys.
    func encodedString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(self), as: UTF8.self)
    }

    init(ciphertext: Data, header: Data) {
        self.ciphertext = ciphertext
        self.header = header
    }

    init(string: String) throws {
        self = try JSONDecoder().decode(NoteContent.self, from: Data(string.utf8))
    }
}

/// Invites are exchanged as unpadded base64url text (and as a QR code of that text).
enum InviteCode {
    static func encode(_ invite: Data) -> String {
        invite.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ text: String) -> Data? {
        var base64 = text.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !base64.isEmpty else { return nil }
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}

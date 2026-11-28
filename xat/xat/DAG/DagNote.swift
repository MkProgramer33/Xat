import Foundation

/// One bulletin-board note, in the shape the Python node and the C core use.
nonisolated struct DagNote: Codable, Equatable, Sendable {
    var content: String
    var parents: [String]
    var nonce: Int64
    var timestamp: Int64
    /// The PBB address the note is posted to.
    var pubkey: String?

    private enum CodingKeys: String, CodingKey { case content, parents, nonce, timestamp, pubkey }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(content, forKey: .content)
        try container.encode(parents, forKey: .parents)
        try container.encode(nonce, forKey: .nonce)
        try container.encode(timestamp, forKey: .timestamp)
        // `encode`, not `encodeIfPresent`: the node requires the field, even when null.
        try container.encode(pubkey, forKey: .pubkey)
    }

    /// Upper bound of the bytes this note takes in a JSON message.
    var estimatedSize: Int {
        // Worst case, every byte of the content is escaped as \u00xx.
        let plain = content.utf8.allSatisfy { $0 >= 0x20 }
        return content.utf8.count * (plain ? 2 : 6) + parents.count * 70 + 256
    }
}

/// `{"notes":{hash:note}}`.
nonisolated struct NotesEnvelope: Codable, Sendable {
    var notes: [String: DagNote]
}

nonisolated enum NoteHash {
    /// 64 lowercase hex characters.
    static func isValid(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

nonisolated enum NoteBatch {
    static let maxNotes = 200
    static let maxBytes = 2 * 1024 * 1024

    /// Splits notes so that no message holds more than `maxNotes` of them or grows much
    /// beyond `maxBytes`. A single larger note travels alone.
    static func split(
        _ notes: [(hash: String, note: DagNote)], maxNotes: Int = maxNotes, maxBytes: Int = maxBytes
    ) -> [[(hash: String, note: DagNote)]] {
        var batches: [[(hash: String, note: DagNote)]] = []
        var batch: [(hash: String, note: DagNote)] = []
        var size = 0
        for entry in notes {
            let entrySize = entry.note.estimatedSize
            if !batch.isEmpty, batch.count == maxNotes || size + entrySize > maxBytes {
                batches.append(batch)
                batch = []
                size = 0
            }
            batch.append(entry)
            size += entrySize
        }
        if !batch.isEmpty { batches.append(batch) }
        return batches
    }
}

extension Array {
    nonisolated func chunked(_ size: Int) -> [[Element]] {
        stride(from: 0, to: count, by: size).map { Array(self[$0..<Swift.min($0 + size, count)]) }
    }
}

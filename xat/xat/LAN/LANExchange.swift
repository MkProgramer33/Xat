import Foundation

/// How two phones reconcile their boards, independent of the transport.
nonisolated enum LANExchange {
    static let hashesPerMessage = 5000

    struct Reply: Sendable {
        var messages: [LANMessage] = []
        /// Notes the peer sent that failed validation; don't ask it for them again.
        var refused: Set<String> = []
    }

    /// At least one message, even when empty: it also shows the connection is alive.
    static func inventory(_ hashes: [String]) -> [LANMessage] {
        hashes.isEmpty ? [.inv(hashes: [])] : hashes.chunked(hashesPerMessage).map { .inv(hashes: $0) }
    }

    static func noteMessages(_ notes: [(hash: String, note: DagNote)]) -> [LANMessage] {
        NoteBatch.split(notes).map { batch in
            .notes(Dictionary(batch.map { ($0.hash, $0.note) }, uniquingKeysWith: { first, _ in first }))
        }
    }

    /// Applies a message from `peer` to our board and returns what to send back.
    /// `hello` and `peers` are the connection's business and get no reply here.
    @concurrent
    static func reply(
        to message: LANMessage, from peer: String, dag: DagStore, refused: Set<String>
    ) async throws -> Reply {
        var reply = Reply()
        switch message {
        case .inv(let hashes):
            let valid = hashes.filter(NoteHash.isValid)
            await dag.markHeld(valid)
            let wanted = try await dag.missing(valid).filter { !refused.contains($0) }
            reply.messages = wanted.chunked(NoteBatch.maxNotes).map { .getNotes(hashes: $0) }

        case .getNotes(let hashes):
            let wanted = hashes.prefix(NoteBatch.maxNotes).filter(NoteHash.isValid)
            reply.messages = noteMessages(try await dag.notes(wanted))

        case .notes(let notes):
            let claimed = notes.keys.filter(NoteHash.isValid)
            try await dag.insert(notes: notes, origin: .lan(peer))
            let missing = Set(try await dag.missing(claimed))
            let present = claimed.filter { !missing.contains($0) }.sorted()
            await dag.markHeld(present)
            // The acknowledgement: the sender learns that a peer now holds its notes.
            if !present.isEmpty { reply.messages = [.inv(hashes: present)] }
            reply.refused = missing

        case .hello, .peers:
            break
        }
        return reply
    }
}

import Foundation

/// An encrypted message that is not yet on our board with the send committed.
/// A retry re-uses exactly these bytes: a duplicate note is harmless, whereas
/// encrypting again could desynchronise the two sides' address chains.
struct OutboundNote: Codable, Equatable {
    var header: Data
    var ciphertext: Data
    var address: Data
    var nextAddress: Data
}

struct ChatMessage: Codable, Identifiable, Equatable {
    enum Kind: String, Codable { case hello, text }
    /// `sending`: not yet on our board. `pending`: on our board, no other peer is known
    /// to have it. `sent`: at least one node or phone holds it. `failed`: it couldn't be
    /// put on our board.
    enum Delivery: String, Codable { case sending, pending, sent, failed }

    var id = UUID()
    var kind: Kind
    var text: String
    var date: Date
    /// `nil` for received messages.
    var delivery: Delivery?
    var outbound: OutboundNote?
    /// While pending: the mined note, kept until a peer holds it.
    var noteHash: String?
    var note: String?

    var isMine: Bool { delivery != nil }
    /// Not yet committed to the session's send chain.
    var isUnsent: Bool { delivery == .sending || delivery == .failed }
}

struct Conversation: Codable, Identifiable, Equatable {
    var id = UUID()
    var nickname: String
    /// True while the nickname is a placeholder that the contact's `hello` may replace.
    var usesDefaultNickname: Bool
    var createdAt = Date()
    var isInitiator: Bool
    var canSend: Bool
    /// Kept by the inviter only until the contact joins, so it can be shown again.
    var invite: Data?
    /// Output of `SecureSession.serialize()`.
    var session: Data
    var messages: [ChatMessage] = []

    var lastTextMessage: ChatMessage? { messages.last { $0.kind == .text } }
    var lastActivity: Date { messages.last?.date ?? createdAt }
}

import Foundation

/// An encrypted note that has been produced but not yet confirmed by the node.
/// A retry re-posts exactly these bytes: if the node had already stored the note,
/// the duplicate is harmless, whereas encrypting again could desynchronise the
/// two sides' address chains.
struct OutboundNote: Codable, Equatable {
    var header: Data
    var ciphertext: Data
    var address: Data
    var nextAddress: Data
}

struct ChatMessage: Codable, Identifiable, Equatable {
    enum Kind: String, Codable { case hello, text }
    enum Delivery: String, Codable { case sending, sent, failed }

    var id = UUID()
    var kind: Kind
    var text: String
    var date: Date
    /// `nil` for received messages.
    var delivery: Delivery?
    var outbound: OutboundNote?

    var isMine: Bool { delivery != nil }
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

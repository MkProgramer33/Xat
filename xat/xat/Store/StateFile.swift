import Foundation

/// All conversations (including session state) in one JSON file, so that a message and
/// the session state that produced it are always written atomically together.
/// On disk the file is encrypted by `SecureStore`.
struct StateFile {
    let directory: URL
    var secureStore: SecureStore = .shared

    static var applicationSupport: StateFile {
        StateFile(directory: URL.applicationSupportDirectory.appending(path: "xat", directoryHint: .isDirectory))
    }

    /// The name predates encryption; it is kept so that old files are found and migrated.
    private var url: URL { directory.appending(path: "conversations.json") }

    /// Returns an empty list if nothing was saved yet; throws if a saved file can't be read.
    /// An unencrypted file of an earlier version is encrypted in place before returning.
    func load() throws -> [Conversation] {
        guard let saved = try secureStore.read(url, as: .conversations) else { return [] }
        let conversations = try JSONDecoder().decode([Conversation].self, from: saved.data)
        // Only once it is known to be good: a file that can't be decoded is left as it is.
        if saved.isLegacyPlaintext { try secureStore.write(saved.data, to: url, as: .conversations) }
        return conversations
    }

    func save(_ conversations: [Conversation]) throws {
        try secureStore.write(JSONEncoder().encode(conversations), to: url, as: .conversations)
    }
}

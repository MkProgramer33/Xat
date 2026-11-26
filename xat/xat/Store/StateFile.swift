import Foundation

/// All conversations (including session state) in one JSON file, so that a message and
/// the session state that produced it are always written atomically together.
struct StateFile {
    let directory: URL

    static var applicationSupport: StateFile {
        StateFile(directory: URL.applicationSupportDirectory.appending(path: "xat", directoryHint: .isDirectory))
    }

    private var url: URL { directory.appending(path: "conversations.json") }

    /// Returns an empty list if nothing was saved yet; throws if a saved file can't be read.
    func load() throws -> [Conversation] {
        guard FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) else { return [] }
        return try JSONDecoder().decode([Conversation].self, from: Data(contentsOf: url))
    }

    func save(_ conversations: [Conversation]) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Restoring old ratchet state from a backup would be unsafe, so keep it out of backups.
        var folder = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)

        try JSONEncoder().encode(conversations)
            .write(to: url, options: [.atomic, .completeFileProtection])
    }
}

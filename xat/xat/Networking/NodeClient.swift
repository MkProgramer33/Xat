import Foundation

enum NodeError: LocalizedError {
    case invalidURL
    case badStatus(Int)

    var errorDescription: String? {
        switch self {
        case .invalidURL: "The node URL must look like https://host:port."
        case .badStatus(let code): "The node answered with HTTP \(code)."
        }
    }
}

/// HTTP client for one bulletin-board node.
final class NodeClient {
    let baseURL: URL
    private let session: URLSession

    init(baseURL: URL) {
        self.baseURL = baseURL
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 5
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(
            configuration: configuration,
            delegate: NodeTrustDelegate(trustedHost: baseURL.host() ?? ""),
            delegateQueue: nil
        )
    }

    /// Accepts only `https` URLs with a host.
    static func parse(_ text: String) -> URL? {
        guard let url = URL(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https",
              let host = url.host(), !host.isEmpty
        else { return nil }
        return url
    }

    /// Lets running requests finish, then releases the session and its delegate.
    func invalidate() {
        session.finishTasksAndInvalidate()
    }

    func addNote(to address: Data, content: NoteContent) async throws {
        var request = URLRequest(url: baseURL.appending(path: "addnote"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(
            AddNoteRequest(to: address.hexString, c: content.encodedString())
        )
        let (_, response) = try await session.data(for: request)
        try Self.requireOK(response)
    }

    func notes(to address: Data) async throws -> [String: BoardNote] {
        let url = baseURL.appending(path: "getnotesjson")
            .appending(queryItems: [URLQueryItem(name: "to", value: address.hexString)])
        let (data, response) = try await session.data(from: url)
        try Self.requireOK(response)
        return try JSONDecoder().decode(NotesResponse.self, from: data).notes
    }

    private static func requireOK(_ response: URLResponse) throws {
        let status = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard status == 200 else { throw NodeError.badStatus(status) }
    }
}

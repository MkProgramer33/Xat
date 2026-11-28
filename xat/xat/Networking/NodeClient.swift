import Foundation

nonisolated enum NodeError: LocalizedError {
    case invalidURL
    case badStatus(Int)

    var errorDescription: String? {
        switch self {
        case .invalidURL: "The node URL must look like https://host:port."
        case .badStatus(let code): "The node answered with HTTP \(code)."
        }
    }
}

/// Body of `POST /register`.
nonisolated struct Registration: Encodable, Equatable, Sendable {
    /// "ip:port" of our LAN listener, or "none".
    var addr: String
    var kind = "phone"
    var node_id: String
}

nonisolated struct PeerInfo: Codable, Hashable, Sendable {
    var addr: String
    var kind: String
    var node_id: String
}

/// Response of `/register` and `/peers`. Malformed entries are dropped.
nonisolated struct PeerList: Decodable, Sendable {
    var peers: [PeerInfo]

    private struct Lossy: Decodable {
        var peer: PeerInfo?
        init(from decoder: Decoder) throws { peer = try? PeerInfo(from: decoder) }
    }

    private enum CodingKeys: String, CodingKey { case peers }

    init(peers: [PeerInfo]) {
        self.peers = peers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        peers = try container.decode([Lossy].self, forKey: .peers).compactMap(\.peer)
    }
}

nonisolated struct PutResult: Decodable, Sendable {
    /// Hashes the node now holds (including ones it already had).
    var accepted: [String]
}

/// What a sync round needs from a node; tests replace it.
nonisolated protocol NodeTransport: Sendable {
    func register(_ registration: Registration) async throws -> PeerList
    func inventory() async throws -> [String]
    /// Raw `{"notes":{hash:note}}`; the C core validates it on insert.
    func notes(withHashes hashes: [String]) async throws -> Data
    func putNotes(_ notes: [DagNote]) async throws -> PutResult
}

/// HTTP client for one bulletin-board node (`E2EE/dag/`).
nonisolated final class NodeClient: NodeTransport {
    let baseURL: URL
    private let session: URLSession

    init(baseURL: URL) {
        self.baseURL = baseURL
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 15
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        // One delegate per node: the development trust override covers only its host.
        session = URLSession(
            configuration: configuration,
            delegate: NodeTrustDelegate(trustedHost: baseURL.host() ?? ""),
            delegateQueue: nil
        )
    }

    /// The session keeps its delegate alive until it is invalidated.
    deinit {
        session.finishTasksAndInvalidate()
    }

    func register(_ registration: Registration) async throws -> PeerList {
        try JSONDecoder().decode(PeerList.self, from: await post("register", registration))
    }

    func inventory() async throws -> [String] {
        let data = try await send(URLRequest(url: baseURL.appending(path: "inventory")))
        return try JSONDecoder().decode([String: [String]].self, from: data)["hashes"] ?? []
    }

    func notes(withHashes hashes: [String]) async throws -> Data {
        try await post("getnotesbyhash", ["hashes": hashes])
    }

    func putNotes(_ notes: [DagNote]) async throws -> PutResult {
        try JSONDecoder().decode(PutResult.self, from: await post("putnotes", ["notes": notes]))
    }

    private func post(_ path: String, _ body: some Encodable) async throws -> Data {
        var request = URLRequest(url: baseURL.appending(path: path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        return try await send(request)
    }

    private func send(_ request: URLRequest) async throws -> Data {
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard status == 200 else { throw NodeError.badStatus(status) }
        return data
    }
}

import Foundation

nonisolated enum NodeError: LocalizedError {
    case invalidURL
    case badStatus(Int)
    /// The pin typed by the user is not one.
    case invalidPin
    /// The user typed a pin other than the one this node is already held to.
    case alreadyPinned
    /// The node presented a key other than its pinned one (nil: of an unsupported type).
    case pinMismatch(presented: String?)
    /// First contact: `/identity` carries no usable pin.
    case noAdvertisedPin
    /// First contact: `/identity` advertises a key other than the one presented.
    case identityMismatch
    /// An answer arrived without the node's key having been checked.
    case unverifiedKey

    var errorDescription: String? {
        switch self {
        case .invalidURL: "The node URL must look like https://host:port."
        case .badStatus(let code): "The node answered with HTTP \(code)."
        case .invalidPin: "The pin must be the 44 characters the node prints as pin_sha256."
        case .alreadyPinned: "This node already has a different pin. Remove it first."
        case .pinMismatch: "The node presented a key that does not match its pin."
        case .noAdvertisedPin: "The node does not publish a key pin."
        case .identityMismatch: "The node's published pin is not the key it presented."
        case .unverifiedKey: "The node's key could not be checked."
        }
    }
}

/// Body of `POST /register`.
nonisolated struct Registration: Encodable, Equatable, Sendable {
    /// Where the phone could be reached: always "none", as it doesn't listen.
    var addr = "none"
    var kind = "phone"
    var node_id: String
}

nonisolated struct PeerInfo: Codable, Hashable, Sendable {
    var addr: String
    var kind: String
    var node_id: String
    /// Public-key pin of a `node` peer, if the sender has verified one (see `NodePinning`).
    var pin_sha256: String? = nil
}

/// Body of `GET /identity`.
nonisolated struct NodeIdentity: Decodable, Sendable {
    var pin_sha256: String?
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
    /// First contact with a node that has no pin yet: the pin to hold it to. nil if the
    /// transport has no server key to pin (in-memory test doubles).
    func firstContactPin() async throws -> String?
}

extension NodeTransport {
    func firstContactPin() async throws -> String? { nil }
}

/// HTTP client for one bulletin-board node (`E2EE/dag/`).
nonisolated final class NodeClient: NodeTransport {
    let baseURL: URL
    private let session: URLSession
    private let trust: NodeTrustDelegate

    /// `pin` is the only key accepted from the node; nil only for a first contact.
    init(baseURL: URL, pin: String?) {
        self.baseURL = baseURL
        trust = NodeTrustDelegate(host: baseURL.host() ?? "", pin: pin)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 15
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        // One session per node: its delegate holds that node's pin.
        session = URLSession(configuration: configuration, delegate: trust, delegateQueue: nil)
    }

    /// The session keeps its delegate alive until it is invalidated.
    deinit {
        session.finishTasksAndInvalidate()
    }

    /// Fetches `/identity` and checks the advertised pin against the key of this very
    /// connection. Only that check makes the pin worth storing.
    func firstContactPin() async throws -> String? {
        let data = try await send(URLRequest(url: baseURL.appending(path: "identity")))
        let identity = try JSONDecoder().decode(NodeIdentity.self, from: data)
        guard let advertised = identity.pin_sha256.flatMap(NodePinning.normalize) else {
            throw NodeError.noAdvertisedPin
        }
        guard let presented = trust.acceptedPin, NodePinning.matches(presented, advertised) else {
            throw NodeError.identityMismatch
        }
        return presented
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
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            // URLSession only says "cancelled" when the delegate refuses a key.
            if let rejection = trust.takeRejection() {
                throw NodeError.pinMismatch(presented: rejection.presented)
            }
            throw error
        }
        // Fail closed if a connection was ever made without asking the delegate.
        guard trust.acceptedPin != nil else { throw NodeError.unverifiedKey }
        let status = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard status == 200 else { throw NodeError.badStatus(status) }
        return data
    }
}

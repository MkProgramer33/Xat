import XCTest
@testable import xat

/// An in-memory node with the behaviour of `E2EE/dag/main.py`, backed by its own board.
actor MockNode: NodeTransport {
    let board = DagStore(directory: nil)
    private(set) var putSizes: [Int] = []
    private(set) var pullSizes: [Int] = []
    private(set) var registrations: [Registration] = []
    private var isDown = false
    private var refusesPuts = false
    private var peers: [PeerInfo] = []

    func setDown(_ down: Bool) { isDown = down }
    func setRefusesPuts(_ refuses: Bool) { refusesPuts = refuses }
    func setPeers(_ peers: [PeerInfo]) { self.peers = peers }

    private func requireUp() throws {
        if isDown { throw URLError(.cannotConnectToHost) }
    }

    func register(_ registration: Registration) async throws -> PeerList {
        try requireUp()
        registrations.append(registration)
        return PeerList(peers: peers)
    }

    func inventory() async throws -> [String] {
        try requireUp()
        return try await board.inventory()
    }

    func notes(withHashes hashes: [String]) async throws -> Data {
        try requireUp()
        pullSizes.append(hashes.count)
        let found = try await board.notes(hashes)
        return try JSONEncoder().encode(NotesEnvelope(
            notes: Dictionary(uniqueKeysWithValues: found.map { ($0.hash, $0.note) })
        ))
    }

    func putNotes(_ notes: [DagNote]) async throws -> PutResult {
        try requireUp()
        putSizes.append(notes.count)
        if refusesPuts { return PutResult(accepted: []) }
        var accepted: [String] = []
        for note in notes {
            let json = String(decoding: try JSONEncoder().encode(note), as: UTF8.self)
            if let hash = try? await board.insert(noteJSON: json, origin: .local) { accepted.append(hash) }
        }
        return PutResult(accepted: accepted)
    }
}

/// Difficulty 0 boards make bulk tests quick; every hash is a valid proof of work.
func quickBoard() -> DagStore { DagStore(directory: nil, difficulty: 0) }

let testAddress = String(repeating: "ab", count: 32)

extension DagStore {
    @discardableResult
    func addNotes(_ count: Int, prefix: String = "note") throws -> [String] {
        try (0..<count).map {
            try addLocal(content: "\(prefix) \($0)", pubkey: testAddress, timestamp: Int64($0)).hash
        }
    }
}

func temporaryDirectory(_ test: XCTestCase) -> URL {
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    test.addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
    return directory
}

@MainActor
func eventually(
    _ what: String, timeout: Duration = .seconds(10), file: StaticString = #filePath, line: UInt = #line,
    _ condition: () async throws -> Bool
) async throws {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
        if try await condition() { return }
        try await Task.sleep(for: .milliseconds(30))
    }
    XCTFail("timed out waiting for \(what)", file: file, line: line)
}

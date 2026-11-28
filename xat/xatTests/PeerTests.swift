import XCTest
@testable import xat

@MainActor
final class NodeDirectoryTests: XCTestCase {
    private let seed = NodeAddress.parse("https://localhost:18000")!
    private let remote = NodeAddress.parse("https://seed.example.org:8000")!

    func testAddresses() {
        XCTAssertEqual(NodeAddress.parse(" https://LocalHost:18000/ ")?.absoluteString, "https://localhost:18000")
        XCTAssertEqual(NodeAddress.parse("https://example.org")?.absoluteString, "https://example.org:443")
        for bad in ["http://a:1", "a:1", "https://", "https://a:1/path", "https://u@a:1", "https://a:0", "https://a:70000"] {
            XCTAssertNil(NodeAddress.parse(bad), bad)
        }
        let v6 = NodeAddress.url(fromPeerAddress: "[::1]:8000")!
        XCTAssertEqual(NodeAddress.hostPort(v6), "[::1]:8000")
        XCTAssertTrue(NodeAddress.isLoopback(v6))
        for bad in ["none", "host", "a/b:1", "evil.com:80/x", "user@host:1"] {
            XCTAssertNil(NodeAddress.url(fromPeerAddress: bad), bad)
        }
    }

    func testLearnsNodesAndFiltersLoopbackFromRemoteSources() {
        var directory = NodeDirectory(seeds: [seed])
        XCTAssertTrue(directory.learn(["localhost:18001", "localhost:18000"], from: seed))
        XCTAssertFalse(directory.learn(["localhost:18001"], from: seed), "nothing new")
        XCTAssertEqual(directory.records.count, 2)
        XCTAssertEqual(directory.learned.map(\.hostPort), ["localhost:18001"])

        XCTAssertFalse(directory.learn(["localhost:9", "127.0.0.1:9", "[::1]:9", "0.0.0.0:9", "bad"], from: remote))
        XCTAssertFalse(directory.learn(["localhost:9"], from: nil), "nor from a LAN phone")
        XCTAssertTrue(directory.learn(["other.example.org:8000"], from: nil))
    }

    func testBackoffGrowsAndIsCapped() {
        XCTAssertEqual((1...7).map { NodeDirectory.backoff(failures: $0) }, [2.5, 5, 10, 20, 30, 30, 30])
        XCTAssertEqual(NodeDirectory.backoff(failures: 10_000), 30)

        var directory = NodeDirectory(seeds: [seed])
        let id = seed.absoluteString
        let now = Date()
        XCTAssertEqual(directory.due(at: now).count, 1)
        directory.succeeded(id, at: now, registered: true)
        XCTAssertTrue(directory.records[id]!.isReachable)
        XCTAssertTrue(directory.due(at: now + 2).isEmpty)
        XCTAssertEqual(directory.due(at: now + 2.5).count, 1)

        directory.failed(id, error: "down", at: now)
        directory.failed(id, error: "down", at: now)
        XCTAssertFalse(directory.records[id]!.isReachable)
        XCTAssertNil(directory.records[id]!.lastRegistration, "register again when it returns")
        XCTAssertEqual(directory.records[id]!.lastSuccess, now)
        XCTAssertTrue(directory.due(at: now + 4.9).isEmpty)
        XCTAssertEqual(directory.due(at: now + 5).count, 1)
        // Hearing about a dead node again doesn't cut its backoff short.
        directory.learn([directory.records[id]!.hostPort], from: seed)
        XCTAssertTrue(directory.due(at: now + 1).isEmpty)
        directory.resetBackoff()
        XCTAssertEqual(directory.due(at: now).count, 1)
    }

    func testCapEvictsNeverReachedNodesFirstAndKeepsSeeds() {
        var directory = NodeDirectory(seeds: [seed])
        directory.learn(["good.example:1"], from: remote)
        directory.succeeded("https://good.example:1", at: Date(), registered: false)
        for round in 0..<3 {
            directory.learn((0..<60).map { "n\(round)-\($0).example:1" }, from: remote)
        }
        XCTAssertEqual(directory.learned.count, NodeDirectory.maxLearned)
        XCTAssertNotNil(directory.records["https://good.example:1"])
        XCTAssertNotNil(directory.records[seed.absoluteString])
    }

    func testSeedsAreEditedAndLearnedNodesPersist() throws {
        var directory = NodeDirectory(seeds: [seed])
        directory.learn(["localhost:18001"], from: seed)
        directory.failed("https://localhost:18001", error: "x", at: Date())
        let reached = Date(timeIntervalSince1970: 1_000)
        directory.succeeded(seed.absoluteString, at: reached, registered: true)
        let saved = try JSONDecoder().decode(
            [NodeRecord].self, from: JSONEncoder().encode(directory.sorted)
        )
        // A seed keeps its history across a relaunch.
        let same = NodeDirectory(seeds: [seed], history: saved)
        XCTAssertEqual(same.records[seed.absoluteString]?.lastSuccess, reached)
        XCTAssertEqual(same.records[seed.absoluteString]?.isSeed, true)
        XCTAssertNil(same.records[seed.absoluteString]?.lastRegistration)

        // A removed seed does not come back from the history.
        let restored = NodeDirectory(seeds: [remote], history: saved)
        XCTAssertEqual(restored.records.count, 2)
        XCTAssertEqual(restored.records["https://localhost:18001"]?.failures, 0)
        XCTAssertEqual(restored.records[remote.absoluteString]?.isSeed, true)

        var edited = restored
        edited.setSeeds([])
        XCTAssertEqual(edited.records.keys.sorted(), ["https://localhost:18001"])
        edited.forget("https://localhost:18001")
        XCTAssertTrue(edited.records.isEmpty)
    }
}

@MainActor
final class PeerManagerTests: XCTestCase {
    private func makeDefaults() throws -> UserDefaults {
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    func testDefaultSeedAndMigrationOfTheOldNodeURL() throws {
        let fresh = PeerManager(dag: quickBoard(), defaults: try makeDefaults(), enableLAN: false)
        XCTAssertEqual(fresh.seeds.map(\.id), ["https://localhost:18000"])

        let defaults = try makeDefaults()
        defaults.set("https://192.168.1.20:8000", forKey: "nodeURL")
        let migrated = PeerManager(dag: quickBoard(), defaults: defaults, enableLAN: false)
        XCTAssertEqual(migrated.seeds.map(\.id), ["https://192.168.1.20:8000"])
        XCTAssertNil(defaults.string(forKey: "nodeURL"))
        XCTAssertEqual(
            PeerManager(dag: quickBoard(), defaults: defaults, enableLAN: false).nodeID, migrated.nodeID
        )
        XCTAssertThrowsError(try migrated.addSeed("http://nope:1"))
    }

    /// Learns a second node from the seed, and keeps working when the seed dies.
    func testSurvivesTheDeathOfTheSeed() async throws {
        let seed = MockNode()
        let other = MockNode()
        await seed.setPeers([PeerInfo(addr: "localhost:18001", kind: "node", node_id: "n1")])
        let defaults = try makeDefaults()
        let board = DagStore(directory: nil)
        let transports: (URL) -> any NodeTransport = { $0.port == 18000 ? seed : other }
        let peers = PeerManager(dag: board, defaults: defaults, enableLAN: false, makeTransport: transports)
        peers.start()
        try await eventually("both nodes") { peers.reachableNodes == 2 }
        let registrations = await seed.registrations
        XCTAssertEqual(registrations.first, Registration(addr: "none", node_id: peers.nodeID))

        await seed.setDown(true)
        let note = try await board.addLocal(content: "after the seed died", pubkey: testAddress, timestamp: 1)
        try await eventually("the note on the other node") {
            try await other.board.inventory().contains(note.hash)
        }
        try await eventually("the seed marked unreachable") { peers.reachableNodes == 1 }
        peers.stop()

        // A relaunch remembers the learned node.
        let relaunched = PeerManager(dag: board, defaults: defaults, enableLAN: false, makeTransport: transports)
        XCTAssertEqual(relaunched.directory.learned.map(\.hostPort), ["localhost:18001"])
        XCTAssertNotNil(relaunched.seeds.first?.lastSuccess)
    }
}

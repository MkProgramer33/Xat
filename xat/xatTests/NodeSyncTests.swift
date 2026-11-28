import XCTest
@testable import xat

@MainActor
final class NodeSyncTests: XCTestCase {
    private let a = String(repeating: "a", count: 64)
    private let b = String(repeating: "b", count: 64)
    private let c = String(repeating: "c", count: 64)
    private let d = String(repeating: "d", count: 64)

    func testPlanDiffsInventories() {
        var state = NodeSync.State()
        let plan = NodeSync.plan(local: [a, b], remote: [b, c, c, "junk", d.uppercased()], state: state)
        XCTAssertEqual(plan, NodeSync.Plan(held: [b], push: [a], pull: [c]))
        state.refusedByNode = [a]
        state.invalidFromNode = [c]
        XCTAssertEqual(
            NodeSync.plan(local: [a, b], remote: [b, c], state: state),
            NodeSync.Plan(held: [b], push: [], pull: [])
        )
    }

    func testRoundPushesAndPullsInBoundedBatches() async throws {
        let node = MockNode()
        // The mock node validates with the real difficulty, so its side stays small here.
        let phone = DagStore(directory: nil)
        let ours = try await phone.addNotes(3, prefix: "phone")
        let theirs = try await node.board.addNotes(2, prefix: "node")

        let outcome = try await NodeSync.round(node: "n", transport: node, dag: phone, state: .init())
        XCTAssertEqual(outcome.pushed, 3)
        XCTAssertEqual(outcome.pulled, 2)
        let phoneInventory = try await phone.inventory()
        let nodeInventory = try await node.board.inventory()
        XCTAssertEqual(Set(phoneInventory), Set(ours + theirs))
        XCTAssertEqual(Set(nodeInventory), Set(ours + theirs))
        let held = await phone.held(among: Set(ours + theirs))
        XCTAssertEqual(held, Set(ours + theirs))

        let idle = try await NodeSync.round(node: "n", transport: node, dag: phone, state: outcome.state)
        XCTAssertEqual(idle.pushed + idle.pulled, 0)
        let puts = await node.putSizes
        let pulls = await node.pullSizes
        XCTAssertEqual(puts, [3])
        XCTAssertEqual(pulls, [2])
    }

    func testLargeSetsAreSplit() async throws {
        let node = MockNode()
        let phone = quickBoard()
        try await phone.addNotes(450)
        _ = try await NodeSync.round(node: "n", transport: node, dag: phone, state: .init())
        let puts = await node.putSizes
        XCTAssertEqual(puts, [200, 200, 50])

        let full = MockNode()
        try await full.board.addNotes(120)
        let fresh = DagStore(directory: nil)
        _ = try await NodeSync.round(node: "n", transport: full, dag: fresh, state: .init())
        let pulls = await full.pullSizes
        XCTAssertEqual(pulls, [50, 50, 20])
        let count = try await fresh.count()
        XCTAssertEqual(count, 120)
    }

    func testRefusedNotesAreNotPushedAgain() async throws {
        let node = MockNode()
        await node.setRefusesPuts(true)
        let phone = quickBoard()
        let hashes = try await phone.addNotes(2)
        let first = try await NodeSync.round(node: "n", transport: node, dag: phone, state: .init())
        XCTAssertEqual(first.state.refusedByNode, Set(hashes))
        let held = await phone.held(among: Set(hashes))
        XCTAssertTrue(held.isEmpty)
        _ = try await NodeSync.round(node: "n", transport: node, dag: phone, state: first.state)
        let puts = await node.putSizes
        XCTAssertEqual(puts, [2])
    }

    func testInvalidNotesFromANodeAreAskedForOnce() async throws {
        // The node's board accepts notes without proof of work; ours must not.
        let node = LyingNode()
        let phone = DagStore(directory: nil)
        let first = try await NodeSync.round(node: "n", transport: node, dag: phone, state: .init())
        XCTAssertEqual(first.state.invalidFromNode, [LyingNode.hash])
        let count = try await phone.count()
        XCTAssertEqual(count, 0)
        _ = try await NodeSync.round(node: "n", transport: node, dag: phone, state: first.state)
        let pulls = await node.pulls
        XCTAssertEqual(pulls, 1)
    }

    func testDeadNodeThrows() async throws {
        let node = MockNode()
        await node.setDown(true)
        do {
            _ = try await NodeSync.round(node: "n", transport: node, dag: quickBoard(), state: .init())
            XCTFail("no error")
        } catch {}
    }

    func testBatchesRespectTheByteLimit() {
        let big = DagNote(content: String(repeating: "x", count: 60_000), parents: [], nonce: 0, timestamp: 0)
        let notes = (0..<50).map { (hash: "\($0)", note: big) }
        let batches = NoteBatch.split(notes)
        XCTAssertGreaterThan(batches.count, 1)
        XCTAssertEqual(batches.flatMap { $0 }.count, 50)
        for batch in batches {
            XCTAssertLessThanOrEqual(batch.reduce(0) { $0 + $1.note.estimatedSize }, NoteBatch.maxBytes)
        }
        XCTAssertEqual(NoteBatch.split(notes, maxBytes: 10).map(\.count), Array(repeating: 1, count: 50))
    }
}

private actor LyingNode: NodeTransport {
    static let hash = String(repeating: "f", count: 64)
    private(set) var pulls = 0

    func register(_ registration: Registration) async throws -> PeerList { PeerList(peers: []) }
    func inventory() async throws -> [String] { [Self.hash] }
    func notes(withHashes hashes: [String]) async throws -> Data {
        pulls += 1
        return Data(#"{"notes":{"\#(Self.hash)":{"content":"x","parents":[],"nonce":0,"timestamp":1,"pubkey":null}}}"#.utf8)
    }
    func putNotes(_ notes: [DagNote]) async throws -> PutResult { PutResult(accepted: []) }
}

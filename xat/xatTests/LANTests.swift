import XCTest
@testable import xat

@MainActor
final class LANCodecTests: XCTestCase {
    private let noteHash = String(repeating: "a", count: 64)

    private var samples: [LANMessage] {
        [
            .hello(nodeID: "node-1"),
            .inv(hashes: []),
            .inv(hashes: [noteHash]),
            .getNotes(hashes: [noteHash, noteHash]),
            .notes([noteHash: DagNote(content: "ñ \" \n 🕯️", parents: [noteHash], nonce: .max, timestamp: 5, pubkey: nil)]),
            .peers(nodes: ["localhost:18000", "[::1]:1"]),
        ]
    }

    func testRoundTripInOnePiece() throws {
        var decoder = LANFrameDecoder()
        decoder.append(try samples.reduce(into: Data()) { $0.append(try LANCodec.encode($1)) })
        for expected in samples { XCTAssertEqual(try decoder.next(), expected) }
        XCTAssertNil(try decoder.next())
    }

    func testRoundTripByteByByte() throws {
        var decoder = LANFrameDecoder()
        var received: [LANMessage] = []
        for byte in try samples.reduce(into: Data(), { $0.append(try LANCodec.encode($1)) }) {
            decoder.append(Data([byte]))
            while let message = try decoder.next() { received.append(message) }
        }
        XCTAssertEqual(received, samples)
    }

    func testWireShape() throws {
        let frame = try LANCodec.encode(.hello(nodeID: "x"))
        XCTAssertEqual(frame.prefix(4).reduce(0) { $0 << 8 | Int($1) }, frame.count - 4)
        let object = try JSONSerialization.jsonObject(with: frame.dropFirst(4)) as? [String: String]
        XCTAssertEqual(object, ["type": "hello", "node_id": "x"])
    }

    private func frame(_ body: String) -> Data {
        var data = withUnsafeBytes(of: UInt32(body.utf8.count).bigEndian) { Data($0) }
        data.append(Data(body.utf8))
        return data
    }

    func testUnknownTypesAreSkipped() throws {
        var decoder = LANFrameDecoder()
        decoder.append(frame(#"{"type":"future","x":1}"#) + frame(#"{"type":"hello","node_id":"y"}"#))
        XCTAssertEqual(try decoder.next(), .hello(nodeID: "y"))
    }

    func testBadFramesThrow() {
        let bad: [Data] = [
            Data([0, 0, 0, 0]),
            Data([0xFF, 0xFF, 0xFF, 0xFF]),
            withUnsafeBytes(of: UInt32(LANCodec.maxFrame + 1).bigEndian) { Data($0) },
            frame("not json"),
            frame(#"{"type":"inv"}"#),
            frame(#"{"type":"notes","notes":[1]}"#),
        ]
        for data in bad {
            var decoder = LANFrameDecoder()
            decoder.append(data)
            XCTAssertThrowsError(try decoder.next(), "\(data.count) bytes")
        }
    }

    func testOversizedMessageIsNotEncoded() {
        let huge = String(repeating: "x", count: LANCodec.maxFrame)
        XCTAssertThrowsError(try LANCodec.encode(.hello(nodeID: huge)))
    }

    func testLocalTargetsMustBeOnOurSubnet() {
        let wifi = LocalAddress.Interface(name: "en0", address: LocalAddress.parse("192.168.1.10")!, mask: 0xFFFF_FF00)
        XCTAssertEqual(LocalAddress.preferred([wifi]), "192.168.1.10")
        XCTAssertEqual(LocalAddress.localTarget("192.168.1.30:5000", interfaces: [wifi])?.port, 5000)
        for bad in ["192.168.2.30:5000", "8.8.8.8:53", "127.0.0.1:1", "192.168.1.30:0", "none", "host:1"] {
            XCTAssertNil(LocalAddress.localTarget(bad, interfaces: [wifi]), bad)
        }
    }
}

@MainActor
final class LANExchangeTests: XCTestCase {
    /// Delivers messages between two boards, through the codec, until both are quiet.
    private func converse(_ opening: [LANMessage], from a: DagStore, to b: DagStore) async throws -> Int {
        var queue = opening.map { (message: $0, receiver: b, sender: a) }
        var delivered = 0
        var decoder = LANFrameDecoder()
        while !queue.isEmpty {
            let next = queue.removeFirst()
            decoder.append(try LANCodec.encode(next.message))
            let message = try XCTUnwrap(decoder.next())
            delivered += 1
            XCTAssertLessThan(delivered, 100, "the exchange must end")
            if delivered >= 100 { break }
            let reply = try await LANExchange.reply(to: message, from: "peer", dag: next.receiver, refused: [])
            queue += reply.messages.map { (message: $0, receiver: next.sender, sender: next.receiver) }
        }
        return delivered
    }

    func testBoardsConvergeFromInventories() async throws {
        let a = quickBoard()
        let b = quickBoard()
        let ours = try await a.addNotes(450, prefix: "a")
        let theirs = try await b.addNotes(3, prefix: "b")
        let inventoryA = try await a.inventory()
        let inventoryB = try await b.inventory()
        _ = try await converse(LANExchange.inventory(inventoryA), from: a, to: b)
        _ = try await converse(LANExchange.inventory(inventoryB), from: b, to: a)

        let finalA = try await a.inventory()
        let finalB = try await b.inventory()
        XCTAssertEqual(Set(finalA), Set(ours + theirs))
        XCTAssertEqual(Set(finalB), Set(ours + theirs))
        // Both learned that the other holds their notes.
        let heldA = await a.held(among: Set(ours))
        let heldB = await b.held(among: Set(theirs))
        XCTAssertEqual(heldA.count, ours.count)
        XCTAssertEqual(heldB.count, theirs.count)
    }

    func testPushedNoteIsAcknowledged() async throws {
        let a = quickBoard()
        let b = quickBoard()
        let hashes = try await a.addNotes(1)
        let notes = try await a.notes(hashes)
        _ = try await converse(LANExchange.noteMessages(notes), from: a, to: b)
        let held = await a.held(among: Set(hashes))
        XCTAssertEqual(held, Set(hashes))
    }

    func testInvalidNotesAreRefused() async throws {
        let board = DagStore(directory: nil)
        let hash = String(repeating: "f", count: 64)
        let note = DagNote(content: "x", parents: [], nonce: 0, timestamp: 0)
        let reply = try await LANExchange.reply(to: .notes([hash: note]), from: "p", dag: board, refused: [])
        XCTAssertEqual(reply.refused, [hash])
        XCTAssertTrue(reply.messages.isEmpty)
        let again = try await LANExchange.reply(
            to: .inv(hashes: [hash, "junk"]), from: "p", dag: board, refused: reply.refused
        )
        XCTAssertTrue(again.messages.isEmpty)
    }

    /// Two real services find each other with Bonjour (or loopback) and gossip.
    func testTwoServicesExchangeNotesOverTheNetwork() async throws {
        let a = quickBoard()
        let b = quickBoard()
        let old = try await a.addNotes(1, prefix: "before")
        let first = LANService(nodeID: "test-a-\(UUID().uuidString.prefix(8))", dag: a)
        let second = LANService(nodeID: "test-b-\(UUID().uuidString.prefix(8))", dag: b)
        await first.start()
        await second.start()
        // The app under test may run its own service, and other devices may be around.
        try await eventually("the first exchange", timeout: .seconds(30)) {
            try await b.missing(old).isEmpty
        }
        let new = try await b.addNotes(1, prefix: "after")
        try await eventually("the pushed note and its acknowledgement", timeout: .seconds(20)) {
            let arrived = try await a.missing(new).isEmpty
            let held = await b.held(among: Set(new))
            return arrived && held == Set(new)
        }
        // Stopped when the app leaves the foreground, started again when it returns.
        await second.stop()
        let meanwhile = try await a.addNotes(1, prefix: "while stopped")
        await second.start()
        try await eventually("the exchange after a restart", timeout: .seconds(30)) {
            try await b.missing(meanwhile).isEmpty
        }
        await first.stop()
        await second.stop()
    }
}

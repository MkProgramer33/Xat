import XCTest
@testable import xat

@MainActor
final class DagStoreTests: XCTestCase {
    func testAddLocalMinesAndStoresANote() async throws {
        let board = DagStore(directory: nil)
        let content = #"{"ciphertext":"AA==","header":"AQ=="}"#
        let first = try await board.addLocal(content: content, pubkey: testAddress, timestamp: 100)
        XCTAssertTrue(first.hash.hasPrefix("000"), "same difficulty as the Python node")
        let second = try await board.addLocal(content: "two", pubkey: testAddress, timestamp: 101)

        let count = try await board.count()
        let inventory = try await board.inventory()
        XCTAssertEqual(count, 2)
        XCTAssertEqual(inventory, [first.hash, second.hash])
        let stored = try await board.notes(to: testAddress)
        XCTAssertEqual(stored.map(\.hash), [first.hash, second.hash])
        XCTAssertEqual(stored[0].note.content, content)
        XCTAssertEqual(stored[1].note.parents, [first.hash])
        let elsewhere = try await board.notes(to: String(repeating: "cd", count: 32))
        XCTAssertTrue(elsewhere.isEmpty)

        // The mined JSON is accepted by another board under the same hash.
        let other = DagStore(directory: nil)
        let hash = try await other.insert(noteJSON: first.json, origin: .node("x"))
        XCTAssertEqual(hash, first.hash)
    }

    func testBadLocalNotesThrow() async throws {
        let board = quickBoard()
        for (content, address) in [("a\u{0}b", testAddress), ("a", "short"), ("a", testAddress.uppercased())] {
            do {
                _ = try await board.addLocal(content: content, pubkey: address, timestamp: 1)
                XCTFail("accepted \(content) \(address)")
            } catch {}
        }
        let count = try await board.count()
        XCTAssertEqual(count, 0)
    }

    /// The encoding the app sends to peers survives the C core's hash check.
    func testNotesSurviveSwiftEncoding() async throws {
        let source = DagStore(directory: nil)
        let contents = ["plain / slash", "quotes \" and \\", "line\nbreak\ttab\u{1}\u{1F}\u{7F}", "ñ 🕯️ \u{2028}", ""]
        for content in contents {
            _ = try await source.addLocal(content: content, pubkey: testAddress, timestamp: 9_007_199_254_740_993)
        }
        let inventory = try await source.inventory()
        let notes = try await source.notes(inventory)
        let target = DagStore(directory: nil)
        let new = try await target.insert(
            notes: Dictionary(uniqueKeysWithValues: notes.map { ($0.hash, $0.note) }), origin: .lan("p")
        )
        XCTAssertEqual(Set(new), Set(inventory))
    }

    func testNullPubkeyIsEncodedExplicitly() throws {
        let note = DagNote(content: "x", parents: [], nonce: 1, timestamp: 2, pubkey: nil)
        let json = String(decoding: try JSONEncoder().encode(note), as: UTF8.self)
        XCTAssertTrue(json.contains(#""pubkey":null"#), json)
    }

    func testInsertSkipsInvalidNotesAndReportsOnlyNewOnes() async throws {
        let source = DagStore(directory: nil)
        let hashes = try await source.addNotes(3)
        let notes = try await source.notes(hashes)
        var batch = Dictionary(uniqueKeysWithValues: notes.map { ($0.hash, $0.note) })
        var forged = batch[hashes[2]]!
        forged.content = "forged"
        batch[hashes[2]] = forged

        let target = DagStore(directory: nil)
        let new = try await target.insert(notes: batch, origin: .node("n"))
        XCTAssertEqual(Set(new), Set(hashes.prefix(2)))
        let again = try await target.insert(notes: batch, origin: .node("n"))
        XCTAssertTrue(again.isEmpty)
        let missing = try await target.missing(hashes + hashes)
        XCTAssertEqual(missing, [hashes[2]])
        do {
            _ = try await target.insert(notesJSON: Data("not json".utf8), origin: .node("n"))
            XCTFail("accepted garbage")
        } catch {}
    }

    func testObserversHearAboutNewAndHeldNotes() async throws {
        let board = quickBoard()
        var events = await board.events().makeAsyncIterator()
        let note = try await board.addLocal(content: "a", pubkey: testAddress, timestamp: 1)
        let inserted = await events.next()
        XCTAssertEqual(inserted, .inserted([note.hash], origin: .local))

        await board.markHeld([String(repeating: "0", count: 64)])   // unknown: ignored
        await board.markHeld([note.hash])
        await board.markHeld([note.hash])                            // not repeated
        let held = await events.next()
        XCTAssertEqual(held, .held([note.hash]))
        let among = await board.held(among: [note.hash, "x"])
        XCTAssertEqual(among, [note.hash])

        try await board.insert(noteJSON: note.json, origin: .node("n"))   // known: silent
        let second = try await board.addLocal(content: "b", pubkey: testAddress, timestamp: 2)
        let next = await events.next()
        XCTAssertEqual(next, .inserted([second.hash], origin: .local))
    }

    func testPersistsAcrossInstances() async throws {
        let directory = temporaryDirectory(self)
        let board = DagStore(directory: directory, saveDelay: .milliseconds(20))
        let hashes = try await board.addNotes(5)
        let file = directory.appending(path: "dag.json")
        try await eventually("the debounced write") {
            FileManager.default.fileExists(atPath: file.path(percentEncoded: false))
        }
        let reloaded = DagStore(directory: directory)
        let inventory = try await reloaded.inventory()
        XCTAssertEqual(inventory, hashes)

        // `flush` writes at once, without waiting for the delay.
        let slow = DagStore(directory: directory, saveDelay: .seconds(3600))
        let extra = try await slow.addLocal(content: "late", pubkey: testAddress, timestamp: 9)
        await slow.flush()
        let after = try await DagStore(directory: directory).inventory()
        XCTAssertEqual(after, hashes + [extra.hash])
    }

    func testCorruptFileIsMovedAside() async throws {
        let directory = temporaryDirectory(self)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appending(path: "dag.json")
        try Data("{broken".utf8).write(to: file)
        let board = DagStore(directory: directory)
        let count = try await board.count()
        XCTAssertEqual(count, 0)
        XCTAssertEqual(
            try Data(contentsOf: file.appendingPathExtension("corrupt")), Data("{broken".utf8)
        )
    }

    /// A file that exists but can't be read must never be replaced by an empty board.
    func testUnreadableFileIsLeftAlone() async throws {
        let directory = temporaryDirectory(self)
        // A directory in the file's place makes reading fail without touching permissions.
        let file = directory.appending(path: "dag.json")
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: true)
        let board = DagStore(directory: directory)
        do {
            _ = try await board.addLocal(content: "a", pubkey: testAddress, timestamp: 1)
            XCTFail("used a board that couldn't be loaded")
        } catch {}
        await board.flush()
        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path(percentEncoded: false), isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
    }
}

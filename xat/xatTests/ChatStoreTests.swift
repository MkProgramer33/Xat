import XCTest
@testable import xat

/// Two phones, each with its own board, that only meet through a node.
@MainActor
final class ChatStoreTests: XCTestCase {
    private let factory = CSecureSessionFactory()

    private struct Phone {
        let board: DagStore
        let file: StateFile
        let defaults: UserDefaults
        var store: ChatStore
        var state = NodeSync.State()
    }

    private func makePhone(board: DagStore = DagStore(directory: nil)) throws -> Phone {
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let file = StateFile(directory: temporaryDirectory(self))
        let store = ChatStore(
            factory: factory, file: file, defaults: defaults, dag: board, recheckInterval: .milliseconds(100)
        )
        addTeardownBlock { @MainActor in store.deactivate() }
        return Phone(board: board, file: file, defaults: defaults, store: store)
    }

    private func relaunch(_ phone: inout Phone, board: DagStore) {
        phone.store.deactivate()
        phone.store = ChatStore(
            factory: factory, file: phone.file, defaults: phone.defaults, dag: board,
            recheckInterval: .milliseconds(100)
        )
    }

    private func sync(_ phone: inout Phone, with node: MockNode) async throws {
        phone.state = try await NodeSync.round(
            node: "n", transport: node, dag: phone.board, state: phone.state
        ).state
    }

    private func messages(_ phone: Phone, _ id: Conversation.ID) -> [ChatMessage] {
        phone.store.conversation(id)?.messages ?? []
    }

    func testPairAndExchangeThroughANode() async throws {
        let node = MockNode()
        var inviter = try makePhone()
        var joiner = try makePhone()
        inviter.store.activate()
        joiner.store.activate()
        let a = try inviter.store.createInvite(nickname: "Bruno")
        let invite = try XCTUnwrap(inviter.store.conversation(a)?.invite)
        let b = try joiner.store.join(inviteText: InviteCode.encode(invite), nickname: "Alice")

        // On the joiner's board, but nobody else has it yet.
        try await eventually("a pending hello") { self.messages(joiner, b).first?.delivery == .pending }
        XCTAssertNil(messages(joiner, b).first?.outbound, "committed")
        XCTAssertNotNil(messages(joiner, b).first?.note)

        try await sync(&joiner, with: node)
        try await eventually("a sent hello") { self.messages(joiner, b).first?.delivery == .sent }
        XCTAssertNil(messages(joiner, b).first?.note)
        try await sync(&inviter, with: node)
        try await eventually("the session") { inviter.store.conversation(a)?.canSend == true }
        XCTAssertNil(inviter.store.conversation(a)?.invite)

        // Several sends without any network: each is committed and stays pending.
        for index in 0..<3 { inviter.store.send("A\(index)", in: a) }
        try await eventually("pending sends") {
            self.messages(inviter, a).filter { $0.delivery == .pending }.count == 3
        }
        try await sync(&inviter, with: node)
        try await sync(&joiner, with: node)
        try await eventually("three messages in order") {
            self.messages(joiner, b).filter { !$0.isMine }.map(\.text) == ["A0", "A1", "A2"]
        }
        try await eventually("sent") { self.messages(inviter, a).filter(\.isMine).allSatisfy { $0.delivery == .sent } }

        joiner.store.send("B0", in: b)
        try await eventually("B0 pending") { self.messages(joiner, b).last?.delivery == .pending }
        try await sync(&joiner, with: node)
        try await sync(&inviter, with: node)
        try await eventually("B0 received") { self.messages(inviter, a).last?.text == "B0" }
    }

    /// A message no peer has stays pending across relaunches, as the same note, even if
    /// the board was lost before it was saved.
    func testPendingMessageSurvivesRelaunchAndLostBoard() async throws {
        var phone = try makePhone()
        phone.store.activate()
        let (invite, _) = try factory.createInvite()
        let id = try phone.store.join(inviteText: InviteCode.encode(invite), nickname: "Bruno")
        try await eventually("pending") { self.messages(phone, id).first?.delivery == .pending }
        let saved = try XCTUnwrap(phone.file.load().first)
        let message = try XCTUnwrap(saved.messages.first)
        let hash = try XCTUnwrap(message.noteHash)
        let notes = try await phone.board.notes([hash])
        let content = try NoteContent(string: try XCTUnwrap(notes.first).note.content)
        XCTAssertFalse(content.ciphertext.isEmpty)

        let empty = DagStore(directory: nil)
        relaunch(&phone, board: empty)
        phone.store.activate()
        try await eventually("the note back on the board") { try await empty.inventory() == [hash] }
        XCTAssertEqual(messages(phone, id).first?.delivery, .pending)
        XCTAssertEqual(try phone.file.load().first?.session, saved.session, "nothing was encrypted again")

        await empty.markHeld([hash])
        try await eventually("sent") { self.messages(phone, id).first?.delivery == .sent }
    }

    /// State written by the previous version: a send that failed to reach its node.
    func testMigratesAFailedSendOfTheOldVersion() async throws {
        var phone = try makePhone()
        let (invite, inviter) = try factory.createInvite()
        let session = try factory.acceptInvite(invite)
        let payload = AppPayload(type: "hello", text: "", ts: 1)
        let encrypted = try session.encrypt(JSONEncoder().encode(payload))
        let outbound = OutboundNote(
            header: encrypted.header, ciphertext: encrypted.ciphertext,
            address: encrypted.address, nextAddress: encrypted.nextAddress
        )
        try phone.file.save([Conversation(
            nickname: "Bruno", usesDefaultNickname: false, isInitiator: true, canSend: true,
            session: try session.serialize(),
            messages: [ChatMessage(kind: .hello, text: "", date: Date(), delivery: .failed, outbound: outbound)]
        )])

        let board = DagStore(directory: nil)
        relaunch(&phone, board: board)
        let id = try XCTUnwrap(phone.store.conversations.first?.id)
        phone.store.activate()
        try await eventually("pending") { self.messages(phone, id).first?.delivery == .pending }
        let posted = try await board.notes(to: outbound.address.hexString)
        XCTAssertEqual(posted.count, 1)
        let content = try NoteContent(string: posted[0].note.content)
        XCTAssertEqual(content, NoteContent(ciphertext: outbound.ciphertext, header: outbound.header))
        let plaintext = try inviter.decrypt(header: content.header, ciphertext: content.ciphertext)
        XCTAssertEqual(try JSONDecoder().decode(AppPayload.self, from: plaintext), payload)
    }

    /// A board that can't be used leaves the message failed, with the ciphertext kept.
    func testBoardFailureLeavesTheMessageForRetry() async throws {
        let directory = temporaryDirectory(self)
        let blocker = directory.appending(path: "dag.json")
        try FileManager.default.createDirectory(at: blocker, withIntermediateDirectories: true)
        let phone = try makePhone(board: DagStore(directory: directory))
        phone.store.activate()
        let (invite, _) = try factory.createInvite()
        let id = try phone.store.join(inviteText: InviteCode.encode(invite), nickname: "Bruno")
        try await eventually("failure") { self.messages(phone, id).first?.delivery == .failed }
        let outbound = try XCTUnwrap(messages(phone, id).first?.outbound)
        XCTAssertNotNil(phone.store.boardError)

        try FileManager.default.removeItem(at: blocker)
        phone.store.retry(id)
        try await eventually("pending") { self.messages(phone, id).first?.delivery == .pending }
        let posted = try await phone.board.notes(to: outbound.address.hexString)
        XCTAssertEqual(
            try NoteContent(string: try XCTUnwrap(posted.first).note.content).ciphertext, outbound.ciphertext
        )
    }
}

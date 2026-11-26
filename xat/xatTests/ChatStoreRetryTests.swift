import XCTest
@testable import xat

@MainActor
final class ChatStoreRetryTests: XCTestCase {
    /// A send that never reaches the node keeps one note, byte for byte, across relaunches.
    func testFailedSendIsPersistedAndNotEncryptedAgain() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let suite = "xatTests-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defaults.set("https://127.0.0.1:1", forKey: "nodeURL")   // nothing listens there
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
            UserDefaults.standard.removePersistentDomain(forName: suite)
        }
        let file = StateFile(directory: directory)
        let factory = CSecureSessionFactory()
        let (invite, _) = try factory.createInvite()

        let store = ChatStore(factory: factory, file: file, defaults: defaults)
        let id = try store.join(inviteText: InviteCode.encode(invite), nickname: "Bruno")
        try await waitForFailure(store, id)

        let saved = try XCTUnwrap(file.load().first)
        let pending = try XCTUnwrap(saved.messages.first?.outbound)
        let session = try factory.restore(saved.session)
        XCTAssertEqual(session.sendAddress, pending.address, "not committed before a 200")
        XCTAssertNotEqual(pending.address, pending.nextAddress)

        let relaunched = ChatStore(factory: factory, file: file, defaults: defaults)
        XCTAssertTrue(relaunched.hasSession(id))
        relaunched.retry(id)
        try await waitForFailure(relaunched, id)

        let retried = try XCTUnwrap(file.load().first)
        XCTAssertEqual(retried.messages.first?.outbound, pending)
        XCTAssertEqual(retried.session, saved.session)
    }

    private func waitForFailure(_ store: ChatStore, _ id: Conversation.ID) async throws {
        for _ in 0..<200 {
            if store.conversation(id)?.messages.first?.delivery == .failed { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTFail("the send did not fail in time")
    }
}

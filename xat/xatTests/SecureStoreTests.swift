import CryptoKit
import XCTest
@testable import xat

/// A vault in memory: a store with its own one has its own key and migration marks.
nonisolated final class MemoryVault: SecureVault, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var failure: SecureStoreError?

    /// Makes every call fail, like the Keychain of a locked device.
    func fail(with failure: SecureStoreError?) { lock.withLock { self.failure = failure } }

    var names: Set<String> { lock.withLock { Set(items.keys) } }

    func data(for name: String) throws -> Data? {
        try lock.withLock {
            if let failure { throw failure }
            return items[name]
        }
    }

    func add(_ data: Data, for name: String) throws -> Data {
        try lock.withLock {
            if let failure { throw failure }
            if let existing = items[name] { return existing }
            items[name] = data
            return data
        }
    }
}

@MainActor
final class SecureStoreTests: XCTestCase {
    private let marker = "PLAINTEXT-MARKER-7f3a"

    private func assertThrows(
        _ expected: SecureStoreError, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) {
            XCTAssertEqual($0 as? SecureStoreError, expected, file: file, line: line)
        }
    }

    // MARK: - Envelope

    func testBackendMatchesTheHardware() throws {
        let backend = try SecureStore.activeBackend()
        print("SecureStore backend: \(backend.rawValue), SecureEnclave.isAvailable: \(SecureEnclave.isAvailable)")
        XCTAssertEqual(backend == .secureEnclave, SecureEnclave.isAvailable)
    }

    #if targetEnvironment(simulator)
    /// The fallback for simulators without an enclave, forced so that it runs anywhere.
    func testSimulatorSoftwareKey() throws {
        let vault = MemoryVault()
        let sealed = try SecureStore(vault: vault, backend: .simulatorSoftware)
            .seal(Data(marker.utf8), as: .board)
        XCTAssertTrue(vault.names.contains("storage-key.simulatorSoftware"))
        let relaunched = SecureStore(vault: vault, backend: .simulatorSoftware)
        XCTAssertEqual(try relaunched.open(sealed, as: .board), Data(marker.utf8))
    }
    #endif

    func testRoundTrip() throws {
        let store = SecureStore(vault: MemoryVault())
        for plaintext in [Data(), Data(marker.utf8), Data((0..<100_000).map { UInt8(truncatingIfNeeded: $0) })] {
            let sealed = try store.seal(plaintext, as: .conversations)
            XCTAssertTrue(SecureStore.isSealed(sealed))
            XCTAssertEqual(sealed.count, plaintext.count + 4 + 1 + 65 + 12 + 16)
            XCTAssertEqual(sealed[4], 1, "format version")
            XCTAssertEqual(try store.open(sealed, as: .conversations), plaintext)
            // A slice with a non-zero start index works too.
            XCTAssertEqual(try store.open((Data([0]) + sealed).dropFirst(), as: .conversations), plaintext)
        }
        let first = try store.seal(Data(marker.utf8), as: .board)
        let second = try store.seal(Data(marker.utf8), as: .board)
        XCTAssertNotEqual(first.subdata(in: 5..<70), second.subdata(in: 5..<70), "a new ephemeral key each time")
        XCTAssertNil(first.range(of: Data(marker.utf8)))
    }

    func testAnyModificationIsDetected() throws {
        let store = SecureStore(vault: MemoryVault())
        let sealed = try store.seal(Data(marker.utf8), as: .conversations)
        // Every byte: magic, version, ephemeral key, nonce, ciphertext and tag.
        for index in 0..<sealed.count {
            var altered = sealed
            altered[index] ^= 0x01
            XCTAssertThrowsError(try store.open(altered, as: .conversations), "byte \(index)")
        }
        var altered = sealed
        altered[altered.count - 20] ^= 0x80
        assertThrows(.authenticationFailed) { _ = try store.open(altered, as: .conversations) }
        assertThrows(.authenticationFailed) { _ = try store.open(sealed.dropLast(), as: .conversations) }
        assertThrows(.authenticationFailed) { _ = try store.open(sealed + Data([0]), as: .conversations) }
        assertThrows(.malformed) { _ = try store.open(sealed.prefix(60), as: .conversations) }
        assertThrows(.malformed) { _ = try store.open(Data("[]".utf8), as: .conversations) }
        var newer = sealed
        newer[4] = 2
        assertThrows(.unsupportedVersion(2)) { _ = try store.open(newer, as: .conversations) }
    }

    func testAFileCantStandInForAnother() throws {
        let store = SecureStore(vault: MemoryVault())
        let sealed = try store.seal(Data(marker.utf8), as: .board)
        assertThrows(.authenticationFailed) { _ = try store.open(sealed, as: .conversations) }
    }

    func testWrongOrMissingKeyFails() throws {
        let sealed = try SecureStore(vault: MemoryVault()).seal(Data(marker.utf8), as: .conversations)

        let other = SecureStore(vault: MemoryVault())
        _ = try other.seal(Data(), as: .conversations)   // gives it a key
        assertThrows(.authenticationFailed) { _ = try other.open(sealed, as: .conversations) }

        let empty = MemoryVault()
        assertThrows(.keyMissing) { _ = try SecureStore(vault: empty).open(sealed, as: .conversations) }
        XCTAssertTrue(empty.names.isEmpty, "reading never creates a key")
    }

    func testAnInaccessibleKeyIsNotReplacedAndIsTriedAgain() throws {
        let vault = MemoryVault()
        let sealed = try SecureStore(vault: vault).seal(Data(marker.utf8), as: .conversations)
        let names = vault.names
        let store = SecureStore(vault: vault)
        vault.fail(with: .keychain(errSecInteractionNotAllowed))
        assertThrows(.keychain(errSecInteractionNotAllowed)) { _ = try store.open(sealed, as: .conversations) }
        assertThrows(.keychain(errSecInteractionNotAllowed)) { _ = try store.seal(Data(), as: .conversations) }
        vault.fail(with: nil)
        XCTAssertEqual(try store.open(sealed, as: .conversations), Data(marker.utf8))
        XCTAssertEqual(vault.names, names)
    }

    /// The real Keychain (and, where there is one, the Secure Enclave): a later launch
    /// finds the same key.
    func testKeyPersistsInTheKeychain() throws {
        let vault = KeychainVault(service: "xatTests.\(UUID().uuidString)")
        addTeardownBlock { vault.removeAll() }
        let sealed = try SecureStore(vault: vault).seal(Data(marker.utf8), as: .board)
        XCTAssertEqual(try SecureStore(vault: vault).open(sealed, as: .board), Data(marker.utf8))

        let backend = try SecureStore.activeBackend()
        let blob = try XCTUnwrap(vault.data(for: "storage-key.\(backend.rawValue)"))
        XCTAssertEqual(try vault.add(Data([9]), for: "storage-key.\(backend.rawValue)"), blob, "never overwritten")

        var attributes: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass: kSecClassGenericPassword, kSecAttrService: vault.service,
            kSecAttrAccount: "storage-key.\(backend.rawValue)", kSecReturnAttributes: true,
        ] as CFDictionary, &attributes)
        XCTAssertEqual(status, errSecSuccess)
        let accessible = (attributes as? [String: Any])?[kSecAttrAccessible as String] as? String
        XCTAssertEqual(accessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)

        vault.removeAll()
        assertThrows(.keyMissing) { _ = try SecureStore(vault: vault).open(sealed, as: .board) }
    }

    func testCostOfALargeBoard() throws {
        let store = SecureStore(vault: MemoryVault())
        let plaintext = Data(repeating: 0x61, count: 10 << 20)
        _ = try store.seal(Data(), as: .board)
        let clock = ContinuousClock()
        var sealed = Data()
        let sealing = try clock.measure { sealed = try store.seal(plaintext, as: .board) }
        let opening = try clock.measure { _ = try store.open(sealed, as: .board) }
        print("SecureStore 10 MiB: seal \(sealing), open \(opening)")
        XCTAssertLessThan(sealing, .seconds(2))
        XCTAssertLessThan(opening, .seconds(2))
    }

    // MARK: - Chats

    private func fileURL(_ directory: URL, _ name: String = "conversations.json") -> URL {
        directory.appending(path: name)
    }

    private func sampleConversations() -> [Conversation] {
        [Conversation(
            nickname: "nick-\(marker)", usesDefaultNickname: false, isInitiator: true, canSend: true,
            invite: Data("invite-\(marker)".utf8), session: Data("session-\(marker)".utf8),
            messages: [ChatMessage(kind: .text, text: "text-\(marker)", date: Date(timeIntervalSince1970: 5))]
        )]
    }

    private func writePlaintext(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        try data.write(to: url)
    }

    private func assertNoPlaintext(
        _ url: URL, _ secrets: [String], file: StaticString = #filePath, line: UInt = #line
    ) throws {
        let raw = try Data(contentsOf: url)
        XCTAssertTrue(SecureStore.isSealed(raw), file: file, line: line)
        for secret in secrets {
            // As text and as the base64 that JSON uses for `Data`.
            for form in [secret, Data(secret.utf8).base64EncodedString()] {
                XCTAssertNil(raw.range(of: Data(form.utf8)), "\(secret) is readable", file: file, line: line)
            }
        }
    }

    private var chatSecrets: [String] {
        [marker, "nick-\(marker)", "invite-\(marker)", "session-\(marker)", "text-\(marker)",
         "nickname", "session", "messages"]
    }

    func testSavedChatsAreEncrypted() throws {
        let directory = temporaryDirectory(self)
        let file = StateFile(directory: directory, secureStore: SecureStore(vault: MemoryVault()))
        let conversations = sampleConversations()
        try file.save(conversations)
        try assertNoPlaintext(fileURL(directory), chatSecrets)
        XCTAssertEqual(try file.load(), conversations)
        XCTAssertEqual(
            try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true
        )
        // The default store, as the app uses it.
        let appFile = StateFile(directory: temporaryDirectory(self))
        try appFile.save(conversations)
        try assertNoPlaintext(fileURL(appFile.directory), chatSecrets)
        XCTAssertEqual(try appFile.load(), conversations)
    }

    func testMigratesPlaintextChatsAndErasesThem() throws {
        let directory = temporaryDirectory(self)
        let url = fileURL(directory)
        let conversations = sampleConversations()
        let phaseOne = try JSONEncoder().encode(conversations)
        try writePlaintext(phaseOne, to: url)
        XCTAssertNotNil(try Data(contentsOf: url).range(of: Data(marker.utf8)), "it starts readable")
        // Still reaches the old file's bytes after the name points at the new one.
        let old = try FileHandle(forReadingFrom: url)
        defer { try? old.close() }

        let vault = MemoryVault()
        let file = StateFile(directory: directory, secureStore: SecureStore(vault: vault))
        XCTAssertEqual(try file.load(), conversations)

        try assertNoPlaintext(url, chatSecrets)
        XCTAssertEqual(try old.readToEnd(), Data(count: phaseOne.count), "the old bytes were zeroed")
        XCTAssertEqual(
            try FileManager.default.contentsOfDirectory(atPath: directory.path(percentEncoded: false)),
            ["conversations.json"]
        )
        let relaunched = StateFile(directory: directory, secureStore: SecureStore(vault: vault))
        XCTAssertEqual(try relaunched.load(), conversations)
    }

    func testPlaintextIsRejectedAfterEncryption() throws {
        let directory = temporaryDirectory(self)
        let file = StateFile(directory: directory, secureStore: SecureStore(vault: MemoryVault()))
        try file.save([])
        let planted = try JSONEncoder().encode(sampleConversations())
        try writePlaintext(planted, to: fileURL(directory))
        assertThrows(.plaintextRejected) { _ = try file.load() }
        XCTAssertEqual(try Data(contentsOf: fileURL(directory)), planted)
    }

    func testFailedMigrationKeepsThePlaintext() throws {
        let directory = temporaryDirectory(self)
        let phaseOne = try JSONEncoder().encode(sampleConversations())
        try writePlaintext(phaseOne, to: fileURL(directory))
        let vault = MemoryVault()
        let file = StateFile(directory: directory, secureStore: SecureStore(vault: vault))
        vault.fail(with: .keychain(errSecInteractionNotAllowed))
        XCTAssertThrowsError(try file.load())
        XCTAssertEqual(try Data(contentsOf: fileURL(directory)), phaseOne)
        vault.fail(with: nil)
        XCTAssertEqual(try file.load().count, 1)
        try assertNoPlaintext(fileURL(directory), chatSecrets)
    }

    func testUndecodablePlaintextIsLeftAlone() throws {
        let directory = temporaryDirectory(self)
        try writePlaintext(Data("{broken".utf8), to: fileURL(directory))
        let file = StateFile(directory: directory, secureStore: SecureStore(vault: MemoryVault()))
        XCTAssertThrowsError(try file.load())
        XCTAssertEqual(try Data(contentsOf: fileURL(directory)), Data("{broken".utf8))
    }

    /// Tampered, or sealed with another key: the app reports it and writes nothing.
    func testUnreadableChatsAreNeverOverwritten() throws {
        let directory = temporaryDirectory(self)
        let vault = MemoryVault()
        try StateFile(directory: directory, secureStore: SecureStore(vault: vault)).save(sampleConversations())
        var altered = try Data(contentsOf: fileURL(directory))
        altered[altered.count - 1] ^= 1
        try altered.write(to: fileURL(directory))

        let file = StateFile(directory: directory, secureStore: SecureStore(vault: vault))
        assertThrows(.authenticationFailed) { _ = try file.load() }
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        let store = ChatStore(
            file: file, defaults: try XCTUnwrap(UserDefaults(suiteName: suite)), dag: DagStore(directory: nil)
        )
        XCTAssertNotNil(store.loadError)
        XCTAssertThrowsError(try store.createInvite(nickname: "x"))
        XCTAssertEqual(try Data(contentsOf: fileURL(directory)), altered)
    }

    /// A phase-1 chat with a real session still works after migration, through `ChatStore`.
    func testChatStoreOpensAMigratedChat() throws {
        let directory = temporaryDirectory(self)
        let factory = CSecureSessionFactory()
        let (invite, session) = try factory.createInvite()
        let conversation = Conversation(
            nickname: "nick-\(marker)", usesDefaultNickname: false, isInitiator: session.isInitiator,
            canSend: session.canSend, invite: invite, session: try session.serialize()
        )
        try writePlaintext(try JSONEncoder().encode([conversation]), to: fileURL(directory))
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }

        let store = ChatStore(
            factory: factory, file: StateFile(directory: directory, secureStore: SecureStore(vault: MemoryVault())),
            defaults: try XCTUnwrap(UserDefaults(suiteName: suite)), dag: DagStore(directory: nil)
        )
        XCTAssertNil(store.loadError)
        XCTAssertTrue(store.hasSession(conversation.id))
        XCTAssertEqual(store.conversations.map(\.invite), [invite])
        try assertNoPlaintext(fileURL(directory), ["nick-\(marker)", "nickname"])
    }

    // MARK: - Strict mode

    private let tampered = IntegrityReport(findings: [IntegrityFinding(kind: .jailbreak, detail: "x")])

    /// Saves a chat and a board, as an earlier, unrestricted run did.
    private func savedState() async throws -> (directory: URL, vault: MemoryVault) {
        let directory = temporaryDirectory(self)
        let vault = MemoryVault()
        var conversation = sampleConversations()[0]
        let (_, session) = try CSecureSessionFactory().createInvite()
        conversation.session = try session.serialize()
        try StateFile(directory: directory, secureStore: SecureStore(vault: vault)).save([conversation])
        try await saveBoard(directory, vault)
        return (directory, vault)
    }

    private func chats(_ directory: URL, _ secureStore: SecureStore, _ board: DagStore) throws -> ChatStore {
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return ChatStore(
            file: StateFile(directory: directory, secureStore: secureStore),
            defaults: try XCTUnwrap(UserDefaults(suiteName: suite)), dag: board
        )
    }

    private func contents(_ directory: URL) throws -> [Data] {
        try ["conversations.json", "dag.json"].map { try Data(contentsOf: fileURL(directory, $0)) }
    }

    private func assertLocked(_ board: DagStore, file: StaticString = #filePath, line: UInt = #line) async {
        do {
            _ = try await board.inventory()
            XCTFail("the board is readable", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? SecureStoreError, .restricted, file: file, line: line)
        }
    }

    func testStrictModeOnAHostileDeviceUnlocksNothing() async throws {
        let (directory, vault) = try await savedState()
        let saved = try contents(directory)
        let report = tampered
        // Not evaluated yet: asking must run the check before anything is loaded.
        let policy = SecurityPolicy(reaction: .restrict, check: { report })
        let secureStore = SecureStore(vault: vault)
        secureStore.obey(policy)
        XCTAssertTrue(secureStore.isRestricted)

        let board = DagStore(directory: directory, difficulty: 0, secureStore: secureStore)
        let store = try chats(directory, secureStore, board)
        AppModel.dropDecryptedState(onRestrictionBy: policy, chats: store, board: board)
        XCTAssertNotNil(store.loadError)
        XCTAssertTrue(store.conversations.isEmpty)
        XCTAssertThrowsError(try store.createInvite(nickname: "x"))
        assertThrows(.restricted) { _ = try secureStore.open(saved[0], as: .conversations) }
        assertThrows(.restricted) { _ = try secureStore.seal(Data(), as: .conversations) }
        await assertLocked(board)
        await board.flush()
        XCTAssertEqual(try contents(directory), saved, "nothing written, nothing moved aside")

        // With no file there is still no access, so nothing can pass for the saved state.
        let empty = StateFile(directory: temporaryDirectory(self), secureStore: secureStore)
        assertThrows(.restricted) { _ = try empty.load() }
        assertThrows(.restricted) { try empty.save([]) }
        await assertLocked(DagStore(directory: nil, secureStore: secureStore))
    }

    func testRestrictionDuringARunDropsDecryptedState() async throws {
        let (directory, vault) = try await savedState()
        var report = IntegrityReport()
        let policy = SecurityPolicy(reaction: .restrict, check: { report })
        let secureStore = SecureStore(vault: vault)
        secureStore.obey(policy)
        let board = DagStore(
            directory: directory, difficulty: 0, saveDelay: .seconds(3600), secureStore: secureStore
        )
        let store = try chats(directory, secureStore, board)
        AppModel.dropDecryptedState(onRestrictionBy: policy, chats: store, board: board)
        store.activate()
        _ = try await board.addLocal(content: "unsaved", pubkey: testAddress, timestamp: 2)
        let id = try XCTUnwrap(store.conversations.first?.id)
        let saved = try contents(directory)
        XCTAssertTrue(store.hasSession(id), "decrypted and loaded before the restriction")
        let loaded = try await board.count()
        XCTAssertEqual(loaded, 2)

        report = tampered
        policy.evaluate()

        XCTAssertTrue(store.conversations.isEmpty, "dropped at once")
        XCTAssertFalse(store.hasSession(id))
        XCTAssertNotNil(store.loadError)
        await assertLocked(board)
        // Coming back to the foreground, even clean again, doesn't unlock.
        report = IntegrityReport()
        policy.evaluate()
        store.activate()
        store.delete(id)
        store.deactivate()
        await board.flush()
        XCTAssertTrue(store.conversations.isEmpty)
        XCTAssertNotNil(store.loadError)
        XCTAssertEqual(try contents(directory), saved)

        // A later run on a clean device finds everything.
        let next = try chats(directory, SecureStore(vault: vault), DagStore(directory: nil))
        XCTAssertEqual(next.conversations.map(\.id), [id])
    }

    func testOtherReactionsLeaveStorageUnlocked() async throws {
        let (directory, vault) = try await savedState()
        let report = tampered
        for reaction in [IntegrityReaction.logOnly, .warn] {
            let policy = SecurityPolicy(reaction: reaction, check: { report })
            let secureStore = SecureStore(vault: vault)
            secureStore.obey(policy)
            let board = self.board(directory, vault)
            let store = try chats(directory, secureStore, board)
            AppModel.dropDecryptedState(onRestrictionBy: policy, chats: store, board: board)
            policy.evaluate()
            XCTAssertFalse(secureStore.isRestricted)
            XCTAssertNil(store.loadError)
            XCTAssertEqual(store.conversations.count, 1)
            let count = try await board.count()
            XCTAssertEqual(count, 1)
        }
    }

    // MARK: - Board

    private func board(_ directory: URL, _ vault: MemoryVault) -> DagStore {
        DagStore(directory: directory, difficulty: 0, secureStore: SecureStore(vault: vault))
    }

    /// Saves a one-note board and returns its hash.
    @discardableResult
    private func saveBoard(_ directory: URL, _ vault: MemoryVault) async throws -> String {
        let board = board(directory, vault)
        let note = try await board.addLocal(content: "content-\(marker)", pubkey: testAddress, timestamp: 1)
        await board.flush()
        return note.hash
    }

    func testSavedBoardIsEncrypted() async throws {
        let directory = temporaryDirectory(self)
        let vault = MemoryVault()
        let hash = try await saveBoard(directory, vault)
        try assertNoPlaintext(fileURL(directory, "dag.json"), [marker, testAddress, hash, "pubkey", "content"])
        let reloaded = try await board(directory, vault).inventory()
        XCTAssertEqual(reloaded, [hash])
    }

    func testMigratesAPlaintextBoard() async throws {
        // The phase-1 file is exactly what is now inside the envelope.
        let source = temporaryDirectory(self)
        let sourceVault = MemoryVault()
        let hash = try await saveBoard(source, sourceVault)
        let phaseOne = try SecureStore(vault: sourceVault)
            .open(Data(contentsOf: fileURL(source, "dag.json")), as: .board)
        XCTAssertNotNil(phaseOne.range(of: Data(testAddress.utf8)))

        let directory = temporaryDirectory(self)
        let url = fileURL(directory, "dag.json")
        try writePlaintext(phaseOne, to: url)
        try writePlaintext(phaseOne, to: url.appendingPathExtension("corrupt"))
        let vault = MemoryVault()
        let inventory = try await board(directory, vault).inventory()
        XCTAssertEqual(inventory, [hash])
        // Encrypted on load, without waiting for a change.
        try assertNoPlaintext(url, [marker, testAddress, hash])
        XCTAssertEqual(
            try FileManager.default.contentsOfDirectory(atPath: directory.path(percentEncoded: false)), ["dag.json"]
        )
        let reloaded = try await board(directory, vault).inventory()
        XCTAssertEqual(reloaded, [hash])
    }

    func testTamperedOrForeignBoardIsMovedAside() async throws {
        for useOtherKey in [false, true] {
            let directory = temporaryDirectory(self)
            let url = fileURL(directory, "dag.json")
            var vault = MemoryVault()
            try await saveBoard(directory, vault)
            var stored = try Data(contentsOf: url)
            if useOtherKey {
                vault = MemoryVault()
                _ = try SecureStore(vault: vault).seal(Data(), as: .board)
            } else {
                stored[stored.count - 1] ^= 1
                try stored.write(to: url)
            }
            let count = try await board(directory, vault).count()
            XCTAssertEqual(count, 0)
            XCTAssertEqual(try Data(contentsOf: url.appendingPathExtension("corrupt")), stored)
        }
    }

    func testBoardWithAnInaccessibleKeyIsLeftAlone() async throws {
        let directory = temporaryDirectory(self)
        let url = fileURL(directory, "dag.json")
        let vault = MemoryVault()
        let hash = try await saveBoard(directory, vault)
        let stored = try Data(contentsOf: url)
        vault.fail(with: .keychain(errSecInteractionNotAllowed))
        let locked = board(directory, vault)
        do {
            _ = try await locked.inventory()
            XCTFail("loaded without the key")
        } catch {}
        await locked.flush()
        XCTAssertEqual(try Data(contentsOf: url), stored)
        vault.fail(with: nil)
        let inventory = try await locked.inventory()
        XCTAssertEqual(inventory, [hash])
    }
}

import Foundation
import Observation
import os

/// Owns conversations, their crypto sessions and persistence. Messages travel through
/// this phone's copy of the bulletin board (`DagStore`); `PeerManager` and the LAN
/// service carry the board's notes to and from other peers.
@Observable
final class ChatStore {
    private static let displayNameKey = "displayName"
    private static let defaultNickname = "New contact"

    private(set) var conversations: [Conversation] = []
    /// Set when saved data exists but can't be read; nothing is written while it is set.
    private(set) var loadError: String?
    private(set) var storageError: String?
    /// The last problem reading or writing our board.
    private(set) var boardError: String?

    var displayName: String {
        didSet { defaults.set(displayName, forKey: Self.displayNameKey) }
    }

    @ObservationIgnored private let factory: SecureSessionFactory
    @ObservationIgnored private let file: StateFile
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let dag: DagStore
    @ObservationIgnored private let recheckInterval: Duration
    @ObservationIgnored private var sessions: [Conversation.ID: SecureSession] = [:]
    @ObservationIgnored private var sendTasks: [Conversation.ID: Task<Void, Never>] = [:]
    @ObservationIgnored private var watchTasks: [Task<Void, Never>] = []
    @ObservationIgnored private var receiveTask: Task<Void, Never>?
    @ObservationIgnored private var receiveRequested = false
    /// Notes that failed to decrypt or parse, so they are not tried again.
    @ObservationIgnored private var seenHashes: [Conversation.ID: Set<String>] = [:]
    @ObservationIgnored private var isActive = false
    @ObservationIgnored private let log = Logger(subsystem: "kalokagathia.xat", category: "chat")

    init(
        factory: SecureSessionFactory = CryptoProvider.factory,
        file: StateFile = .applicationSupport,
        defaults: UserDefaults = .standard,
        dag: DagStore,
        recheckInterval: Duration = .seconds(3)
    ) {
        self.factory = factory
        self.file = file
        self.defaults = defaults
        self.dag = dag
        self.recheckInterval = recheckInterval
        displayName = defaults.string(forKey: Self.displayNameKey) ?? ""
        load()
    }

    // Without this the deinit is main-actor isolated, and the back-deployed isolated
    // deinit (targets below iOS 18.4) crashes when the object is released.
    nonisolated deinit {}

    // MARK: - Lifecycle

    /// Starts watching the board and resumes interrupted sends. Call when the app
    /// becomes active.
    func activate() {
        if loadError != nil { load() }
        guard !isActive else { return }
        isActive = true
        watchTasks = [
            Task { [weak self, dag] in
                let events = await dag.events()
                await self?.restorePending()
                self?.scheduleReceive()
                for await event in events {
                    switch event {
                    case .inserted: self?.scheduleReceive()
                    case .held(let hashes): self?.markSent(hashes)
                    }
                }
            },
            // A safety net in case an event was missed or the board failed to load.
            Task { [weak self, recheckInterval] in
                while !Task.isCancelled {
                    try? await Task.sleep(for: recheckInterval)
                    guard !Task.isCancelled else { return }
                    self?.scheduleReceive()
                    await self?.reconcileDelivery()
                }
            },
        ]
        for conversation in conversations { drainOutbox(conversation.id) }
    }

    /// Stops watching. Call when the app goes to the background, where protected files
    /// may become unwritable.
    func deactivate() {
        isActive = false
        watchTasks.forEach { $0.cancel() }
        watchTasks = []
        receiveTask?.cancel()
        receiveTask = nil
    }

    /// Drops every decrypted chat and session from memory, writing nothing. Used when
    /// `SecurityPolicy` restricts access: the locked store then refuses to load them
    /// again. Everything was saved when it changed.
    func lock() {
        deactivate()
        sendTasks.values.forEach { $0.cancel() }
        sendTasks = [:]
        sessions = [:]
        seenHashes = [:]
        conversations = []
        storageError = nil
        loadError = Self.unreadable(SecureStoreError.restricted)
    }

    // MARK: - Conversations

    func conversation(_ id: Conversation.ID) -> Conversation? {
        conversations.first { $0.id == id }
    }

    /// False if the saved session could not be restored (e.g. created by another crypto engine).
    func hasSession(_ id: Conversation.ID) -> Bool {
        sessions[id] != nil
    }

    func createInvite(nickname: String) throws -> Conversation.ID {
        try requireLoaded()
        let (invite, session) = try factory.createInvite()
        return try add(session: session, nickname: nickname, invite: invite)
    }

    /// Joins a conversation and queues the `hello` that lets the inviter start replying.
    func join(inviteText: String, nickname: String) throws -> Conversation.ID {
        try requireLoaded()
        guard let invite = InviteCode.decode(inviteText) else { throw SecureSessionError.invalidInvite }
        let session = try factory.acceptInvite(invite)
        let hello = ChatMessage(kind: .hello, text: displayName, date: Date(), delivery: .sending)
        let id = try add(session: session, nickname: nickname, invite: nil, messages: [hello])
        drainOutbox(id)
        return id
    }

    func delete(_ id: Conversation.ID) {
        sendTasks.removeValue(forKey: id)?.cancel()
        sessions[id] = nil
        seenHashes[id] = nil
        conversations.removeAll { $0.id == id }
        persist()
    }

    private func add(
        session: SecureSession, nickname: String, invite: Data?, messages: [ChatMessage] = []
    ) throws -> Conversation.ID {
        let name = nickname.trimmingCharacters(in: .whitespacesAndNewlines)
        let conversation = Conversation(
            nickname: name.isEmpty ? Self.defaultNickname : name,
            usesDefaultNickname: name.isEmpty,
            isInitiator: session.isInitiator,
            canSend: session.canSend,
            invite: invite,
            session: try session.serialize(),
            messages: messages
        )
        conversations.append(conversation)
        sessions[conversation.id] = session
        persist()
        scheduleReceive()
        return conversation.id
    }

    // MARK: - Sending

    func send(_ text: String, in id: Conversation.ID) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, sessions[id]?.canSend == true else { return }
        update(id) { $0.messages.append(ChatMessage(kind: .text, text: text, date: Date(), delivery: .sending)) }
        retry(id)
    }

    /// Re-queues every failed message; they are sent in their original order.
    func retry(_ id: Conversation.ID) {
        update(id) { conversation in
            for index in conversation.messages.indices where conversation.messages[index].delivery == .failed {
                conversation.messages[index].delivery = .sending
            }
        }
        persist()
        drainOutbox(id)
    }

    /// Only one send per conversation may be in progress: each note's address depends on
    /// the previous one having been committed.
    private func drainOutbox(_ id: Conversation.ID) {
        guard sendTasks[id] == nil, nextOutgoing(id) != nil else { return }
        sendTasks[id] = Task { [weak self] in
            while !Task.isCancelled, let self, let message = self.nextOutgoing(id) {
                do {
                    try await self.post(message, in: id)
                } catch {
                    guard !Task.isCancelled else { break }
                    self.log.error("Send failed: \(error.localizedDescription, privacy: .public)")
                    self.boardError = error.localizedDescription
                    self.failUnsent(id)
                }
            }
            if !Task.isCancelled { self?.sendTasks[id] = nil }
        }
    }

    /// The oldest uncommitted message, unless it failed and is waiting for a retry.
    private func nextOutgoing(_ id: Conversation.ID) -> ChatMessage? {
        guard sessions[id] != nil,
              let message = conversation(id)?.messages.first(where: \.isUnsent),
              message.delivery == .sending
        else { return nil }
        return message
    }

    /// Encrypts, puts the note on our board and commits the send. It doesn't wait for
    /// the network: the message stays pending until a peer holds the note.
    private func post(_ message: ChatMessage, in id: Conversation.ID) async throws {
        guard let session = sessions[id] else { return }

        let outbound: OutboundNote
        if let saved = message.outbound {
            outbound = saved
        } else {
            let payload = AppPayload(
                type: message.kind.rawValue, text: message.text, ts: message.date.timeIntervalSince1970
            )
            let result = try session.encrypt(JSONEncoder().encode(payload))
            outbound = OutboundNote(
                header: result.header, ciphertext: result.ciphertext,
                address: result.address, nextAddress: result.nextAddress
            )
            updateMessage(message.id, in: id) { $0.outbound = outbound }
        }
        // The advanced session and the ciphertext must be on disk before the note can leave.
        try snapshot(id)
        try save()

        let note = try await dag.addLocal(
            content: NoteContent(ciphertext: outbound.ciphertext, header: outbound.header).encodedString(),
            pubkey: outbound.address.hexString,
            timestamp: Int64(Date().timeIntervalSince1970)
        )
        guard conversation(id) != nil else { return }

        try session.commitSend(nextAddress: outbound.nextAddress)
        updateMessage(message.id, in: id) {
            $0.delivery = .pending
            $0.outbound = nil
            $0.noteHash = note.hash
            $0.note = note.json
        }
        boardError = nil
        // One write: the committed session and the note, in case the board isn't saved yet.
        try snapshot(id)
        persist()
        await reconcileDelivery()
    }

    private func failUnsent(_ id: Conversation.ID) {
        update(id) { conversation in
            for index in conversation.messages.indices where conversation.messages[index].delivery == .sending {
                conversation.messages[index].delivery = .failed
            }
        }
        persist()
    }

    /// Puts back on the board the pending notes it may have lost before saving.
    private func restorePending() async {
        let notes = conversations.flatMap(\.messages).filter { $0.delivery == .pending }.compactMap(\.note)
        for note in notes {
            do {
                try await dag.insert(noteJSON: note, origin: .local)
            } catch {
                boardError = error.localizedDescription
            }
        }
        await reconcileDelivery()
    }

    private func reconcileDelivery() async {
        let pending = Set(conversations.flatMap(\.messages).filter { $0.delivery == .pending }.compactMap(\.noteHash))
        guard !pending.isEmpty else { return }
        markSent(await dag.held(among: pending))
    }

    private func markSent(_ hashes: Set<String>) {
        var changed = false
        for c in conversations.indices {
            for m in conversations[c].messages.indices {
                let message = conversations[c].messages[m]
                guard message.delivery == .pending, let hash = message.noteHash, hashes.contains(hash) else { continue }
                conversations[c].messages[m].delivery = .sent
                conversations[c].messages[m].note = nil
                changed = true
            }
        }
        if changed { persist() }
    }

    // MARK: - Receiving

    /// Reads the board for every conversation. Calls made while a pass is running are
    /// folded into one more pass.
    private func scheduleReceive() {
        guard isActive else { return }
        receiveRequested = true
        guard receiveTask == nil else { return }
        receiveTask = Task { [weak self] in
            while !Task.isCancelled, let self, self.receiveRequested {
                self.receiveRequested = false
                for id in self.conversations.map(\.id) {
                    // A successful decrypt advances the receive address, so look again.
                    while !Task.isCancelled, await self.receiveNext(id) {}
                }
            }
            if !Task.isCancelled { self?.receiveTask = nil }
        }
    }

    /// Tries every note at the current receive address. Returns true if one was decrypted.
    private func receiveNext(_ id: Conversation.ID) async -> Bool {
        guard let session = sessions[id] else { return false }
        let address = session.recvAddress
        let notes: [(hash: String, note: DagNote)]
        do {
            notes = try await dag.notes(to: address.hexString)
        } catch {
            boardError = error.localizedDescription
            return false
        }
        guard !Task.isCancelled, sessions[id] != nil, session.recvAddress == address else { return false }

        for (hash, note) in notes where seenHashes[id]?.contains(hash) != true {
            do {
                let content = try NoteContent(string: note.content)
                let plaintext = try session.decrypt(header: content.header, ciphertext: content.ciphertext)
                seenHashes[id, default: []].insert(hash)
                receive(plaintext, in: id)
                return true
            } catch {
                seenHashes[id, default: []].insert(hash)
                log.warning("Skipping note \(hash, privacy: .public): \(String(describing: error), privacy: .public)")
            }
        }
        return false
    }

    private func receive(_ plaintext: Data, in id: Conversation.ID) {
        let payload = try? JSONDecoder().decode(AppPayload.self, from: plaintext)
        update(id) { conversation in
            conversation.invite = nil   // the contact has joined
            guard let payload, let kind = ChatMessage.Kind(rawValue: payload.type) else { return }
            if kind == .hello, conversation.usesDefaultNickname, !payload.text.isEmpty {
                conversation.nickname = payload.text
                conversation.usesDefaultNickname = false
            }
            conversation.messages.append(
                ChatMessage(kind: kind, text: payload.text, date: Date(timeIntervalSince1970: payload.ts))
            )
        }
        if payload == nil { log.warning("Decrypted a message with an unknown format") }
        // The session advanced even if the payload was unusable, so always save it.
        do {
            try snapshot(id)
        } catch {
            storageError = "Couldn't save the session: \(error)"
        }
        persist()
    }

    // MARK: - State

    private func update(_ id: Conversation.ID, _ change: (inout Conversation) -> Void) {
        guard let index = conversations.firstIndex(where: { $0.id == id }) else { return }
        change(&conversations[index])
    }

    private func updateMessage(
        _ messageID: ChatMessage.ID, in id: Conversation.ID, _ change: (inout ChatMessage) -> Void
    ) {
        update(id) { conversation in
            guard let index = conversation.messages.firstIndex(where: { $0.id == messageID }) else { return }
            change(&conversation.messages[index])
        }
    }

    /// Copies the live session state into its conversation.
    private func snapshot(_ id: Conversation.ID) throws {
        guard let session = sessions[id] else { return }
        let blob = try session.serialize()
        update(id) {
            $0.session = blob
            $0.canSend = session.canSend
        }
    }

    private func requireLoaded() throws {
        if loadError != nil { throw CocoaError(.fileReadUnknown) }
    }

    private func load() {
        do {
            conversations = try file.load()
            loadError = nil
        } catch {
            loadError = Self.unreadable(error)
            return
        }
        // Whatever failed before (including sends of earlier versions, which posted to one
        // node) only needs the local board now, so try it again.
        for c in conversations.indices {
            for m in conversations[c].messages.indices where conversations[c].messages[m].delivery == .failed {
                conversations[c].messages[m].delivery = .sending
            }
        }
        for conversation in conversations {
            do {
                sessions[conversation.id] = try factory.restore(conversation.session)
            } catch {
                log.error("Couldn't restore a session: \(String(describing: error), privacy: .public)")
            }
        }
    }

    private static func unreadable(_ error: Error) -> String {
        "Saved chats can't be read: \(error.localizedDescription)"
    }

    private func save() throws {
        try requireLoaded()
        try file.save(conversations)
        storageError = nil
    }

    private func persist() {
        do {
            try save()
        } catch {
            storageError = "Couldn't save chats: \(error.localizedDescription)"
        }
    }
}

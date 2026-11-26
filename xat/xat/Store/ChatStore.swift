import Foundation
import Observation
import os

/// Owns conversations, their crypto sessions, persistence and networking.
@Observable
final class ChatStore {
    static let defaultNodeURL = "https://localhost:8000"
    private static let nodeURLKey = "nodeURL"
    private static let displayNameKey = "displayName"
    private static let defaultNickname = "New contact"

    private(set) var conversations: [Conversation] = []
    /// Set when saved data exists but can't be read; nothing is written while it is set.
    private(set) var loadError: String?
    private(set) var storageError: String?
    /// Last networking problem per conversation; cleared by the next successful poll.
    private(set) var nodeErrors: [Conversation.ID: String] = [:]
    private(set) var nodeURL: String

    var displayName: String {
        didSet { defaults.set(displayName, forKey: Self.displayNameKey) }
    }

    @ObservationIgnored private let factory: SecureSessionFactory
    @ObservationIgnored private let file: StateFile
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let pollInterval: Duration
    @ObservationIgnored private var client: NodeClient
    @ObservationIgnored private var sessions: [Conversation.ID: SecureSession] = [:]
    @ObservationIgnored private var pollTasks: [Conversation.ID: Task<Void, Never>] = [:]
    @ObservationIgnored private var sendTasks: [Conversation.ID: Task<Void, Never>] = [:]
    /// Notes that failed to decrypt or parse, so they are not retried on every poll.
    @ObservationIgnored private var seenHashes: [Conversation.ID: Set<String>] = [:]
    @ObservationIgnored private var isActive = false
    @ObservationIgnored private let log = Logger(subsystem: "kalokagathia.xat", category: "chat")

    init(
        factory: SecureSessionFactory = CryptoProvider.factory,
        file: StateFile = .applicationSupport,
        defaults: UserDefaults = .standard,
        pollInterval: Duration = .seconds(2)
    ) {
        self.factory = factory
        self.file = file
        self.defaults = defaults
        self.pollInterval = pollInterval
        let savedURL = defaults.string(forKey: Self.nodeURLKey) ?? Self.defaultNodeURL
        let url = NodeClient.parse(savedURL) ?? URL(string: Self.defaultNodeURL)!
        nodeURL = url.absoluteString
        client = NodeClient(baseURL: url)
        displayName = defaults.string(forKey: Self.displayNameKey) ?? ""
        load()
    }

    // MARK: - Lifecycle

    /// Starts polling and resumes interrupted sends. Call when the app becomes active.
    func activate() {
        isActive = true
        if loadError != nil { load() }
        for conversation in conversations {
            startPolling(conversation.id)
            drainOutbox(conversation.id)
        }
    }

    /// Stops polling. Call when the app goes to the background, where protected files
    /// may become unwritable.
    func deactivate() {
        isActive = false
        pollTasks.values.forEach { $0.cancel() }
        pollTasks = [:]
    }

    func setNodeURL(_ text: String) throws {
        guard let url = NodeClient.parse(text) else { throw NodeError.invalidURL }
        guard url.absoluteString != nodeURL else { return }
        client.invalidate()
        client = NodeClient(baseURL: url)
        nodeURL = url.absoluteString
        nodeErrors = [:]
        defaults.set(nodeURL, forKey: Self.nodeURLKey)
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
        pollTasks.removeValue(forKey: id)?.cancel()
        sendTasks.removeValue(forKey: id)?.cancel()
        sessions[id] = nil
        seenHashes[id] = nil
        nodeErrors[id] = nil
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
        if isActive { startPolling(conversation.id) }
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

    /// Only one send per conversation may be in flight: each note's address depends on
    /// the previous one having been committed.
    private func drainOutbox(_ id: Conversation.ID) {
        guard sendTasks[id] == nil, nextOutgoing(id) != nil else { return }
        sendTasks[id] = Task { [weak self] in
            while !Task.isCancelled, let self, let message = self.nextOutgoing(id) {
                do {
                    try await self.deliver(message, in: id)
                } catch {
                    guard !Task.isCancelled else { break }
                    self.log.error("Send failed: \(error.localizedDescription, privacy: .public)")
                    self.nodeErrors[id] = error.localizedDescription
                    self.failPending(id)
                }
            }
            if !Task.isCancelled { self?.sendTasks[id] = nil }
        }
    }

    /// The oldest unsent message, unless it failed and is waiting for a retry.
    private func nextOutgoing(_ id: Conversation.ID) -> ChatMessage? {
        guard sessions[id] != nil,
              let message = conversation(id)?.messages.first(where: { $0.isMine && $0.delivery != .sent }),
              message.delivery == .sending
        else { return nil }
        return message
    }

    private func deliver(_ message: ChatMessage, in id: Conversation.ID) async throws {
        guard let session = sessions[id] else { return }

        let note: OutboundNote
        if let pending = message.outbound {
            note = pending
        } else {
            let payload = AppPayload(
                type: message.kind.rawValue, text: message.text, ts: message.date.timeIntervalSince1970
            )
            let result = try session.encrypt(JSONEncoder().encode(payload))
            note = OutboundNote(
                header: result.header, ciphertext: result.ciphertext,
                address: result.address, nextAddress: result.nextAddress
            )
            updateMessage(message.id, in: id) { $0.outbound = note }
        }
        // The advanced session and the note must be on disk before the note leaves.
        try snapshot(id)
        try save()

        try await client.addNote(
            to: note.address, content: NoteContent(ciphertext: note.ciphertext, header: note.header)
        )
        guard conversation(id) != nil else { return }

        try session.commitSend(nextAddress: note.nextAddress)
        updateMessage(message.id, in: id) {
            $0.delivery = .sent
            $0.outbound = nil
        }
        try snapshot(id)
        persist()
    }

    private func failPending(_ id: Conversation.ID) {
        update(id) { conversation in
            for index in conversation.messages.indices where conversation.messages[index].delivery == .sending {
                conversation.messages[index].delivery = .failed
            }
        }
        persist()
    }

    // MARK: - Receiving

    private func startPolling(_ id: Conversation.ID) {
        guard pollTasks[id] == nil, sessions[id] != nil else { return }
        let interval = pollInterval
        pollTasks[id] = Task { [weak self] in
            while !Task.isCancelled {
                // A successful decrypt advances the receive address, so look again at once.
                let received = await self?.poll(id) ?? false
                if !received { try? await Task.sleep(for: interval) }
            }
        }
    }

    /// Reads the current receive address. Returns true if a message was decrypted.
    private func poll(_ id: Conversation.ID) async -> Bool {
        guard let session = sessions[id] else { return false }
        let address = session.recvAddress
        let notes: [String: BoardNote]
        do {
            notes = try await client.notes(to: address)
        } catch {
            if !Task.isCancelled { nodeErrors[id] = error.localizedDescription }
            return false
        }
        guard !Task.isCancelled, sessions[id] != nil, session.recvAddress == address else { return false }
        if nodeErrors[id] != nil { nodeErrors[id] = nil }

        let hex = address.hexString
        let candidates = notes
            .filter { $0.value.pubkey == hex && seenHashes[id]?.contains($0.key) != true }
            .sorted { ($0.value.timestamp ?? 0, $0.key) < ($1.value.timestamp ?? 0, $1.key) }

        for (hash, note) in candidates {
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
            loadError = "Saved chats can't be read: \(error.localizedDescription)"
            return
        }
        for conversation in conversations {
            do {
                sessions[conversation.id] = try factory.restore(conversation.session)
            } catch {
                log.error("Couldn't restore a session: \(String(describing: error), privacy: .public)")
            }
        }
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

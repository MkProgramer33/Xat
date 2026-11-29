import E2EECore
import Foundation
import os

nonisolated enum DagError: LocalizedError {
    /// An `e2ee_result` code returned by the C core.
    case core(Int32)

    var errorDescription: String? {
        switch self {
        case .core(let code): "The bulletin board failed (\(String(cString: e2ee_strerror(code))))."
        }
    }
}

/// Where a note entered this phone's copy of the board.
nonisolated enum DagOrigin: Equatable, Sendable {
    case local
    case node(String)
    case lan(String)
}

nonisolated enum DagEvent: Equatable, Sendable {
    /// Notes that are new to this phone, in insertion order.
    case inserted([String], origin: DagOrigin)
    /// Notes that at least one other peer is now known to hold.
    case held(Set<String>)
}

/// This phone's copy of the bulletin-board DAG: the C core (`e2ee_dag.h`), which is not
/// thread-safe, behind an actor, saved to disk shortly after it changes.
///
/// The saved file is encrypted by `SecureStore`: its notes are ciphertext already, but
/// their addresses show which chats this phone reads and writes.
actor DagStore {
    /// Leading zeros of a valid note hash; must match the Python nodes.
    static let difficulty: UInt32 = 3

    private let directory: URL?
    private let secureStore: SecureStore
    private let difficulty: UInt32
    private let saveDelay: Duration
    private var handle: DagHandle?
    /// Mirrors the C inventory (insertion order), to tell which notes an insert added.
    private var order: [String] = []
    private var known: Set<String> = []
    /// Notes another peer holds. Not saved: the next sync reports them again.
    private var held: Set<String> = []
    private var subscribers: [UUID: AsyncStream<DagEvent>.Continuation] = [:]
    private var saveTask: Task<Void, Never>?
    private var isDirty = false
    private let log = Logger(subsystem: "kalokagathia.xat", category: "dag")

    /// `directory == nil` keeps the board in memory only.
    init(
        directory: URL?, difficulty: UInt32 = DagStore.difficulty, saveDelay: Duration = .seconds(1),
        secureStore: SecureStore = .shared
    ) {
        self.directory = directory
        self.secureStore = secureStore
        self.difficulty = difficulty
        self.saveDelay = saveDelay
    }

    static var applicationSupport: DagStore {
        DagStore(directory: URL.applicationSupportDirectory.appending(path: "xat", directoryHint: .isDirectory))
    }

    private var fileURL: URL? { directory?.appending(path: "dag.json") }

    // MARK: - Observing

    func events() -> AsyncStream<DagEvent> {
        let (stream, continuation) = AsyncStream.makeStream(of: DagEvent.self)
        let id = UUID()
        subscribers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.unsubscribe(id) }
        }
        return stream
    }

    private func unsubscribe(_ id: UUID) {
        subscribers[id] = nil
    }

    private func publish(_ event: DagEvent) {
        for continuation in subscribers.values { continuation.yield(event) }
    }

    // MARK: - Writing

    /// Mines and inserts a new note of ours.
    func addLocal(content: String, pubkey: String, timestamp: Int64) throws -> (hash: String, json: String) {
        let dag = try core()
        var json: UnsafeMutablePointer<CChar>?
        var hashBuffer = [CChar](repeating: 0, count: Int(E2EE_DAG_HASH_HEX) + 1)
        defer { e2ee_string_free(json) }
        // A NUL would silently cut the C string short.
        guard !content.utf8.contains(0) else { throw DagError.core(E2EE_ERR_ARG.rawValue) }
        try check(e2ee_dag_add_local(dag, content, pubkey, timestamp, &json, &hashBuffer))
        guard let json else { throw DagError.core(E2EE_ERR_NOMEM.rawValue) }
        let hash = String(decoding: hashBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        added([hash], origin: .local)
        return (hash, String(cString: json))
    }

    /// Validates and inserts one note given as JSON. Idempotent.
    @discardableResult
    func insert(noteJSON: String, origin: DagOrigin) throws -> String {
        let dag = try core()
        var hashBuffer = [CChar](repeating: 0, count: Int(E2EE_DAG_HASH_HEX) + 1)
        try check(e2ee_dag_insert_json(dag, noteJSON, &hashBuffer))
        let hash = String(decoding: hashBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        if !known.contains(hash) { added([hash], origin: origin) }
        return hash
    }

    /// Validates and inserts `{"notes":{hash:note}}`. Invalid notes are skipped.
    /// Returns the hashes that were new.
    @discardableResult
    func insert(notesJSON: Data, origin: DagOrigin) throws -> [String] {
        let dag = try core()
        var terminated = notesJSON
        terminated.append(0)
        var rejected: Int32 = 0
        let count = terminated.withUnsafeBytes {
            e2ee_dag_insert_many_json(dag, $0.bindMemory(to: CChar.self).baseAddress, &rejected)
        }
        if rejected > 0 { log.warning("Rejected \(rejected) invalid note(s)") }
        guard count >= 0 else { throw DagError.core(count) }
        guard count > 0 else { return [] }
        let new = Array(try inventory(of: dag).suffix(Int(count)))
        added(new, origin: origin)
        return new
    }

    @discardableResult
    func insert(notes: [String: DagNote], origin: DagOrigin) throws -> [String] {
        try insert(notesJSON: JSONEncoder().encode(NotesEnvelope(notes: notes)), origin: origin)
    }

    /// Records that another peer holds these notes. Hashes we don't have are ignored.
    func markHeld(_ hashes: some Sequence<String> & Sendable) {
        let new = Set(hashes.filter { known.contains($0) && !held.contains($0) })
        guard !new.isEmpty else { return }
        held.formUnion(new)
        publish(.held(new))
    }

    private func added(_ hashes: [String], origin: DagOrigin) {
        order.append(contentsOf: hashes)
        known.formUnion(hashes)
        isDirty = true
        scheduleSave()
        publish(.inserted(hashes, origin: origin))
    }

    // MARK: - Locking

    /// Drops the board from memory without saving it (its notes can be synced again, and
    /// `ChatStore` keeps the ones no peer has). Used when `SecurityPolicy` restricts
    /// access; the locked `SecureStore` then refuses to load it again.
    func lock() {
        saveTask?.cancel()
        saveTask = nil
        isDirty = false
        handle = nil
        order = []
        known = []
        held = []
    }

    // MARK: - Reading

    func inventory() throws -> [String] {
        _ = try core()
        return order
    }

    func count() throws -> Int {
        e2ee_dag_count(try core())
    }

    /// The given hashes that are not on this phone, without duplicates.
    func missing(_ hashes: [String]) throws -> [String] {
        _ = try core()
        var seen: Set<String> = []
        return hashes.filter { !known.contains($0) && seen.insert($0).inserted }
    }

    func held(among hashes: Set<String>) -> Set<String> {
        held.intersection(hashes)
    }

    /// The requested notes that exist.
    func notes(_ hashes: [String]) throws -> [(hash: String, note: DagNote)] {
        let dag = try core()
        let request = String(decoding: try JSONEncoder().encode(["hashes": hashes]), as: UTF8.self)
        var out: UnsafeMutablePointer<CChar>?
        defer { e2ee_string_free(out) }
        try check(e2ee_dag_get_notes_json(dag, request, &out))
        return try decode(out)
    }

    /// Every note posted to a PBB address (64 lowercase hex).
    func notes(to address: String) throws -> [(hash: String, note: DagNote)] {
        let dag = try core()
        var out: UnsafeMutablePointer<CChar>?
        defer { e2ee_string_free(out) }
        try check(e2ee_dag_notes_json(dag, address, &out))
        return try decode(out)
    }

    private func decode(_ json: UnsafeMutablePointer<CChar>?) throws -> [(hash: String, note: DagNote)] {
        guard let json else { return [] }
        let data = Data(bytes: json, count: strlen(json))
        return try JSONDecoder().decode(NotesEnvelope.self, from: data).notes
            .map { (hash: $0.key, note: $0.value) }
            .sorted { ($0.note.timestamp, $0.hash) < ($1.note.timestamp, $1.hash) }
    }

    private func inventory(of dag: OpaquePointer) throws -> [String] {
        var out: UnsafeMutablePointer<CChar>?
        defer { e2ee_string_free(out) }
        try check(e2ee_dag_inventory_json(dag, &out))
        guard let out else { return [] }
        let data = Data(bytes: out, count: strlen(out))
        return try JSONDecoder().decode([String: [String]].self, from: data)["hashes"] ?? []
    }

    // MARK: - Persistence

    /// The C board, loaded on first use. Throws, and writes nothing, while a saved board
    /// exists but can't be read (protected data or the key before the first unlock).
    private func core() throws -> OpaquePointer {
        // Not even an empty in-memory board once access is restricted.
        guard !secureStore.isRestricted else { throw SecureStoreError.restricted }
        if let handle { return handle.pointer }
        var dag: OpaquePointer?
        var legacy: Data?
        if let fileURL {
            do {
                if let saved = try secureStore.read(fileURL, as: .board) {
                    var data = saved.data
                    data.append(0)
                    let code = data.withUnsafeBytes {
                        e2ee_dag_deserialize($0.bindMemory(to: CChar.self).baseAddress, difficulty, &dag)
                    }
                    if code == E2EE_ERR_FORMAT.rawValue || code == E2EE_ERR_AUTH.rawValue {
                        try moveAside(fileURL, because: "it is corrupt")
                    } else {
                        try check(code)
                        if saved.isLegacyPlaintext { legacy = saved.data }
                    }
                }
            } catch let error as SecureStoreError where error.isPermanent {
                try moveAside(fileURL, because: error.localizedDescription)
            }
        }
        if dag == nil { try check(e2ee_dag_create(difficulty, &dag)) }
        guard let dag else { throw DagError.core(E2EE_ERR_NOMEM.rawValue) }
        let loaded = DagHandle(dag)
        order = try inventory(of: dag)
        known = Set(order)
        handle = loaded
        if let legacy, let fileURL { migrate(legacy, at: fileURL) }
        return dag
    }

    /// The board is public data that peers hold too: keep an unusable file aside and resync.
    private func moveAside(_ fileURL: URL, because reason: String) throws {
        log.error("Starting an empty board, the saved one can't be used: \(reason, privacy: .public)")
        let aside = fileURL.appendingPathExtension("corrupt")
        try? FileManager.default.removeItem(at: aside)
        try FileManager.default.moveItem(at: fileURL, to: aside)
    }

    /// Encrypts, at once, the plain file of an earlier version.
    private func migrate(_ plaintext: Data, at fileURL: URL) {
        do {
            try secureStore.write(plaintext, to: fileURL, as: .board)
            // An earlier version may have left a plain copy of a corrupt board too.
            try secureStore.destroyPlaintext(at: fileURL.appendingPathExtension("corrupt"))
            log.notice("Encrypted the saved board")
        } catch {
            log.error("Couldn't encrypt the saved board: \(error.localizedDescription, privacy: .public)")
            isDirty = true
            scheduleSave()
        }
    }

    private func scheduleSave() {
        guard directory != nil, saveTask == nil else { return }
        let delay = saveDelay
        saveTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            await self?.flush()
        }
    }

    /// Writes pending changes now. Call before the app is suspended.
    func flush() {
        saveTask?.cancel()
        saveTask = nil
        guard isDirty, let fileURL, let handle else { return }
        do {
            var out: UnsafeMutablePointer<CChar>?
            defer { e2ee_string_free(out) }
            try check(e2ee_dag_serialize(handle.pointer, &out))
            guard let out else { return }
            try secureStore.write(Data(bytes: out, count: strlen(out)), to: fileURL, as: .board)
            isDirty = false
        } catch {
            // Stays dirty: the next change or flush tries again.
            log.error("Couldn't save the board: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func check(_ code: Int32) throws {
        guard code == E2EE_OK.rawValue else { throw DagError.core(code) }
    }
}

/// Frees the C board with its owner.
private nonisolated final class DagHandle {
    let pointer: OpaquePointer
    init(_ pointer: OpaquePointer) { self.pointer = pointer }
    deinit { e2ee_dag_free(pointer) }
}

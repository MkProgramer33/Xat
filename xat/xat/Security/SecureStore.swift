import CryptoKit
import Foundation
import LocalAuthentication
import Security
import os

/// Envelope encryption of everything the app saves to disk (phase-2 spec §4.5).
///
/// A long-term P-256 key agreement key lives in the Secure Enclave: its private half
/// can't be extracted, and what the Keychain keeps (`dataRepresentation`) is a blob that
/// only this device's enclave can use. Every write makes a fresh ephemeral P-256 key,
/// derives an AES-256-GCM key from ECDH(ephemeral, stored public key) with HKDF-SHA256,
/// and writes:
///
///     "XATE" ‖ version 0x01 ‖ ephemeral public key (X9.63, 65 B)
///            ‖ nonce (12 B) ‖ ciphertext ‖ tag (16 B)
///
/// The header and the `Contents` of the file are authenticated too, so a file can't be
/// altered or put in the place of another. Writing needs only the public key; reading
/// needs the enclave.
///
/// Limits, on purpose and documented:
/// - Protects data at rest. A running, unlocked app can decrypt (and holds plaintext in
///   memory). The enclave can't hold the X25519 ratchet keys: it only wraps their storage.
/// - Public-key encryption doesn't prove who wrote a file: whoever has both the public
///   key (Keychain) and write access to the files could forge one.
/// - No rollback protection: an older sealed file of the same kind is accepted.
/// - If the key is lost, the saved data is unrecoverable.
///
/// In `SecurityPolicy`'s strict mode a store that obeys the policy (`obey(_:)`) is
/// locked for the rest of the process once access to sensitive data is restricted.
nonisolated final class SecureStore: @unchecked Sendable {
    /// What a file holds; authenticated with it.
    nonisolated enum Contents: String, Sendable {
        case conversations
        case board
    }

    nonisolated struct Policy: Sendable {
        /// Ask for Face ID / Touch ID / the device passcode before the key can decrypt
        /// (`.userPresence`). **Off by default.** Once granted, the key stays usable
        /// until the process ends, and saving never asks (it only needs the public key).
        /// The access control is fixed when the key is created: changing this later has
        /// no effect on an existing key. Ignored by the simulator's software key.
        var requiresUserPresence = false
    }

    /// Where the private key is.
    nonisolated enum Backend: String, Sendable {
        case secureEnclave
        #if targetEnvironment(simulator)
        /// A software key in the Keychain, for simulators without a Secure Enclave.
        /// Not compiled into device builds.
        case simulatorSoftware
        #endif
    }

    /// A saved file, decrypted.
    nonisolated struct Saved: Sendable {
        var data: Data
        /// The file is still the unencrypted one of an earlier version: write it back.
        var isLegacyPlaintext: Bool
    }

    static let shared = SecureStore()

    private static let magic = Data("XATE".utf8)
    private static let version: UInt8 = 1
    private static let publicKeyLength = 65
    private static var headerLength: Int { magic.count + 1 + publicKeyLength }
    /// AES-GCM nonce and tag.
    private static let boxOverhead = 12 + 16
    private static let salt = Data("kalokagathia.xat.secure-store.v1".utf8)

    private let vault: any SecureVault
    private let policy: Policy
    private let forcedBackend: Backend?
    private let lock = NSLock()
    private var cachedKey: (any StorageKey)?
    /// Kinds whose migration mark is known to be in the vault.
    private var latched: Set<Contents> = []
    private var locked = false
    private let log = Logger(subsystem: "kalokagathia.xat", category: "storage")

    /// `backend` is for tests; nil, as the app uses it, picks `activeBackend()`.
    init(vault: any SecureVault = KeychainVault(), policy: Policy = Policy(), backend: Backend? = nil) {
        self.vault = vault
        self.policy = policy
        forcedBackend = backend
    }

    static func activeBackend() throws -> Backend {
        if SecureEnclave.isAvailable { return .secureEnclave }
        #if targetEnvironment(simulator)
        return .simulatorSoftware
        #else
        throw SecureStoreError.secureEnclaveUnavailable
        #endif
    }

    // MARK: - Restriction

    var isRestricted: Bool { lock.withLock { locked } }

    /// Forgets the loaded key and refuses, with `.restricted`, to load it or to read or
    /// write anything, until the process ends. Saved files are not touched.
    func restrict() {
        lock.withLock {
            locked = true
            cachedKey = nil
        }
        log.notice("Saved data is locked")
    }

    /// Locks this store when `policy` restricts access to sensitive data, which only
    /// strict mode does. Call before anything is loaded.
    @MainActor func obey(_ policy: SecurityPolicy) {
        // In strict mode asking runs the checks first, if they haven't run yet.
        _ = policy.allowsSensitiveDataAccess
        // Called at once if access is restricted already.
        policy.onRestriction { [weak self] _ in self?.restrict() }
    }

    private func requireAccess() throws {
        if isRestricted { throw SecureStoreError.restricted }
    }

    // MARK: - Envelope

    static func isSealed(_ data: Data) -> Bool {
        data.starts(with: magic)
    }

    func seal(_ plaintext: Data, as contents: Contents) throws -> Data {
        let recipient = try key(createIfMissing: true).publicKey
        let ephemeral = P256.KeyAgreement.PrivateKey()
        var header = Self.magic
        header.append(Self.version)
        header.append(ephemeral.publicKey.x963Representation)
        let symmetric = Self.symmetricKey(
            from: try ephemeral.sharedSecretFromKeyAgreement(with: recipient),
            ephemeral: ephemeral.publicKey, recipient: recipient
        )
        let box = try AES.GCM.seal(plaintext, using: symmetric, authenticating: header + Data(contents.rawValue.utf8))
        // `combined` exists for the default 12-byte nonce.
        guard let combined = box.combined else { throw SecureStoreError.malformed }
        return header + combined
    }

    func open(_ sealed: Data, as contents: Contents) throws -> Data {
        let sealed = Data(sealed)   // indices from zero, whatever slice came in
        guard Self.isSealed(sealed), sealed.count > Self.magic.count else { throw SecureStoreError.malformed }
        let version = sealed[Self.magic.count]
        guard version == Self.version else { throw SecureStoreError.unsupportedVersion(version) }
        guard sealed.count >= Self.headerLength + Self.boxOverhead else { throw SecureStoreError.malformed }
        let header = sealed.prefix(Self.headerLength)
        guard let ephemeral = try? P256.KeyAgreement.PublicKey(
            x963Representation: header.suffix(Self.publicKeyLength)
        ) else { throw SecureStoreError.malformed }

        // Failures up to here and in the key agreement (locked device, cancelled
        // authentication) are thrown as they are: the file may be perfectly good.
        let key = try key(createIfMissing: false)
        let symmetric = Self.symmetricKey(
            from: try key.sharedSecretFromKeyAgreement(with: ephemeral),
            ephemeral: ephemeral, recipient: key.publicKey
        )
        do {
            let box = try AES.GCM.SealedBox(combined: sealed.dropFirst(Self.headerLength))
            return try AES.GCM.open(box, using: symmetric, authenticating: header + Data(contents.rawValue.utf8))
        } catch {
            throw SecureStoreError.authenticationFailed
        }
    }

    private static func symmetricKey(
        from secret: SharedSecret, ephemeral: P256.KeyAgreement.PublicKey, recipient: P256.KeyAgreement.PublicKey
    ) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: salt,
            sharedInfo: ephemeral.x963Representation + recipient.x963Representation,
            outputByteCount: 32
        )
    }

    // MARK: - Files

    /// Reads and decrypts a file; nil if there is none.
    ///
    /// An unencrypted file is returned (for migration) only while nothing of this kind
    /// has ever been written sealed. Afterwards it is rejected, so that replacing a
    /// sealed file with a made-up plain one doesn't get it accepted.
    func read(_ url: URL, as contents: Contents) throws -> Saved? {
        // Even with no file: an empty state must not be taken for the saved one.
        try requireAccess()
        guard FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) else { return nil }
        let stored = try Data(contentsOf: url)
        if Self.isSealed(stored) {
            return Saved(data: try open(stored, as: contents), isLegacyPlaintext: false)
        }
        guard try vault.data(for: Self.latch(contents)) == nil else { throw SecureStoreError.plaintextRejected }
        return Saved(data: stored, isLegacyPlaintext: true)
    }

    /// Encrypts and atomically replaces a file, with complete file protection, in a
    /// directory excluded from backups. An unencrypted file it replaces is erased.
    func write(_ plaintext: Data, to url: URL, as contents: Contents) throws {
        try requireAccess()
        // Restoring old ratchet state from a backup would be unsafe, so keep it out of backups.
        var directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)

        let sealed = try seal(plaintext, as: contents)
        let old = Self.plaintextHandle(url)
        defer { try? old?.close() }
        // Before destroying the only readable copy, prove that this key can read the new one.
        if old != nil, try open(sealed, as: contents) != plaintext { throw SecureStoreError.authenticationFailed }
        try sealed.write(to: url, options: [.atomic, .completeFileProtection])
        if let old { overwriteIfUnlinked(old) }
        try setLatch(contents)
    }

    /// Erases a leftover unencrypted file. Does nothing to sealed files.
    func destroyPlaintext(at url: URL) throws {
        guard let handle = Self.plaintextHandle(url) else { return }
        defer { try? handle.close() }
        try FileManager.default.removeItem(at: url)
        overwriteIfUnlinked(handle)
    }

    /// A write handle on the file at `url` if it is a regular, non-empty, unsealed file.
    private static func plaintextHandle(_ url: URL) -> FileHandle? {
        guard let handle = try? FileHandle(forUpdating: url) else { return nil }
        guard let start = try? handle.read(upToCount: magic.count), !isSealed(start) else {
            try? handle.close()
            return nil
        }
        return handle
    }

    /// Zeroes a file that no longer has a name. Best effort: flash storage and APFS
    /// don't promise to reuse the same blocks. What makes the old bytes unreadable on a
    /// device is that deleting a file discards its Data Protection key.
    private func overwriteIfUnlinked(_ handle: FileHandle) {
        var info = stat()
        // A file that still has a name is somebody's data: leave it.
        guard fstat(handle.fileDescriptor, &info) == 0, info.st_nlink == 0 else { return }
        do {
            try handle.seek(toOffset: 0)
            var remaining = Int(info.st_size)
            let zeros = Data(count: min(remaining, 1 << 16))
            while remaining > 0 {
                let count = min(remaining, zeros.count)
                try handle.write(contentsOf: zeros.prefix(count))
                remaining -= count
            }
            try handle.synchronize()
        } catch {
            log.warning("Couldn't overwrite a deleted plaintext file: \(error.localizedDescription, privacy: .public)")
        }
    }

    // MARK: - Key

    /// Marks that a sealed file of this kind has been written.
    private static func latch(_ contents: Contents) -> String { "sealed.\(contents.rawValue)" }

    private func setLatch(_ contents: Contents) throws {
        if lock.withLock({ latched.contains(contents) }) { return }
        _ = try vault.add(Data([Self.version]), for: Self.latch(contents))
        _ = lock.withLock { latched.insert(contents) }
    }

    /// Loaded once; a failure is not remembered, so it is tried again (the Keychain is
    /// unreadable while the device is locked). A key is only created to write, never to
    /// read, and never when an existing one merely can't be accessed.
    private func key(createIfMissing: Bool) throws -> any StorageKey {
        lock.lock()
        defer { lock.unlock() }
        // Checked under the same lock that `restrict` takes: no key is handed out after it.
        guard !locked else { throw SecureStoreError.restricted }
        if let cachedKey { return cachedKey }
        let backend = try forcedBackend ?? Self.activeBackend()
        let name = "storage-key.\(backend.rawValue)"
        let blob: Data
        if let saved = try vault.data(for: name) {
            blob = saved
        } else {
            guard createIfMissing else { throw SecureStoreError.keyMissing }
            blob = try vault.add(try makeKeyBlob(backend), for: name)
            log.notice("Created a new storage key")
        }
        let key = try loadKey(blob, backend)
        cachedKey = key
        log.notice("Storage key backend: \(backend.rawValue, privacy: .public)")
        return key
    }

    private func makeKeyBlob(_ backend: Backend) throws -> Data {
        switch backend {
        case .secureEnclave:
            var flags: SecAccessControlCreateFlags = .privateKeyUsage
            if policy.requiresUserPresence { flags.insert(.userPresence) }
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error
            ) else {
                if let error { throw error.takeRetainedValue() }
                throw SecureStoreError.keychain(errSecParam)
            }
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access).dataRepresentation
        #if targetEnvironment(simulator)
        case .simulatorSoftware:
            return P256.KeyAgreement.PrivateKey().rawRepresentation
        #endif
        }
    }

    private func loadKey(_ blob: Data, _ backend: Backend) throws -> any StorageKey {
        switch backend {
        case .secureEnclave:
            // One context for the life of the key: at most one prompt per launch.
            let context = LAContext()
            context.localizedReason = "Unlock your saved chats."
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: blob, authenticationContext: context
            )
        #if targetEnvironment(simulator)
        case .simulatorSoftware:
            return try P256.KeyAgreement.PrivateKey(rawRepresentation: blob)
        #endif
        }
    }
}

nonisolated enum SecureStoreError: LocalizedError, Equatable {
    case malformed
    case unsupportedVersion(UInt8)
    case authenticationFailed
    case plaintextRejected
    case keyMissing
    case secureEnclaveUnavailable
    case keychain(OSStatus)
    case restricted

    /// True if this file will never become readable, however often it is tried.
    var isPermanent: Bool {
        switch self {
        case .malformed, .authenticationFailed, .plaintextRejected, .keyMissing: true
        // A newer version of the app may have written it; the others are about the device.
        case .unsupportedVersion, .secureEnclaveUnavailable, .keychain, .restricted: false
        }
    }

    var errorDescription: String? {
        switch self {
        case .malformed: "The saved file is damaged."
        case .unsupportedVersion(let version): "The saved file has an unknown format (version \(version))."
        case .authenticationFailed: "The saved file was altered, or was encrypted with another key."
        case .plaintextRejected: "The saved file should be encrypted but isn't."
        case .keyMissing: "The key of the saved file is gone."
        case .secureEnclaveUnavailable: "This device has no Secure Enclave."
        case .keychain(let status): "The Keychain failed (\(status))."
        case .restricted: "Saved data is locked because this device may have been tampered with."
        }
    }
}

/// A private key that can do ECDH, wherever it is.
nonisolated protocol StorageKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

extension P256.KeyAgreement.PrivateKey: nonisolated StorageKey {}
extension SecureEnclave.P256.KeyAgreement.PrivateKey: nonisolated StorageKey {}

/// Where the store keeps its few small items: the key blob and the migration marks.
nonisolated protocol SecureVault: Sendable {
    /// nil only if there is no such item; any other failure throws.
    func data(for name: String) throws -> Data?
    /// Adds an item unless the name is taken, and returns what is stored under it.
    func add(_ data: Data, for name: String) throws -> Data
}

/// Keychain items readable only while this device is unlocked; never synchronised and
/// never restored to another device.
nonisolated struct KeychainVault: SecureVault {
    var service = "kalokagathia.xat.secure-store"

    func data(for name: String) throws -> Data? {
        var query = item(name)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw SecureStoreError.keychain(status) }
        return data
    }

    func add(_ data: Data, for name: String) throws -> Data {
        var attributes = item(name)
        attributes[kSecValueData] = data
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecSuccess { return data }
        if status == errSecDuplicateItem, let existing = try self.data(for: name) { return existing }
        throw SecureStoreError.keychain(status)
    }

    /// Deletes every item of this service. The app never does this (tests do): whatever
    /// was sealed with the key becomes unreadable.
    func removeAll() {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service] as CFDictionary)
    }

    private func item(_ name: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name]
    }
}

import E2EECore
import Foundation

/// `SecureSession` backed by libe2ee (`E2EE/libe2ee`).
///
/// The C session is not thread-safe, so every call on `handle` goes through `lock`.
/// That makes the wrapper safe from any isolation domain, including its `deinit`.
nonisolated final class CSecureSession: SecureSession {
    private let handle: OpaquePointer
    private let lock = NSLock()

    /// Takes ownership of `handle`, which is freed (and wiped) with the wrapper.
    fileprivate init(handle: OpaquePointer) {
        self.handle = handle
    }

    deinit {
        e2ee_session_free(handle)
    }

    private func locked<T>(_ body: (OpaquePointer) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(handle)
    }

    var isInitiator: Bool { locked { e2ee_session_is_initiator($0) == 1 } }
    var canSend: Bool { locked { e2ee_session_can_send($0) == 1 } }
    var sendAddress: Data { address(e2ee_session_send_address) }
    var recvAddress: Data { address(e2ee_session_recv_address) }

    private func address(_ read: (OpaquePointer?, UnsafeMutablePointer<UInt8>?) -> Int32) -> Data {
        var out = [UInt8](repeating: 0, count: CE2EE.addressLength)
        let code = locked { read($0, &out) }
        // Only fails for NULL arguments, which cannot happen here.
        precondition(code == E2EE_OK.rawValue, "libe2ee could not read an address")
        return Data(out)
    }

    func encrypt(_ plaintext: Data) throws -> (header: Data, ciphertext: Data, address: Data, nextAddress: Data) {
        var header = CBuffer()
        var ciphertext = CBuffer()
        defer {
            header.free()
            ciphertext.free()
        }
        var used = [UInt8](repeating: 0, count: CE2EE.addressLength)
        var next = [UInt8](repeating: 0, count: CE2EE.addressLength)

        let code = locked { handle in
            plaintext.withUnsafeBytes { pt in
                e2ee_encrypt(
                    handle, pt.bindMemory(to: UInt8.self).baseAddress, pt.count,
                    &header.pointer, &header.count, &ciphertext.pointer, &ciphertext.count,
                    &used, &next
                )
            }
        }
        switch code {
        case E2EE_OK.rawValue:
            return (header.data, ciphertext.data, Data(used), Data(next))
        case E2EE_ERR_STATE.rawValue:
            throw SecureSessionError.cannotSendYet
        default:
            throw SecureSessionError.internalError(code)
        }
    }

    func commitSend(nextAddress: Data) throws {
        // The C function reads exactly 32 bytes, so the length must be checked here.
        guard nextAddress.count == CE2EE.addressLength else { throw SecureSessionError.corruptState }
        let next = [UInt8](nextAddress)
        let code = locked { e2ee_commit_send($0, next) }
        guard code == E2EE_OK.rawValue else { throw SecureSessionError.internalError(code) }
    }

    func decrypt(header: Data, ciphertext: Data) throws -> Data {
        // An empty `Data` may have no base address, which C would report as a bad argument.
        guard !header.isEmpty, !ciphertext.isEmpty else { throw SecureSessionError.authenticationFailed }
        var plaintext = CBuffer()
        defer { plaintext.free() }

        let code = locked { handle in
            header.withUnsafeBytes { hdr in
                ciphertext.withUnsafeBytes { ct in
                    e2ee_decrypt(
                        handle,
                        hdr.bindMemory(to: UInt8.self).baseAddress, hdr.count,
                        ct.bindMemory(to: UInt8.self).baseAddress, ct.count,
                        &plaintext.pointer, &plaintext.count
                    )
                }
            }
        }
        switch code {
        case E2EE_OK.rawValue:
            return plaintext.data
        // All of these mean "this note is not a valid next message"; the state is unchanged.
        case E2EE_ERR_AUTH.rawValue, E2EE_ERR_FORMAT.rawValue,
             E2EE_ERR_SKIP.rawValue, E2EE_ERR_CRYPTO.rawValue:
            throw SecureSessionError.authenticationFailed
        default:
            throw SecureSessionError.internalError(code)
        }
    }

    /// The result contains every session secret: persist it only in protected storage.
    func serialize() throws -> Data {
        var blob = CBuffer()
        defer { blob.free() }
        let code = locked { e2ee_session_serialize($0, &blob.pointer, &blob.count) }
        guard code == E2EE_OK.rawValue else { throw SecureSessionError.internalError(code) }
        return blob.data
    }
}

nonisolated final class CSecureSessionFactory: SecureSessionFactory {
    func createInvite() throws -> (invite: Data, session: SecureSession) {
        var invite = [UInt8](repeating: 0, count: CE2EE.inviteLength)
        defer { CE2EE.wipe(&invite) }   // the invite carries the shared secrets
        var handle: OpaquePointer?
        let code = e2ee_invite_create(&invite, &handle)
        guard code == E2EE_OK.rawValue, let handle else { throw SecureSessionError.internalError(code) }
        return (Data(invite), CSecureSession(handle: handle))
    }

    func acceptInvite(_ invite: Data) throws -> SecureSession {
        // Also guarantees a non-empty buffer with a valid base address.
        guard invite.count == CE2EE.inviteLength else { throw SecureSessionError.invalidInvite }
        var handle: OpaquePointer?
        let code = invite.withUnsafeBytes {
            e2ee_invite_accept($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &handle)
        }
        switch code {
        case E2EE_OK.rawValue:
            guard let handle else { throw SecureSessionError.internalError(code) }
            return CSecureSession(handle: handle)
        // CRYPTO: the invite holds a low-order public key.
        case E2EE_ERR_FORMAT.rawValue, E2EE_ERR_CRYPTO.rawValue:
            throw SecureSessionError.invalidInvite
        default:
            throw SecureSessionError.internalError(code)
        }
    }

    func restore(_ blob: Data) throws -> SecureSession {
        guard !blob.isEmpty else { throw SecureSessionError.corruptState }
        var handle: OpaquePointer?
        let code = blob.withUnsafeBytes {
            e2ee_session_deserialize($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &handle)
        }
        switch code {
        case E2EE_OK.rawValue:
            guard let handle else { throw SecureSessionError.internalError(code) }
            return CSecureSession(handle: handle)
        case E2EE_ERR_FORMAT.rawValue:
            throw SecureSessionError.corruptState
        default:
            throw SecureSessionError.internalError(code)
        }
    }
}

/// A buffer allocated by libe2ee. `free()` wipes it before releasing it.
private nonisolated struct CBuffer {
    var pointer: UnsafeMutablePointer<UInt8>?
    var count = 0

    /// A copy owned by Swift.
    var data: Data {
        guard let pointer else { return Data() }
        return Data(bytes: pointer, count: count)
    }

    mutating func free() {
        e2ee_buffer_free(pointer, count)
        pointer = nil
        count = 0
    }
}

private nonisolated enum CE2EE {
    static let addressLength = Int(E2EE_ADDR_LEN)
    static let inviteLength = Int(E2EE_INVITE_LEN)

    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes {
            guard let base = $0.baseAddress else { return }
            _ = memset_s(base, $0.count, 0, $0.count)   // not optimised away
        }
    }
}

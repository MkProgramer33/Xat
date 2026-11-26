import CryptoKit
import Foundation

// MARK: - NOT SECURE
//
// Development stand-in for the real crypto library. Anyone who sees the invite can
// read and forge every message, and there is no ratchet, forward secrecy or
// post-compromise security. It only reproduces the *behaviour* of `SecureSession`.

private let mockInviteLength = 129
private let mockInviteMagic: UInt8 = 0x4D   // "M": lets a real engine reject mock invites
private let mockHeader = Data("mock-v1".utf8)

private func sha256(_ parts: Data...) -> Data {
    var hasher = SHA256()
    parts.forEach { hasher.update(data: $0) }
    return Data(hasher.finalize())
}

final class MockSecureSession: SecureSession {
    fileprivate struct State: Codable {
        var secret: Data
        var isInitiator: Bool
        var hasReceived: Bool
        var sendAddress: Data
        var recvAddress: Data
    }

    private var state: State

    fileprivate init(state: State) {
        self.state = state
    }

    fileprivate convenience init(secret: Data, isInitiator: Bool) {
        let aliceToBob = sha256(secret, Data("alice->bob".utf8))
        let bobToAlice = sha256(secret, Data("bob->alice".utf8))
        self.init(state: State(
            secret: secret,
            isInitiator: isInitiator,
            hasReceived: false,
            sendAddress: isInitiator ? aliceToBob : bobToAlice,
            recvAddress: isInitiator ? bobToAlice : aliceToBob
        ))
    }

    var isInitiator: Bool { state.isInitiator }
    var canSend: Bool { state.isInitiator || state.hasReceived }
    var sendAddress: Data { state.sendAddress }
    var recvAddress: Data { state.recvAddress }

    private var key: SymmetricKey {
        SymmetricKey(data: sha256(state.secret, Data("aes-gcm".utf8)))
    }

    func encrypt(_ plaintext: Data) throws -> (header: Data, ciphertext: Data, address: Data, nextAddress: Data) {
        guard canSend else { throw SecureSessionError.cannotSendYet }
        let address = state.sendAddress
        // The address is authenticated, so a note cannot be replayed somewhere else.
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: mockHeader + address)
        guard let ciphertext = box.combined else { throw SecureSessionError.internalError(-1) }
        return (mockHeader, ciphertext, address, sha256(address, ciphertext))
    }

    func commitSend(nextAddress: Data) throws {
        guard nextAddress.count == 32 else { throw SecureSessionError.corruptState }
        state.sendAddress = nextAddress
    }

    func decrypt(header: Data, ciphertext: Data) throws -> Data {
        let address = state.recvAddress
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: ciphertext)
            plaintext = try AES.GCM.open(box, using: key, authenticating: header + address)
        } catch {
            throw SecureSessionError.authenticationFailed
        }
        state.recvAddress = sha256(address, ciphertext)
        state.hasReceived = true
        return plaintext
    }

    func serialize() throws -> Data {
        try JSONEncoder().encode(state)
    }
}

final class MockSecureSessionFactory: SecureSessionFactory {
    func createInvite() throws -> (invite: Data, session: SecureSession) {
        let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        var invite = Data([mockInviteMagic]) + secret
        invite.append(Data(count: mockInviteLength - invite.count))
        return (invite, MockSecureSession(secret: secret, isInitiator: false))
    }

    func acceptInvite(_ invite: Data) throws -> SecureSession {
        let bytes = Data(invite)   // rebase indices in case a slice was passed
        guard bytes.count == mockInviteLength, bytes[0] == mockInviteMagic else {
            throw SecureSessionError.invalidInvite
        }
        return MockSecureSession(secret: Data(bytes[1..<33]), isInitiator: true)
    }

    func restore(_ blob: Data) throws -> SecureSession {
        guard let state = try? JSONDecoder().decode(MockSecureSession.State.self, from: blob),
              state.secret.count == 32, state.sendAddress.count == 32, state.recvAddress.count == 32
        else { throw SecureSessionError.corruptState }
        return MockSecureSession(state: state)
    }
}

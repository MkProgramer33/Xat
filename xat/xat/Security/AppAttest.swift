import CryptoKit
import DeviceCheck
import Foundation
import Security

// App Attest client API shape. DESIGN-ONLY.
//
// Status: this file compiles into the `xat` target but nothing calls it. There is no gate,
// no network request, and no runtime behaviour change. It exists so the client side of the
// design is concrete and reviewable, and so the future wiring has a fixed surface.
//
// Before any of this can run for real, all of the following are required:
//   1. The App ID must have the App Attest capability, and the target must carry the
//      `com.apple.developer.devicecheck.appattest-environment` entitlement
//      (`development` or `production`).
//   2. A real Apple Developer Team ID (the App ID prefix) and a real bundle identifier. The
//      RP ID hash the server checks is SHA-256("<TeamID>.<bundleID>").
//   3. A physical device. `DCAppAttestService.shared.isSupported` is false on the Simulator,
//      so every call below fails there with `.unsupported`.
//   4. A server verifier on the node (design in docs/security-guidance, "Patching: App
//      Attest"). Nothing produced here is trustworthy until the server checks the attestation
//      chain and the assertion signature.
//
// Flow: generateKey → attestKey(server challenge) → POST attestation to the server → for each
// protected request, generateAssertion(server challenge + request body) → send the assertion
// in a header. The server, not this file, decides whether an attestation or assertion is valid.

/// Errors from the App Attest client wrappers.
enum AppAttestError: Error, Equatable {
    /// App Attest is unavailable here (Simulator, unsupported hardware, or entitlement missing).
    case unsupported
    /// No key id is stored in the Keychain; call `generateKey()` first.
    case noStoredKey
    /// DeviceCheck returned an error. The associated text is its localized description.
    case service(String)
    /// Keychain read or write failed with this status.
    case keychain(OSStatus)
}

/// Client-side App Attest wrappers. Async/await over `DCAppAttestService`.
///
/// Intended use (future): called only by a gate the server can verify. Do not call it from
/// feature code until the node verifier and the protected endpoints exist.
enum AppAttest {

    /// Keychain account under which the key id is stored.
    static let keychainService = "kalokagathia.xat.appattest"
    static let keychainAccount = "keyId"

    /// The service object. Shared instance, as Apple documents.
    private static var service: DCAppAttestService { DCAppAttestService.shared }

    // MARK: - Availability

    /// False on the Simulator, on hardware without a Secure Enclave, and when the App Attest
    /// entitlement is missing. Check it before anything else; a `false` value is not a
    /// security finding and must not be treated as an attack.
    static var isSupported: Bool { service.isSupported }

    // MARK: - Key generation

    /// Generates a new attested-key candidate inside the Secure Enclave and stores its key id
    /// in the Keychain. Returns the key id. Generating a second key replaces the stored one.
    ///
    /// The key id is not secret but is device-bound, so it is kept with
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: it is never backed up or synced.
    @discardableResult
    static func generateKey() async throws -> String {
        guard isSupported else { throw AppAttestError.unsupported }
        let keyId: String = try await withCheckedThrowingContinuation { continuation in
            service.generateKey { keyId, error in
                if let error {
                    continuation.resume(throwing: AppAttestError.service(error.localizedDescription))
                } else if let keyId {
                    continuation.resume(returning: keyId)
                } else {
                    continuation.resume(throwing: AppAttestError.service("no key id returned"))
                }
            }
        }
        try storeKeyId(keyId)
        return keyId
    }

    // MARK: - Attestation

    /// Attests a key the server has issued a challenge for.
    ///
    /// - Parameters:
    ///   - keyId: from `generateKey()`.
    ///   - serverChallenge: a fresh random nonce from the node's `/attest/challenge`.
    /// - Returns: the CBOR attestation object to send to the server. The server checks the
    ///   x5c chain to the Apple App Attest Root CA and computes
    ///   `nonce = SHA-256(authData || clientDataHash)` with `clientDataHash = SHA-256(serverChallenge)`.
    static func attestKey(keyId: String, serverChallenge: Data) async throws -> Data {
        guard isSupported else { throw AppAttestError.unsupported }
        let clientDataHash = Data(SHA256.hash(data: serverChallenge))
        return try await withCheckedThrowingContinuation { continuation in
            service.attestKey(keyId, clientDataHash: clientDataHash) { attestation, error in
                if let error {
                    continuation.resume(throwing: AppAttestError.service(error.localizedDescription))
                } else if let attestation {
                    continuation.resume(returning: attestation)
                } else {
                    continuation.resume(throwing: AppAttestError.service("no attestation returned"))
                }
            }
        }
    }

    // MARK: - Assertions

    /// Signs one request with an attested key.
    ///
    /// The signed value binds the request to a fresh server challenge, so a captured assertion
    /// cannot be replayed against a different body or after the challenge expires:
    /// `clientDataHash = SHA-256(requestBody || serverChallenge)`. The server recomputes the same
    /// hash from the request it received and verifies the signature with the stored public key.
    ///
    /// - Parameters:
    ///   - keyId: the attested key's id.
    ///   - requestBody: the exact bytes sent on the wire (empty for GET requests).
    ///   - serverChallenge: the nonce for this request.
    /// - Returns: the assertion object, sent as a request header. It carries the signature and
    ///   a counter the server requires to increase on every assertion.
    static func generateAssertion(keyId: String, requestBody: Data, serverChallenge: Data) async throws -> Data {
        guard isSupported else { throw AppAttestError.unsupported }
        var material = Data()
        material.append(requestBody)
        material.append(serverChallenge)
        let clientDataHash = Data(SHA256.hash(data: material))
        return try await withCheckedThrowingContinuation { continuation in
            service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
                if let error {
                    continuation.resume(throwing: AppAttestError.service(error.localizedDescription))
                } else if let assertion {
                    continuation.resume(returning: assertion)
                } else {
                    continuation.resume(throwing: AppAttestError.service("no assertion returned"))
                }
            }
        }
    }

    // MARK: - Keychain (key id only)

    /// The stored key id, or nil when none has been generated.
    static func storedKeyId() throws -> String? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { return nil }
            return String(decoding: data, as: UTF8.self)
        case errSecItemNotFound:
            return nil
        default:
            throw AppAttestError.keychain(status)
        }
    }

    private static func storeKeyId(_ keyId: String) throws {
        let data = Data(keyId.utf8)
        let deleteStatus = SecItemDelete(baseQuery() as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw AppAttestError.keychain(deleteStatus)
        }
        var query = baseQuery()
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw AppAttestError.keychain(status) }
    }

    private static func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
    }
}

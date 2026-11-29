import CryptoKit
import Foundation
import Security

/// Public-key pinning for nodes (`docs/phase2-security-spec.md` §4.1).
///
/// A node's **pin** is `base64(SHA-256(SubjectPublicKeyInfo DER))` of the key in its TLS
/// leaf certificate: the HPKP `pin-sha256` format, and what the node prints at startup and
/// serves in `/identity` and `/peers` (`E2EE/dag/identity.py`). Pinning the key rather
/// than the certificate lets a node renew its certificate without breaking anyone.
///
/// Policy:
/// - A node with a pin is accepted only if it presents that key. Chain validation does not
///   apply: node certificates are self-signed, and the pin replaces it.
/// - A node without a pin is pinned on first contact (TOFU), after checking that the key it
///   presents is the one its `/identity` advertises. Nothing else is sent before that.
/// - A pin is never replaced silently. The user removes the node to pin it again.
///
/// TOFU cannot detect an attacker who is already in the middle at the first contact; only a
/// pin obtained out of band (typed with the seed address) does.
nonisolated enum NodePinning {
    /// Where a stored pin came from.
    enum Source: String, Codable, Sendable {
        /// Entered by the user together with the seed address.
        case user
        /// Seen on the first contact with the node.
        case firstContact
        /// Advertised by another node in `/register`; checked on first contact.
        case learned
    }

    // MARK: - Computing pins

    /// The pin of a DER-encoded SubjectPublicKeyInfo.
    static func pin(ofSPKI der: Data) -> String {
        Data(SHA256.hash(data: der)).base64EncodedString()
    }

    /// The pin of a certificate's public key; nil for key types nodes do not use.
    static func pin(of certificate: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(certificate),
              let der = subjectPublicKeyInfo(of: key)
        else { return nil }
        return pin(ofSPKI: der)
    }

    /// The pin of the leaf certificate a server presented.
    static func leafPin(of trust: SecTrust) -> String? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first
        else { return nil }
        return pin(of: leaf)
    }

    /// Rebuilds the DER SubjectPublicKeyInfo of a public key. Security only exports the
    /// bare key (an X9.63 point for EC, a PKCS#1 `RSAPublicKey` for RSA), so the
    /// algorithm identifier has to be put back. Supports EC P-256 and RSA.
    static func subjectPublicKeyInfo(of key: SecKey) -> Data? {
        guard let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
              let type = attributes[kSecAttrKeyType] as? String,
              let bits = attributes[kSecAttrKeySizeInBits] as? Int,
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data?
        else { return nil }

        let algorithm: [UInt8]
        if type == kSecAttrKeyTypeECSECPrimeRandom as String {
            // An uncompressed P-256 point: 0x04 ‖ X ‖ Y.
            guard bits == 256, raw.count == 65, raw.first == 0x04 else { return nil }
            algorithm = der(0x30,
                // id-ecPublicKey 1.2.840.10045.2.1
                der(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
                // prime256v1 1.2.840.10045.3.1.7
                + der(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]))
        } else if type == kSecAttrKeyTypeRSA as String {
            algorithm = der(0x30,
                // rsaEncryption 1.2.840.113549.1.1.1, with NULL parameters
                der(0x06, [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
                + der(0x05, []))
        } else {
            return nil
        }
        // BIT STRING: no unused bits, then the key.
        return Data(der(0x30, algorithm + der(0x03, [0x00] + [UInt8](raw))))
    }

    /// One DER tag-length-value.
    private static func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let count = content.count
        guard count >= 0x80 else { return [tag, UInt8(count)] + content }
        var length: [UInt8] = []
        var rest = count
        while rest > 0 {
            length.insert(UInt8(rest & 0xFF), at: 0)
            rest >>= 8
        }
        return [tag, 0x80 | UInt8(length.count)] + length + content
    }

    // MARK: - Comparing and showing pins

    /// The canonical form of a pin typed or received as text: 44 base64 characters for 32
    /// bytes, optionally written `sha256/…` as curl does. nil if it is anything else.
    static func normalize(_ text: String) -> String? {
        var value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("sha256/") { value.removeFirst("sha256/".count) }
        guard value.utf8.count == 44, let digest = Data(base64Encoded: value), digest.count == 32
        else { return nil }
        // Re-encoded, so that equal digests are equal strings.
        return digest.base64EncodedString()
    }

    /// Whether two pins are the same digest. The time taken does not depend on where they
    /// differ. Anything that is not a pin matches nothing.
    static func matches(_ a: String, _ b: String) -> Bool {
        guard let a = Data(base64Encoded: a), let b = Data(base64Encoded: b),
              a.count == 32, b.count == 32
        else { return false }
        var difference: UInt8 = 0
        for (x, y) in zip(a, b) { difference |= x ^ y }
        return difference == 0
    }

    /// Enough of a pin to tell two apart at a glance.
    static func short(_ pin: String) -> String {
        pin.count > 12 ? "\(pin.prefix(12))…" : pin
    }
}

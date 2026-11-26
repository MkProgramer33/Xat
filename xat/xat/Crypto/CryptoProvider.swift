import Foundation

/// The single place where the app picks its crypto engine.
enum CryptoProvider {
    // TODO: swap for the C-backed factory. The mock is NOT secure.
    static let factory: SecureSessionFactory = MockSecureSessionFactory()
}

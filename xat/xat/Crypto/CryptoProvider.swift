/// The single place where the app picks its crypto engine.
enum CryptoProvider {
    static let factory: SecureSessionFactory = CSecureSessionFactory()
}

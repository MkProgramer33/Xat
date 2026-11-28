import Foundation

/// DEVELOPMENT MODE ONLY — accepts whatever certificate the configured node presents.
///
/// The Python node generates a new self-signed certificate on every start, so it cannot
/// be validated. This protects against passive observers only: an active man in the
/// middle can impersonate the node. Message contents remain end-to-end encrypted, but
/// addresses and traffic are exposed to, and can be dropped by, that attacker.
///
/// TODO: certificate (or public key) pinning once nodes have stable certificates whose
/// keys can be distributed out of band (with the seed list, and in `/peers`). Until then
/// nodes learned through peer exchange are trusted as blindly as the seeds.
///
/// Each node has its own `URLSession` and delegate, and trust is overridden for that
/// node's host only; every other host gets the system's default validation.
nonisolated final class NodeTrustDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate {
    private let trustedHost: String

    init(trustedHost: String) {
        self.trustedHost = trustedHost.lowercased()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              space.host.lowercased() == trustedHost,
              let trust = space.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    /// The node API never redirects; refusing avoids sending notes anywhere else.
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

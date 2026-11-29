import Foundation
import os

/// Decides whether to trust the TLS key one node presents (see `NodePinning`).
///
/// With a pin, only that key is accepted, whatever the certificate chain says. Without one
/// (first contact) the first key presented is accepted and the session is held to it; the
/// caller must check it against `/identity` before pinning it and before sending anything
/// else.
///
/// Each node has its own `URLSession` and delegate. Redirects are refused, so the session
/// has no reason to talk to any other host: a server challenge from one is rejected.
nonisolated final class NodeTrustDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        /// The only key accepted; nil until the first one is seen without a stored pin.
        var expected: String?
        /// The last key accepted.
        var accepted: String?
        /// Set when a key was refused, until the failure is reported.
        var rejection: Rejection?
    }

    struct Rejection: Equatable, Sendable {
        /// Pin of the refused key; nil if it is of an unsupported type.
        var presented: String?
    }

    private let host: String
    private let state: OSAllocatedUnfairLock<State>

    init(host: String, pin: String?) {
        self.host = Self.bare(host)
        state = OSAllocatedUnfairLock(initialState: State(expected: pin))
    }

    /// Pin of the key this session has accepted; nil before the first handshake.
    var acceptedPin: String? { state.withLock { $0.accepted } }

    /// Returns the last refusal, once.
    func takeRejection() -> Rejection? {
        state.withLock { state in
            defer { state.rejection = nil }
            return state.rejection
        }
    }

    /// Records the key a server presented and says whether to go on with the connection.
    func evaluate(presented: String?) -> Bool {
        state.withLock { state in
            if let presented, state.expected.map({ NodePinning.matches($0, presented) }) ?? true {
                state.expected = state.expected ?? presented
                state.accepted = presented
                state.rejection = nil
                return true
            }
            state.rejection = Rejection(presented: presented)
            return false
        }
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        // Never fall back to the system's validation: it would let a certificate signed by
        // any trusted authority bypass the pin.
        guard Self.bare(space.host) == host,
              let trust = space.serverTrust,
              evaluate(presented: NodePinning.leafPin(of: trust))
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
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

    /// Lowercase, without the brackets of an IPv6 literal.
    private static func bare(_ host: String) -> String {
        host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }
}

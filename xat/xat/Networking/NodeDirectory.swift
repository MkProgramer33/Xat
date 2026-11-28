import Foundation

/// Node addresses: "https://host:port" in the app, "host:port" in the peer exchange.
nonisolated enum NodeAddress {
    /// Accepts only `https` URLs made of a host and an optional port; returns them with an
    /// explicit port and a lowercase host, so that equal nodes compare equal.
    static func parse(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: trimmed),
              parts.scheme?.lowercased() == "https",
              let host = parts.host?.lowercased(), !host.isEmpty,
              parts.path.isEmpty || parts.path == "/",
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil
        else { return nil }
        let port = parts.port ?? 443
        guard (1...65535).contains(port) else { return nil }
        var normalized = URLComponents()
        normalized.scheme = "https"
        normalized.host = host
        normalized.port = port
        return normalized.url
    }

    /// A "host:port" received from a peer.
    static func url(fromPeerAddress address: String) -> URL? {
        guard address.utf8.count <= 262,
              address.wholeMatch(of: /(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}/) != nil
        else { return nil }
        return parse("https://" + address)
    }

    static func hostPort(_ url: URL) -> String {
        let host = url.host() ?? ""
        return "\(host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host):\(url.port ?? 443)"
    }

    static func isLoopback(_ url: URL) -> Bool {
        let host = (url.host() ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return host == "localhost" || host.hasSuffix(".localhost") || host == "::1" || host.hasPrefix("127.")
    }
}

nonisolated struct NodeRecord: Codable, Equatable, Identifiable, Sendable {
    var url: URL
    var isSeed = false
    var lastSuccess: Date?
    /// Consecutive failed contacts.
    var failures = 0
    var lastError: String?
    var nextAttempt = Date.distantPast
    var lastRegistration: Date?

    var id: String { url.absoluteString }
    var hostPort: String { NodeAddress.hostPort(url) }
    var isReachable: Bool { lastSuccess != nil && failures == 0 }
}

/// Every node the app knows: the user's seeds and those learned through peer exchange.
nonisolated struct NodeDirectory: Equatable, Sendable {
    static let syncInterval: TimeInterval = 2.5
    /// Longest wait before trying a dead node again.
    static let maxBackoff: TimeInterval = 30
    static let maxLearned = 64

    private(set) var records: [String: NodeRecord] = [:]

    /// `history` is the saved `sorted` list of an earlier run.
    init(seeds: [URL] = [], history: [NodeRecord] = []) {
        let seedIDs = Set(seeds.map(\.absoluteString))
        // A saved seed that is no longer listed was removed, so it is not restored.
        for var record in history where !record.isSeed || seedIDs.contains(record.id) {
            // Only the address and the last success survive a relaunch; try right away.
            record.isSeed = false
            record.failures = 0
            record.lastError = nil
            record.nextAttempt = .distantPast
            record.lastRegistration = nil
            records[record.id] = record
        }
        setSeeds(seeds)
        evict()
    }

    /// Seeds first, then by address.
    var sorted: [NodeRecord] {
        records.values.sorted { ($0.isSeed ? 0 : 1, $0.id) < ($1.isSeed ? 0 : 1, $1.id) }
    }

    var learned: [NodeRecord] { sorted.filter { !$0.isSeed } }

    /// Replaces the seed list. A removed seed is forgotten (peers may teach it again).
    mutating func setSeeds(_ urls: [URL]) {
        let wanted = Set(urls.map(\.absoluteString))
        for (id, record) in records where record.isSeed && !wanted.contains(id) {
            records[id] = nil
        }
        for url in urls {
            records[url.absoluteString, default: NodeRecord(url: url)].isSeed = true
        }
    }

    /// Adds "host:port" addresses advertised by a peer. `source` is the node that sent
    /// them, or nil for a LAN phone. Loopback addresses make sense only if that node is
    /// itself on loopback (development). Returns true if a node was new.
    @discardableResult
    mutating func learn(_ addresses: [String], from source: URL?) -> Bool {
        let loopbackAllowed = source.map(NodeAddress.isLoopback) ?? false
        var added = false
        for address in addresses.prefix(Self.maxLearned) {
            guard let url = NodeAddress.url(fromPeerAddress: address),
                  url.host() != "0.0.0.0",
                  loopbackAllowed || !NodeAddress.isLoopback(url),
                  // A known node keeps its history and backoff.
                  records[url.absoluteString] == nil
            else { continue }
            records[url.absoluteString] = NodeRecord(url: url)
            added = true
        }
        evict()
        return added
    }

    /// Beyond the limit, drops the least useful learned nodes: never reached first, then
    /// the most failing, then the longest silent.
    private mutating func evict() {
        let learned = records.values.filter { !$0.isSeed }
        guard learned.count > Self.maxLearned else { return }
        let worstFirst = learned.sorted {
            let a = ($0.lastSuccess == nil ? 0 : 1, -$0.failures, $0.lastSuccess ?? .distantPast)
            let b = ($1.lastSuccess == nil ? 0 : 1, -$1.failures, $1.lastSuccess ?? .distantPast)
            return a < b
        }
        for record in worstFirst.prefix(learned.count - Self.maxLearned) {
            records[record.id] = nil
        }
    }

    mutating func forget(_ id: String) {
        if records[id]?.isSeed == false { records[id] = nil }
    }

    func due(at now: Date) -> [NodeRecord] {
        records.values.filter { $0.nextAttempt <= now }
    }

    static func backoff(failures: Int) -> TimeInterval {
        min(syncInterval * pow(2, Double(max(0, min(failures, 16) - 1))), maxBackoff)
    }

    mutating func succeeded(_ id: String, at now: Date, registered: Bool) {
        guard var record = records[id] else { return }
        record.lastSuccess = now
        record.failures = 0
        record.lastError = nil
        record.nextAttempt = now.addingTimeInterval(Self.syncInterval)
        if registered { record.lastRegistration = now }
        records[id] = record
    }

    mutating func failed(_ id: String, error: String, at now: Date) {
        guard var record = records[id] else { return }
        record.failures += 1
        record.lastError = error
        record.nextAttempt = now.addingTimeInterval(Self.backoff(failures: record.failures))
        // It may come back as a new process that doesn't know us.
        record.lastRegistration = nil
        records[id] = record
    }

    /// Retry everything now (the app returned to the foreground).
    mutating func resetBackoff() {
        for id in records.keys { records[id]?.nextAttempt = .distantPast }
    }

    /// Register again at the next contact (our LAN address changed).
    mutating func resetRegistrations() {
        for id in records.keys { records[id]?.lastRegistration = nil }
    }
}
